//! Stream a normalized PCAPNG file. Never publish an unfinished or stale slice.
use crate::capture::Frame;
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    io::{BufWriter, Write},
    path::Path,
};
use tempfile::{Builder, NamedTempFile};

// shb_userappl = "pcapx:slice:v1". Match only our exact initial section,
// independent of the chosen output extension or subsequent renames.
pub const SECTION: &[u8; 52] = b"\x0a\x0d\x0d\x0a\x34\0\0\0\x4d\x3c\x2b\x1a\x01\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff\x04\0\x0e\0pcapx:slice:v1\0\0\0\0\0\0\x34\0\0\0";

pub struct Export {
    output: BufWriter<NamedTempFile>,
    count: u32,
    interfaces: HashMap<(u64, bool), u32>,
}
impl Export {
    pub fn new(path: &Path) -> Result<Self> {
        ensure!(
            !path.try_exists()?,
            "refusing to overwrite {}",
            path.display()
        );
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut output = BufWriter::with_capacity(
            256 << 10,
            Builder::new().prefix(".pcapx-slice-").tempfile_in(dir)?,
        );
        // Version 1.0, little endian, unspecified section length.
        output.write_all(SECTION)?;
        Ok(Self {
            output,
            count: 0,
            interfaces: HashMap::new(),
        })
    }

    pub fn next_source(&mut self) {
        self.interfaces.clear();
    }

    pub fn packet(&mut self, f: &Frame<'_>, ns: i64) -> Result<()> {
        let key = (f.record.interface, ns < 0);
        // Unsigned PCAPNG ticks can also represent pre-epoch capture times
        // when the interface declares a negative if_tsoffset in seconds.
        let offset = if ns < 0 {
            i64::MIN.div_euclid(1_000_000_000)
        } else {
            0
        };
        let id = if let Some(&id) = self.interfaces.get(&key) {
            id
        } else {
            let id = self.count;
            self.count = id.checked_add(1).context("too many interfaces")?;
            let len: u32 = if offset == 0 { 32 } else { 44 };
            let out = &mut self.output;
            out.write_all(&1_u32.to_le_bytes())?;
            out.write_all(&len.to_le_bytes())?;
            out.write_all(&f.link.to_le_bytes())?;
            // Reserved, unlimited snaplen, if_tsresol=10^-9.
            out.write_all(&[0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0])?;
            if offset != 0 {
                out.write_all(&[14, 0, 8, 0])?;
                out.write_all(&offset.to_le_bytes())?;
            }
            out.write_all(&[0; 4])?;
            out.write_all(&len.to_le_bytes())?;
            self.interfaces.insert(key, id);
            id
        };
        let ticks = (i128::from(ns) - i128::from(offset) * 1_000_000_000) as u64;
        let cap = f.data.len() as u32;
        let pad = cap.wrapping_neg() & 3;
        let size = cap + pad + 32;
        let out = &mut self.output;
        for word in [
            6,
            size,
            id,
            (ticks >> 32) as u32,
            ticks as u32,
            cap,
            f.record.wire,
        ] {
            out.write_all(&word.to_le_bytes())?;
        }
        out.write_all(f.data)?;
        out.write_all(&[0; 3][..pad as usize])?;
        out.write_all(&size.to_le_bytes())?;
        Ok(())
    }

    pub fn finish(self) -> Result<NamedTempFile> {
        Ok(self.output.into_inner().map_err(|e| e.into_error())?)
    }
}
