//! Time metadata only. One directory cache, no payload or TCP state.
use super::clock::Window;
use crate::{
    capture::{self, Frame},
    file_io::{Stamp, read_at},
    index::Options,
};
use anyhow::{Context, Result, bail, ensure};
use bincode::Options as _;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use tempfile::NamedTempFile;

const BLOCK: u64 = 1 << 20;
const MAGIC: &[u8; 8] = b"PXTIME3\n";

// Ephemeral and limited to blocks actually read for payload operations.
// Header-only time queries deliberately do not read or hash frame contents.
#[derive(PartialEq)]
pub(super) struct Content {
    end: u64,
    skip: Vec<(u64, u64)>,
    hash: blake3::Hash,
}
pub(super) type Witness = OnceLock<Box<Content>>;
impl Content {
    fn writer(end: u64) -> BufWriter<blake3::Hasher> {
        // Present several packets per hash update instead of many small
        // fragments. Small captures never allocate the full buffer.
        BufWriter::with_capacity(end.min(64 << 10) as usize, blake3::Hasher::new())
    }
    fn observe(hash: &mut BufWriter<blake3::Hasher>, f: &Frame<'_>) -> Result<()> {
        hash.write_all(&f.pos.to_le_bytes())?;
        hash.write_all(&f.record.interface.to_le_bytes())?;
        hash.write_all(&f.record.captured.to_le_bytes())?;
        hash.write_all(f.data)?;
        Ok(())
    }
    fn finish(mut hash: BufWriter<blake3::Hasher>) -> Result<blake3::Hash> {
        hash.flush()?;
        Ok(hash.get_ref().finalize())
    }
    fn check(&self, file: &File) -> Result<()> {
        let mut hash = Self::writer(self.end);
        capture::frames::<false>(file, self.end, &self.skip, |f| {
            Self::observe(&mut hash, &f)?;
            Ok(true)
        })?;
        ensure!(
            Self::finish(hash)? == self.hash,
            "packet bytes changed in the original prefix"
        );
        Ok(())
    }
}

#[derive(Default, Clone, Copy, Serialize, Deserialize, Debug, PartialEq)]
pub struct Span {
    pub min_ns: i64,
    pub max_ns: i64,
}
impl Span {
    pub fn add(to: &mut Option<Self>, t: i64) {
        let s = to.get_or_insert(Self {
            min_ns: t,
            max_ns: t,
        });
        s.min_ns = s.min_ns.min(t);
        s.max_ns = s.max_ns.max(t);
    }

    pub fn intersects(self, w: Window) -> bool {
        self.min_ns < w.to_ns && self.max_ns >= w.from_ns
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Block {
    first_frame: u64,
    start: u64,
    end: u64,
    span: Option<Span>,
}

#[derive(Serialize, Deserialize, Default, PartialEq)]
pub struct Table {
    pub span: Option<Span>,
    pub frames: u64,
    pub missing: u64,
    pub backwards: u64,
    pub shortened: u64,
    pub incomplete: bool,
    header_hash: u128,
    blocks: Vec<Block>,
}

impl Table {
    fn build(file: &File, size: u64) -> Result<Self> {
        let mut table = Self {
            blocks: Vec::with_capacity(1),
            ..Self::default()
        };
        let mut last = None;
        let mut headers = blake3::Hasher::new();
        let scan = capture::frames::<true>(file, size, &[], |f| {
            let rec = f.record;
            // Revalidate all packet times and lengths if a file grew during
            // this query. Equal extrema do not imply an unchanged prefix.
            let mut header = [0; 19];
            header[..8].copy_from_slice(&f.ns.unwrap_or_default().to_le_bytes());
            header[8..12].copy_from_slice(&rec.captured.to_le_bytes());
            header[12..16].copy_from_slice(&rec.wire.to_le_bytes());
            header[16..18].copy_from_slice(&f.link.to_le_bytes());
            header[18] = u8::from(f.ns.is_some());
            headers.update(&header);
            // A gap must not span an interface definition or a section change.
            if table
                .blocks
                .last()
                .is_none_or(|b| rec.start - b.start >= BLOCK || rec.last_definition >= b.start)
            {
                table.blocks.push(Block {
                    first_frame: table.frames + 1,
                    start: rec.start,
                    end: rec.end,
                    span: None,
                });
            }
            let b = table.blocks.last_mut().unwrap();
            b.end = rec.end;
            table.frames += 1;
            table.shortened += u64::from(rec.captured < rec.wire);
            if let Some(ns) = f.ns {
                Span::add(&mut b.span, ns);
                Span::add(&mut table.span, ns);
                table.backwards += u64::from(last.is_some_and(|v| v > ns));
                last = Some(ns);
            } else {
                table.missing += 1;
            }
            Ok(true)
        });
        if let Err(err) = scan {
            if !err.is::<capture::Incomplete>() {
                return Err(err);
            }
            table.incomplete = true;
        }
        table.header_hash =
            u128::from_le_bytes(headers.finalize().as_bytes()[..16].try_into().unwrap());
        Ok(table)
    }

    pub fn partial(&self) -> bool {
        self.incomplete || self.missing != 0
    }

    pub fn visit(
        &self,
        file: &File,
        w: Option<Window>,
        proof: Option<&Witness>,
        mut visit: impl FnMut(&Frame<'_>, i64, u64) -> Result<bool>,
    ) -> Result<u64> {
        self.visit_blocks(
            file,
            proof,
            |s| w.is_none_or(|w| s.intersects(w)),
            |f, ns, n| {
                if w.is_none_or(|w| w.contains(ns)) {
                    visit(f, ns, n)
                } else {
                    Ok(true)
                }
            },
        )
    }

    pub fn visit_blocks(
        &self,
        file: &File,
        proof: Option<&Witness>,
        candidate: impl Fn(Span) -> bool,
        mut visit: impl FnMut(&Frame<'_>, i64, u64) -> Result<bool>,
    ) -> Result<u64> {
        let mut skip = vec![];
        let mut end = 0;
        let mut skipped = 0;
        // Stop at the last matching record group, including only complete frames.
        for b in &self.blocks {
            if b.span.is_some_and(&candidate) {
                end = b.end;
            } else {
                skipped += b.end - b.start;
                skip.push((b.start, b.end));
            }
        }
        if end != 0 {
            skip.retain(|&(start, _)| start < end);
            let mut block = 0;
            let mut frame = 0;
            let mut hash = proof.map(|_| Content::writer(end));
            capture::frames::<false>(file, end, &skip, |f| {
                if let Some(hash) = &mut hash {
                    Content::observe(hash, &f)?;
                }
                while self.blocks[block].end <= f.record.start {
                    block += 1;
                    ensure!(
                        block < self.blocks.len(),
                        "capture changed during selection"
                    );
                }
                if f.record.start == self.blocks[block].start {
                    frame = self.blocks[block].first_frame;
                } else {
                    frame += 1;
                }
                if let Some(ns) = f.ns {
                    let more = visit(&f, ns, frame)?;
                    if !more {
                        end = f.record.end;
                    }
                    return Ok(more);
                }
                Ok(true)
            })?;
            if let (Some(proof), Some(hash)) = (proof, hash) {
                let content = Box::new(Content {
                    end,
                    skip,
                    hash: Content::finish(hash)?,
                });
                if let Some(previous) = proof.get() {
                    ensure!(
                        previous == &content,
                        "packet bytes changed between selection passes"
                    );
                } else {
                    proof
                        .set(content)
                        .map_err(|_| anyhow::anyhow!("concurrent selection of the same capture"))?;
                }
            }
        }
        Ok(skipped)
    }
}

pub(super) fn open(path: &Path) -> Result<File> {
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?)
}

#[derive(PartialEq, Serialize, Deserialize)]
pub(super) struct Fingerprint {
    pub stamp: Stamp,
    sample: [u64; 2],
}
impl Fingerprint {
    pub fn still_present(&self, file: &File, current: &Self) -> Result<bool> {
        Ok(self == current
            || (current.stamp.grew_from(&self.stamp)
                && sample(file, self.stamp.size)?.1 == self.sample))
    }
}

// Read both ends of the original extent, never the moving EOF when a writer appends.
fn sample(file: &File, size: u64) -> Result<([u8; 4], [u64; 2], bool)> {
    let mut bytes = [0; 512];
    let len = size.min(bytes.len() as u64) as usize;
    let head = if size > bytes.len() as u64 {
        len / 2
    } else {
        len
    };
    if size > 512 && size <= 4096 {
        let mut page = [0; 4096];
        let n = size as usize;
        read_at(file, &mut page[..n], 0)?;
        bytes[..head].copy_from_slice(&page[..head]);
        bytes[head..].copy_from_slice(&page[n - head..n]);
    } else {
        read_at(file, &mut bytes[..head], 0)?;
        if len > head {
            read_at(file, &mut bytes[head..len], size - (len - head) as u64)?;
        }
    }
    let hash = blake3::hash(&bytes[..len]);
    let h = hash.as_bytes();
    Ok((
        bytes[..4].try_into().unwrap(),
        [
            u64::from_le_bytes(h[..8].try_into().unwrap()),
            u64::from_le_bytes(h[8..16].try_into().unwrap()),
        ],
        bytes[..head].starts_with(super::export::SECTION),
    ))
}

pub(super) enum Probe {
    Capture(File, Fingerprint),
    Derived,
    Other,
}
pub(super) fn probe(path: &Path, explicit: bool, include_derived: bool) -> Result<Probe> {
    let file = open(path)?;
    let stamp = Stamp::read(&file)?;
    let (magic, sample, derived) = sample(&file, stamp.size)?;
    if derived && !explicit && !include_derived {
        return Ok(Probe::Derived);
    }
    if stamp.size < 4 || !capture::recognized(magic) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let suffix = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if explicit
            || [".pcap", ".pcapng", ".cap"]
                .iter()
                .any(|v| suffix.ends_with(v))
        {
            bail!("missing or unknown capture header ({} bytes)", stamp.size);
        }
        return Ok(Probe::Other);
    }
    Ok(Probe::Capture(file, Fingerprint { stamp, sample }))
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    key: u128,
    id: Fingerprint,
    pub table: Table,
}
impl Entry {
    pub fn size(&self) -> u64 {
        self.id.stamp.size
    }

    // Check the path, not just the open descriptor. A rotation may replace
    // a name while the old descriptor remains perfectly readable.
    pub fn check(&self, path: &Path, extracted: bool, proof: &Witness) -> Result<bool> {
        let now = Stamp::from_metadata(&fs::symlink_metadata(path)?)?;
        if now == self.id.stamp {
            // A fast in-place rewrite can share a coarse filesystem timestamp.
            if extracted {
                ensure!(
                    sample(&open(path)?, self.size())?.1 == self.id.sample,
                    "capture samples changed during query"
                );
            }
            return Ok(false);
        }
        ensure!(
            now.grew_from(&self.id.stamp),
            "capture replaced or rewritten during query"
        );
        let file = open(path)?;
        if let Some(content) = proof.get() {
            content.check(&file)?;
        }
        ensure!(
            Stamp::read(&file)?.grew_from(&self.id.stamp)
                && sample(&file, self.size())?.1 == self.id.sample
                && Table::build(&file, self.size())? == self.table
                && Stamp::from_metadata(&fs::symlink_metadata(path)?)?.grew_from(&self.id.stamp),
            "old prefix changed during rotation"
        );
        Ok(true)
    }

    pub fn source(&self, path: &Path) -> Result<File> {
        let file = open(path)?;
        let now = Stamp::read(&file)?;
        ensure!(
            now == self.id.stamp
                || (now.grew_from(&self.id.stamp)
                    && sample(&file, self.size())?.1 == self.id.sample),
            "capture changed before extraction"
        );
        Ok(file)
    }
}

type Entries = HashMap<u128, Box<Entry>>;
pub(super) enum Candidate {
    Reused(u128),
    New(Box<Entry>),
    Derived,
    Other,
}
pub struct Cache {
    path: Option<PathBuf>,
    previous: Entries,
    pub reused: usize,
    pub scanned: usize,
    pub derived: usize,
}

fn cache_path(root: &Path, recursive: bool, opts: &Options) -> Result<PathBuf> {
    let dir = if let Some(path) = &opts.cache_dir {
        path.clone()
    } else {
        let env_dir = |var| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        env_dir("XDG_CACHE_HOME")
            .or_else(|| env_dir("HOME").map(|p| p.join(".cache")))
            .context("set --cache-dir or use --no-cache")?
            .join("pcapx")
    };
    fs::create_dir_all(&dir)
        .context("creating time cache directory; use --no-cache for read-only systems")?;
    let hash = blake3::hash(root.as_os_str().as_encoded_bytes());
    Ok(fs::canonicalize(dir)?.join(format!(
        "time-v3-{}-{}.pxi",
        hash.to_hex(),
        if recursive { "tree" } else { "single" }
    )))
}

fn load(path: &Path, rebuild: bool) -> Result<Entries> {
    let mut f = match open(path) {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(Entries::new());
        }
        res => res?,
    };
    let mut magic = [0; 8];
    ensure!(
        f.metadata()?.is_file() && f.read_exact(&mut magic).is_ok() && &magic == MAGIC,
        "not a time cache; refusing to overwrite {}",
        path.display()
    );
    if rebuild {
        return Ok(Entries::new());
    }
    // Length-prefixed records. Do not allocate a complete copy of the index
    // or let a corrupt length request space beyond the remaining input.
    let mut expected = [0u8; 32];
    f.read_exact(&mut expected)
        .context("short time cache; use --rebuild")?;
    let mut hash = blake3::Hasher::new();
    let mut remaining = f.metadata()?.len().saturating_sub(40);
    let mut reader = BufReader::with_capacity(256 << 10, f);
    let mut scratch = vec![];
    let mut previous = Entries::with_capacity((remaining / 192).min(150_000) as usize);
    let bad = "time cache checksum or length mismatch; use --rebuild";
    while !reader.fill_buf()?.is_empty() {
        let mut header = [0; 4];
        reader.read_exact(&mut header).context(bad)?;
        remaining = remaining.checked_sub(4).context(bad)?;
        let len = u32::from_le_bytes(header) as usize;
        remaining = remaining.checked_sub(len as u64).context(bad)?;
        let buf = reader.fill_buf()?;
        let buffered = buf.len() >= len;
        let data = if buffered {
            &buf[..len]
        } else {
            scratch.clear();
            reader.by_ref().take(len as u64).read_to_end(&mut scratch)?;
            ensure!(scratch.len() == len, bad);
            &scratch
        };
        hash.update(&header);
        hash.update(data);
        let entry: Box<Entry> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(len as u64)
            .deserialize(data)
            .context(bad)?;
        if buffered {
            reader.consume(len);
        }
        previous.insert(entry.key, entry);
    }
    ensure!(
        hash.finalize().as_bytes() == &expected,
        "time cache checksum mismatch; use --rebuild"
    );
    Ok(previous)
}

impl Cache {
    pub fn new(root: &Path, recursive: bool, opts: &Options) -> Result<Self> {
        let path = (!opts.no_cache)
            .then(|| cache_path(root, recursive, opts))
            .transpose()?;
        let previous = if let Some(p) = &path {
            load(p, opts.rebuild).with_context(|| format!("reading {}", p.display()))?
        } else {
            Entries::new()
        };
        Ok(Self {
            path,
            previous,
            reused: 0,
            scanned: 0,
            derived: 0,
        })
    }
    pub fn inspect(&self, path: &Path, explicit: bool, include_derived: bool) -> Result<Candidate> {
        if Some(path) == self.path.as_deref() {
            return Ok(Candidate::Other);
        }
        let (file, id) = match probe(path, explicit, include_derived)? {
            Probe::Capture(file, id) => (file, id),
            Probe::Derived => return Ok(Candidate::Derived),
            Probe::Other => return Ok(Candidate::Other),
        };
        let hash = blake3::hash(path.as_os_str().as_encoded_bytes());
        let key = u128::from_le_bytes(hash.as_bytes()[..16].try_into().unwrap());
        if self.previous.get(&key).is_some_and(|old| old.id == id) {
            Ok(Candidate::Reused(key))
        } else {
            let table = Table::build(&file, id.stamp.size)?;
            Ok(Candidate::New(Box::new(Entry { key, id, table })))
        }
    }

    pub fn include(&mut self, candidate: Candidate) -> Result<Option<Box<Entry>>> {
        match candidate {
            Candidate::Reused(key) => {
                let old = self
                    .previous
                    .remove(&key)
                    .context("duplicate capture path in directory")?;
                self.reused += 1;
                Ok(Some(old))
            }
            Candidate::New(entry) => {
                self.scanned += 1;
                Ok(Some(entry))
            }
            Candidate::Derived => {
                self.derived += 1;
                Ok(None)
            }
            Candidate::Other => Ok(None),
        }
    }

    pub fn save<'a>(&self, entries: impl Iterator<Item = &'a Entry>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if self.scanned == 0 && self.previous.is_empty() {
            return Ok(());
        }
        let tmp = NamedTempFile::new_in(path.parent().unwrap())?;
        let mut writer = BufWriter::with_capacity(128 << 10, tmp);
        writer.write_all(MAGIC)?;
        writer.write_all(&[0; 32])?;
        let mut hash = blake3::Hasher::new();
        let mut record = vec![];
        for entry in entries {
            record.clear();
            bincode::serialize_into(&mut record, entry)?;
            let len = u32::try_from(record.len())
                .context("time index record too large")?
                .to_le_bytes();
            hash.update(&len);
            hash.update(&record);
            writer.write_all(&len)?;
            writer.write_all(&record)?;
        }
        writer.seek(SeekFrom::Start(MAGIC.len() as u64))?;
        writer.write_all(hash.finalize().as_bytes())?;
        writer
            .into_inner()
            .map_err(|e| e.into_error())?
            .persist(path)?;
        Ok(())
    }
}
