//! Absolute, synchronous reads used by both the sorter and the TCP reassembler.
//! On Windows seek_read changes the OS file cursor. Every consumer tracks its
//! own offset and no sequential reader shares a handle during this phase.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs::File, io};

#[cfg(unix)]
pub fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
pub fn read_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone, Copy)]
pub struct Stamp {
    pub size: u64,
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl Stamp {
    #[cfg(unix)]
    pub fn read(f: &File) -> Result<Self> {
        Self::from_metadata(&f.metadata()?)
    }
    #[cfg(unix)]
    pub fn from_metadata(m: &std::fs::Metadata) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        ensure!(m.is_file(), "capture must be a regular file");
        Ok(Self {
            size: m.len(),
            dev: m.dev(),
            ino: m.ino(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
    #[cfg(unix)]
    pub fn grew_from(&self, old: &Self) -> bool {
        self.dev == old.dev && self.ino == old.ino && self.size > old.size
    }
    #[cfg(windows)]
    pub fn read(f: &File) -> Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandle,
            GetFileInformationByHandleEx,
        };
        ensure!(f.metadata()?.is_file(), "capture must be a regular file");
        let handle = f.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut times = FILE_BASIC_INFO::default();
        // SAFETY: f owns the live handle. Both calls write synchronously into
        // correctly sized Win32 structures and retain no pointers.
        unsafe {
            if GetFileInformationByHandle(handle, &mut info) == 0
                || GetFileInformationByHandleEx(
                    handle,
                    FileBasicInfo,
                    (&raw mut times).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        let join = |hi: u32, lo: u32| (u64::from(hi) << 32) | u64::from(lo);
        // Windows timestamps use 100 ns ticks since 1601. Keep the same
        // seconds/nanoseconds representation as the Unix index directory.
        let unix_time = |ticks: i64| {
            (
                ticks.div_euclid(10_000_000) - 11_644_473_600,
                ticks.rem_euclid(10_000_000) * 100,
            )
        };
        Ok(Self {
            size: join(info.nFileSizeHigh, info.nFileSizeLow),
            dev: u64::from(info.dwVolumeSerialNumber),
            ino: join(info.nFileIndexHigh, info.nFileIndexLow),
            mtime: unix_time(times.LastWriteTime),
            ctime: unix_time(times.ChangeTime),
        })
    }
}
