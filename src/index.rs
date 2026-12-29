//! Persistent, payload-free index. Runs are sorted by connection, direction,
//! extended SEQ and original frame. Only the flow directory stays in RAM.
use crate::packet::Packet;
use crate::{
    capture::{self, Stats},
    file_io::{Stamp, read_at},
    flow::{Flow, Tracker},
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs::{self, File},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MAGIC: &[u8; 8] = b"PCAPX03\0";
const LEGACY: &[u8; 8] = b"PCAPX02\0";
const HEADER: u64 = 48;
const WIDTH: usize = 44;
const FAN_IN: usize = 32;

#[derive(Args)]
pub struct Options {
    /// Store indexes and sort files in this directory
    #[arg(long, global = true, conflicts_with = "no_cache")]
    pub cache_dir: Option<PathBuf>,
    /// Do not read or save persistent indexes
    #[arg(long, global = true, conflicts_with = "rebuild")]
    pub no_cache: bool,
    /// Ignore cached metadata and rebuild the index
    #[arg(long, global = true)]
    pub rebuild: bool,
    /// RAM budget for the segment sort buffer in MiB, excluding flow metadata
    #[arg(long,global=true,default_value_t=64,value_parser=clap::value_parser!(u64).range(1..=8192))]
    pub sort_mib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Segment {
    pub key: u64,
    pub seq: i64,
    pub frame: u64,
    pub pos: u64,
    pub ns: Option<i64>,
    pub len: u32,
}
impl Segment {
    pub fn end(self) -> i64 {
        self.seq + i64::from(self.len)
    }
    pub fn slice(self, start: i64, end: i64) -> Self {
        debug_assert!(self.seq <= start && start < end && end <= self.end());
        Self {
            seq: start,
            pos: self.pos + (start - self.seq) as u64,
            len: (end - start) as u32,
            ..self
        }
    }
    fn encode(self) -> [u8; WIDTH] {
        let mut out = [0; WIDTH];
        out[0..8].copy_from_slice(&self.key.to_le_bytes());
        out[8..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..24].copy_from_slice(&self.frame.to_le_bytes());
        out[24..32].copy_from_slice(&self.pos.to_le_bytes());
        out[32..40].copy_from_slice(&self.ns.unwrap_or_default().to_le_bytes());
        // TCP payloads cannot use bit 31. Keep all i64 nanoseconds distinct
        // from an untimed frame, including the exact negative endpoint.
        let tagged_len = self.len | (u32::from(self.ns.is_none()) << 31);
        out[40..].copy_from_slice(&tagged_len.to_le_bytes());
        out
    }
    fn decode(b: &[u8]) -> Self {
        let word = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let tagged_len = u32::from_le_bytes(b[40..44].try_into().unwrap());
        Self {
            key: word(0),
            seq: word(8) as i64,
            frame: word(16),
            pos: word(24),
            ns: (tagged_len >> 31 == 0).then_some(word(32) as i64),
            len: tagged_len & 0x7fff_ffff,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Run {
    pos: u64,
    count: u64,
    hash: String,
}
impl Run {
    fn new(pos: u64) -> Self {
        Self {
            pos,
            count: 0,
            hash: String::new(),
        }
    }
    fn end(&self) -> Option<u64> {
        self.pos.checked_add(self.count.checked_mul(WIDTH as u64)?)
    }
}

struct Reader<'a> {
    file: &'a File,
    pos: u64,
    remaining: u64,
    buf: Vec<u8>,
    cursor: usize,
}
impl<'a> Reader<'a> {
    fn new(file: &'a File, run: &Run) -> Self {
        Self {
            file,
            pos: run.pos,
            remaining: run.count,
            buf: vec![],
            cursor: 0,
        }
    }
    fn read(&mut self) -> Result<Option<&[u8]>> {
        if self.cursor == self.buf.len() {
            if self.remaining == 0 {
                return Ok(None);
            }
            let n = self.remaining.min(1024);
            self.buf.resize(n as usize * WIDTH, 0);
            read_at(self.file, &mut self.buf, self.pos)?;
            self.pos += self.buf.len() as u64;
            self.remaining -= n;
            self.cursor = 0;
        }
        self.cursor += WIDTH;
        Ok(Some(&self.buf[self.cursor - WIDTH..self.cursor]))
    }
}

fn merge(file: &File, runs: &[Run], mut push: impl FnMut(Segment) -> Result<()>) -> Result<()> {
    let mut heap = BinaryHeap::new();
    let mut readers: Vec<_> = runs.iter().map(|r| Reader::new(file, r)).collect();
    for (i, r) in readers.iter_mut().enumerate() {
        if let Some(b) = r.read()? {
            heap.push(Reverse((Segment::decode(b), i)))
        }
    }
    while let Some(Reverse((s, i))) = heap.pop() {
        push(s)?;
        if let Some(b) = readers[i].read()? {
            heap.push(Reverse((Segment::decode(b), i)))
        }
    }
    Ok(())
}

struct Sorter<'a> {
    dir: &'a Path,
    limit: usize,
    buf: Vec<Segment>,
    file: File,
    runs: Vec<Run>,
}
impl<'a> Sorter<'a> {
    fn new(dir: &'a Path, opts: &Options) -> Result<Self> {
        let limit = ((opts.sort_mib as usize) << 20) / size_of::<Segment>();
        Ok(Self {
            dir,
            limit,
            buf: Vec::new(),
            file: tempfile::tempfile_in(dir)?,
            runs: vec![],
        })
    }
    fn push(&mut self, seg: Segment) -> Result<()> {
        if self.buf.len() == self.limit {
            self.spill()?
        }
        if self.buf.len() == self.buf.capacity() {
            self.buf.try_reserve_exact(
                self.limit
                    .saturating_sub(self.buf.len())
                    .min(self.buf.len().max(4096)),
            )?;
        }
        self.buf.push(seg);
        Ok(())
    }
    fn spill(&mut self) -> Result<()> {
        self.buf.sort_unstable();
        let run = Run {
            pos: self.file.stream_position()?,
            count: self.buf.len() as u64,
            hash: String::new(),
        };
        let mut writer = BufWriter::with_capacity(1 << 20, &mut self.file);
        for s in self.buf.drain(..) {
            writer.write_all(&s.encode())?
        }
        writer.flush()?;
        self.runs.push(run);
        Ok(())
    }
    fn finish(mut self, mut push: impl FnMut(Segment) -> Result<()>) -> Result<()> {
        if self.runs.is_empty() {
            self.buf.sort_unstable();
            for s in self.buf {
                push(s)?
            }
            return Ok(());
        }
        if !self.buf.is_empty() {
            self.spill()?
        }
        drop(self.buf);
        while self.runs.len() > FAN_IN {
            let mut file = tempfile::tempfile_in(self.dir)?;
            let mut runs = vec![];
            let mut out = BufWriter::with_capacity(1 << 20, &mut file);
            let mut pos = 0;
            for group in self.runs.chunks(FAN_IN) {
                let mut run = Run::new(pos);
                merge(&self.file, group, |s| {
                    out.write_all(&s.encode())?;
                    run.count += 1;
                    Ok(())
                })?;
                pos = run.end().context("sort offset overflow")?;
                runs.push(run);
            }
            out.flush()?;
            drop(out);
            self.file = file;
            self.runs = runs;
        }
        merge(&self.file, &self.runs, push)
    }
}

#[derive(Serialize, Deserialize)]
struct Catalog {
    stamp: Option<Stamp>,
    stats: Stats,
    flows: Vec<Flow>,
    ranges: Vec<Run>,
}
pub enum Source {
    Single(File),
    #[cfg(unix)]
    Window(Box<crate::time::View>),
}

impl Source {
    pub fn times(&self) -> Option<(i64, i64)> {
        match self {
            Self::Single(_) => None,
            #[cfg(unix)]
            Self::Window(view) => view.window.map(|w| (w.from_ns, w.to_ns)),
        }
    }

    pub fn origin<'a>(&'a self, path: &'a Path, frame: u64) -> Result<(&'a Path, u64, u64)> {
        match self {
            Self::Single(_) => Ok((path, frame, 0)),
            #[cfg(unix)]
            Self::Window(view) => view.origin(frame),
        }
    }

    pub fn report(&self, _out: &mut crate::Output) -> Result<bool> {
        match self {
            Self::Single(_) => Ok(false),
            #[cfg(unix)]
            Self::Window(view) => {
                view.report(_out)?;
                Ok(view.partial())
            }
        }
    }

    pub fn scan(&self, visit: impl FnMut(Packet) -> Result<bool>) -> Result<Stats> {
        match self {
            Self::Single(file) => capture::scan(file, visit),
            #[cfg(unix)]
            Self::Window(view) => view.scan(visit),
        }
    }

    pub fn read(
        &self,
        bytes: &mut Vec<u8>,
        offset: u64,
        minimum: usize,
        preferred: usize,
    ) -> Result<()> {
        match self {
            Self::Single(file) => {
                bytes.resize(preferred, 0);
                ensure!(minimum <= preferred, "segment beyond capture");
                read_at(file, bytes, offset)?;
                Ok(())
            }
            #[cfg(unix)]
            Self::Window(view) => view.read(bytes, offset, minimum, preferred),
        }
    }
    pub fn len(&self) -> Result<u64> {
        match self {
            Self::Single(file) => Ok(file.metadata()?.len()),
            #[cfg(unix)]
            Self::Window(view) => Ok(view.size),
        }
    }
}
pub struct Index {
    pub source: Source,
    size: u64,
    file: File,
    cat: Catalog,
    pub path: Option<PathBuf>,
    pub reused: bool,
}
impl Index {
    pub fn stats(&self) -> &Stats {
        &self.cat.stats
    }
    pub fn flows(&self) -> &[Flow] {
        &self.cat.flows
    }
    pub fn check_source(&self) -> Result<()> {
        match &self.source {
            Source::Single(file) => {
                ensure!(
                    Some(Stamp::read(file)?) == self.cat.stamp,
                    "capture changed during processing; discard results"
                );
                Ok(())
            }
            #[cfg(unix)]
            Source::Window(view) => view.verify(),
        }
    }
    #[cfg(unix)]
    pub fn window(view: Box<crate::time::View>, opts: &Options) -> Result<Self> {
        let dir = opts.cache_dir.clone().unwrap_or_else(std::env::temp_dir);
        let mut file = tempfile::tempfile_in(&dir)?;
        let size = view.size;
        let source = Source::Window(view);
        let cat = build(&source, &mut file, &dir, opts, None)?;
        let idx = Self {
            source,
            size,
            cat,
            file,
            path: None,
            reused: false,
        };
        idx.check_source()?;
        Ok(idx)
    }
    pub fn records(&self, key: u64) -> Records<'_> {
        let run = &self.cat.ranges[key as usize];
        Records {
            reader: Reader::new(&self.file, run),
            expected: &run.hash,
            key,
            hash: blake3::Hasher::new(),
            prev: None,
            size: self.size,
        }
    }
    pub fn open(path: &Path, opts: &Options) -> Result<Self> {
        let source = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let stamp = Stamp::read(&source)?;
        let mut name = path
            .file_name()
            .context("missing capture name")?
            .to_os_string();
        let dir = if opts.no_cache {
            std::env::temp_dir()
        } else if let Some(dir) = &opts.cache_dir {
            fs::create_dir_all(dir)?;
            let hash = blake3::hash(fs::canonicalize(path)?.as_os_str().as_encoded_bytes());
            name.push(format!(".{}", &hash.to_hex()[..16]));
            dir.clone()
        } else {
            path.parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_owned()
        };
        name.push(".pcapx");
        let mut sidecar = (!opts.no_cache).then(|| dir.join(name));
        if let Some(p) = &sidecar
            && p.try_exists()?
        {
            let mut f = File::open(p)?;
            let mut magic = [0; 8];
            f.read_exact(&mut magic)
                .context("invalid sidecar; move it aside or use --no-cache")?;
            ensure!(
                &magic == MAGIC || &magic == LEGACY,
                "{} is not a compatible pcapx index; refusing to overwrite it",
                p.display()
            );
            if &magic == LEGACY && !opts.rebuild {
                eprintln!(
                    "{}: older TCP index, using a temporary index. Use --rebuild to replace it",
                    p.display()
                );
                sidecar = None;
            } else if !opts.rebuild {
                let cat = load(&mut f, &stamp).with_context(|| {
                    format!(
                        "index {} is stale or damaged; use --rebuild or --no-cache",
                        p.display()
                    )
                })?;
                return Ok(Self {
                    source: Source::Single(source),
                    size: stamp.size,
                    file: f,
                    cat,
                    path: sidecar,
                    reused: true,
                });
            }
        }
        let dir = if sidecar.is_none() {
            std::env::temp_dir()
        } else {
            dir
        };
        let mut tmp = NamedTempFile::new_in(&dir).with_context(|| {
            format!(
                "cannot write to {}; try --cache-dir or --no-cache",
                dir.display()
            )
        })?;
        let source = Source::Single(source);
        let cat = build(&source, tmp.as_file_mut(), &dir, opts, Some(stamp))?;
        match &source {
            Source::Single(file) => ensure!(
                cat.stamp == Some(Stamp::read(file)?),
                "capture changed while indexing"
            ),
            #[cfg(unix)]
            Source::Window(_) => unreachable!("opened a single source"),
        }
        let file = if let Some(p) = &sidecar {
            if opts.rebuild {
                tmp.persist(p)?
            } else {
                tmp.persist_noclobber(p)?
            }
        } else {
            tmp.into_file()
        };
        Ok(Self {
            source,
            size: stamp.size,
            file,
            cat,
            path: sidecar,
            reused: false,
        })
    }
}

pub struct Records<'a> {
    reader: Reader<'a>,
    expected: &'a str,
    key: u64,
    hash: blake3::Hasher,
    prev: Option<Segment>,
    size: u64,
}
impl Records<'_> {
    pub fn next(&mut self) -> Result<Option<Segment>> {
        let Some(bytes) = self.reader.read()? else {
            ensure!(
                self.expected.is_empty() || self.hash.finalize().to_hex().as_str() == self.expected,
                "index checksum mismatch; discard results and use --rebuild"
            );
            return Ok(None);
        };
        self.hash.update(bytes);
        let s = Segment::decode(bytes);
        ensure!(
            s.key == self.key
                && self.prev.is_none_or(|v| v <= s)
                && (1..=65535).contains(&s.len)
                && s.pos
                    .checked_add(s.len as u64)
                    .is_some_and(|v| v <= self.size)
                && s.seq.unsigned_abs() < i64::MAX as u64 / 4,
            "bad segment in index; use --rebuild"
        );
        self.prev = Some(s);
        Ok(Some(s))
    }
}

fn build(
    source: &Source,
    out: &mut File,
    dir: &Path,
    opts: &Options,
    stamp: Option<Stamp>,
) -> Result<Catalog> {
    let mut tracker = Tracker::default();
    let mut sorter = Sorter::new(dir, opts)?;
    let stats = source.scan(|p| {
        let (flow, d, seq) = tracker.observe(&p);
        if !p.payload.is_empty() {
            sorter.push(Segment {
                key: flow.key(d),
                seq,
                frame: p.frame,
                pos: p.pos,
                ns: p.ns,
                len: p.payload.len() as u32,
            })?;
        }
        Ok(true)
    })?;
    let flows = tracker.flows;
    let mut ranges = vec![Run::new(0); flows.len() * 2];
    let mut writer = BufWriter::with_capacity(1 << 20, &mut *out);
    writer.write_all(&[0; HEADER as usize])?;
    let mut offset = HEADER;
    let mut prev: Option<usize> = None;
    let mut hash = blake3::Hasher::new();
    sorter.finish(|s| {
        let i = s.key as usize;
        if prev != Some(i) {
            if let Some(old) = prev {
                ranges[old].hash = hash.finalize().to_hex().to_string()
            }
            hash.reset();
            prev = Some(i);
            ranges[i].pos = offset;
        }
        let bytes = s.encode();
        writer.write_all(&bytes)?;
        hash.update(&bytes);
        offset += WIDTH as u64;
        ranges[i].count += 1;
        Ok(())
    })?;
    if let Some(old) = prev {
        ranges[old].hash = hash.finalize().to_hex().to_string()
    }
    let cat = Catalog {
        stamp,
        stats,
        flows,
        ranges,
    };
    if stamp.is_none() {
        writer.flush()?;
        return Ok(cat);
    }
    let bytes = serde_json::to_vec(&cat)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    drop(writer);
    out.rewind()?;
    out.write_all(MAGIC)?;
    out.write_all(&offset.to_le_bytes())?;
    out.write_all(blake3::hash(&bytes).as_bytes())?;
    out.flush()?;
    Ok(cat)
}

fn load(f: &mut File, stamp: &Stamp) -> Result<Catalog> {
    let mut offset = [0; 8];
    let mut checksum = [0; 32];
    f.read_exact(&mut offset)?;
    f.read_exact(&mut checksum)?;
    let offset = u64::from_le_bytes(offset);
    ensure!(
        (HEADER..=f.metadata()?.len()).contains(&offset),
        "invalid directory offset"
    );
    f.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    ensure!(
        blake3::hash(&bytes).as_bytes() == &checksum,
        "directory checksum mismatch"
    );
    let cat: Catalog = serde_json::from_slice(&bytes)?;
    ensure!(
        cat.stamp.as_ref() == Some(stamp),
        "source file metadata changed"
    );
    ensure!(
        cat.ranges.len() == cat.flows.len() * 2
            && cat.flows.iter().enumerate().all(|(i, f)| f.id == i),
        "invalid flow directory"
    );
    let mut pos = HEADER;
    for r in &cat.ranges {
        if r.count > 0 {
            ensure!(r.pos == pos && r.hash.len() == 64, "bad record range");
            pos = r.end().context("index range overflow")?;
        }
    }
    if pos != offset {
        bail!("record size mismatch")
    }
    Ok(cat)
}
