//! Offline directory operations. Take a bounded view of each file and verify
//! every path again before returning results or publishing a slice.
mod batch;
mod catalog;
mod cleanup;
pub use batch::Batch;
pub use cleanup::Cleanup;
pub mod clock;
mod export;
mod preserve;
mod quality;
mod tcp;
pub use preserve::Preserve;
pub use quality::Check;
pub use tcp::{Timed, View};

use crate::{Output, index::Options};
use anyhow::{Context, Result, ensure};
use catalog::{Cache, Entry, Span};
use clap::Args;
use clock::{Query, Window};
use export::Export;
use jiff::tz::TimeZone;
use serde_json::json;
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

#[derive(Args)]
pub struct Input {
    /// A file or directory. Files are recognized by their contents, including tcpdump -W slots.
    path: PathBuf,
    #[command(flatten)]
    read: ReadOptions,
}

#[derive(Args)]
pub struct ReadOptions {
    /// Include subdirectories (do not follow directory entries that are symlinks)
    #[arg(short, long)]
    recursive: bool,
    /// Input/output time zone for timestamps without an explicit offset
    #[arg(
        long,
        default_value = "local",
        allow_hyphen_values = true,
        value_name = "local|UTC|+08:00|Area/City"
    )]
    tz: String,
    /// Accept explicitly reported unreadable captures, missing timestamps and incomplete tails
    #[arg(long)]
    allow_partial: bool,
    /// Accept only an unfinished last record after at least one complete frame
    #[arg(long, conflicts_with = "allow_partial")]
    allow_tail: bool,
    /// Require readable inputs and packet timestamps bracketing the requested window
    #[arg(long, conflicts_with_all = ["allow_partial", "allow_tail"])]
    require_coverage: bool,
    /// Also scan tagged pcapx exports discovered in a directory
    #[arg(long)]
    include_derived: bool,
}
#[derive(Args)]
pub struct Locate {
    #[command(flatten)]
    pub input: Input,
    #[command(flatten)]
    pub query: Query,
    /// List overlapping file ranges without verifying individual frames
    #[arg(long)]
    pub candidates: bool,
}
#[derive(Args)]
pub struct Slice {
    #[command(flatten)]
    input: Input,
    #[command(flatten)]
    query: Query,
    /// New PCAPNG file. Existing files will not be replaced.
    #[arg(short, long)]
    output: PathBuf,
    /// Also export nearby TCP frames of connections active in this window
    #[arg(long)]
    tcp_context: bool,
    /// Maximum context on each side (default 5s)
    #[arg(long, requires="tcp_context",value_parser=clock::duration)]
    context: Option<i64>,
}

struct Row {
    path: PathBuf,
    entry: Box<Entry>,
    hits: u64,
    selected: Option<Span>,
    growing: AtomicBool,
    proof: catalog::Witness,
    show: bool,
}

struct Directory {
    path: PathBuf,
    stamp: (u64, u64, i64, i64, i64, i64),
}
impl Directory {
    fn read(path: PathBuf) -> Result<Self> {
        let m = fs::symlink_metadata(&path)?;
        ensure!(m.is_dir(), "directory changed during enumeration");
        Ok(Self {
            path,
            stamp: (
                m.dev(),
                m.ino(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            ),
        })
    }
}

struct Inventory {
    cache: Cache,
    rows: Vec<Row>,
    dirs: Vec<Directory>,
    ignored: usize,
    errors: usize,
}

fn enumerate(
    root: PathBuf,
    recursive: bool,
    mut visit: impl FnMut(PathBuf, bool) -> Result<()>,
) -> Result<Vec<Directory>> {
    if root.is_file() {
        visit(root, true)?;
        return Ok(vec![]);
    }
    ensure!(
        root.is_dir(),
        "expected a regular capture file or directory"
    );
    let mut pending = vec![root];
    let mut dirs = vec![];
    while let Some(path) = pending.pop() {
        let dir = Directory::read(path)?;
        for entry in
            fs::read_dir(&dir.path).with_context(|| format!("listing {}", dir.path.display()))?
        {
            let entry = entry?;
            let kind = entry.file_type()?;
            if recursive && kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                visit(entry.path(), false)?;
            }
        }
        dirs.push(dir);
    }
    Ok(dirs)
}

// Keep the five-slot path synchronous. Large scans use a bounded number
// of independent readers, then commit results in enumeration order.
fn in_batches<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&[T]) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    if items.len() < 1024 {
        return Ok(vec![work(items)?]);
    }
    let n = thread::available_parallelism().map_or(1, |v| v.get().min(4));
    thread::scope(|scope| {
        let mut tasks = Vec::with_capacity(n);
        for part in items.chunks(items.len().div_ceil(n)) {
            let work = &work;
            tasks.push(thread::Builder::new().spawn_scoped(scope, move || work(part))?);
        }
        tasks
            .into_iter()
            .map(|t| {
                t.join()
                    .map_err(|_| anyhow::anyhow!("time scan worker failed"))?
            })
            .collect()
    })
}

impl Inventory {
    fn add(&mut self, path: PathBuf, result: Result<catalog::Candidate>) -> Result<()> {
        match result.and_then(|c| self.cache.include(c)) {
            Ok(Some(entry)) => self.rows.push(Row {
                path,
                entry,
                hits: 0,
                selected: None,
                growing: AtomicBool::new(false),
                proof: Default::default(),
                show: false,
            }),
            Ok(None) => self.ignored += 1,
            Err(e) => {
                if e.downcast_ref::<io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::NotFound
                    )
                }) {
                    return Err(e)
                        .with_context(|| format!("{} changed during enumeration", path.display()));
                }
                self.errors += 1;
                eprintln!("{}: cannot index capture: {e:#}", path.display());
            }
        }
        Ok(())
    }

    fn build(root: PathBuf, read: &ReadOptions, opts: &Options) -> Result<Self> {
        let recursive = read.recursive;
        let mut inv = Self {
            cache: Cache::new(&root, recursive, opts)?,
            rows: vec![],
            dirs: vec![],
            ignored: 0,
            errors: 0,
        };
        let mut paths = vec![];
        inv.dirs = enumerate(root, recursive, |path, explicit| {
            paths.push((path, explicit));
            Ok(())
        })?;
        let parts = in_batches(&paths, |entries| {
            Ok(entries
                .iter()
                .map(|(p, explicit)| inv.cache.inspect(p, *explicit, read.include_derived))
                .collect::<Vec<_>>())
        })?;
        inv.rows.reserve(paths.len());
        for ((path, _), result) in paths.into_iter().zip(parts.into_iter().flatten()) {
            inv.add(path, result)?;
        }
        let order = |r: &Row| r.entry.table.span.map_or((true, 0), |s| (false, s.min_ns));
        inv.rows
            .sort_unstable_by(|a, b| order(a).cmp(&order(b)).then_with(|| a.path.cmp(&b.path)));
        Ok(inv)
    }

    fn verify(&self, exact: bool) -> Result<()> {
        in_batches(&self.rows, |rows| {
            for row in rows {
                row.growing.store(
                    row.entry
                        .check(&row.path, exact && row.show, &row.proof)
                        .with_context(|| {
                            format!(
                                "{} changed during query; discard the snapshot and retry",
                                row.path.display()
                            )
                        })?,
                    Ordering::Relaxed,
                );
            }
            Ok(())
        })?;
        for dir in &self.dirs {
            ensure!(
                dir.stamp == Directory::read(dir.path.clone())?.stamp,
                "{} changed during query; discard the snapshot and retry",
                dir.path.display()
            );
        }
        Ok(())
    }
}

fn interval(tz: &TimeZone, span: Option<Span>) -> String {
    span.map_or_else(
        || "-".to_owned(),
        |s| {
            format!(
                "{} .. {}",
                clock::display(tz, s.min_ns),
                clock::display(tz, s.max_ns)
            )
        },
    )
}

fn eligible(window: Option<Window>, span: Option<Span>) -> bool {
    window.is_none_or(|w| span.is_some_and(|s| s.intersects(w)))
}

#[derive(Default)]
struct Counts {
    observed: Option<Span>,
    selected: Option<Span>,
    files: usize,
    packets: u64,
    total_bytes: u64,
    matched_bytes: u64,
    skipped_bytes: u64,
    partial: bool,
    tails: usize,
    missing: u64,
    empty_tails: usize,
    growing: usize,
}

impl Inventory {
    fn select(
        &mut self,
        window: Option<Window>,
        candidates: bool,
        mut export: Option<&mut Export>,
    ) -> Result<Counts> {
        let mut counts = Counts {
            partial: self.errors > 0,
            ..Counts::default()
        };
        for row in &mut self.rows {
            let entry = &row.entry;
            let table = &entry.table;
            counts.total_bytes += entry.size();
            if let Some(s) = table.span {
                Span::add(&mut counts.observed, s.min_ns);
                Span::add(&mut counts.observed, s.max_ns);
            }
            if table.partial() {
                counts.partial = true;
                counts.tails += usize::from(table.incomplete);
                counts.empty_tails += usize::from(table.incomplete && table.frames == 0);
                counts.missing += table.missing;
                eprintln!(
                    "{}: incomplete_tail={} missing_timestamps={}; only complete timestamped frames can match",
                    row.path.display(),
                    table.incomplete,
                    table.missing
                );
            }
            if !eligible(window, table.span) {
                continue;
            }
            if let Some(w) = window
                && !candidates
            {
                if let Some(dest) = export.as_mut() {
                    dest.next_source();
                }
                let file = entry.source(&row.path).with_context(|| {
                    format!("opening {} for time filtering", row.path.display())
                })?;
                counts.skipped_bytes += table
                    .visit(
                        &file,
                        Some(w),
                        export.is_some().then_some(&row.proof),
                        |f, ns, _frame| {
                            if let Some(dest) = export.as_mut() {
                                dest.packet(f, ns)?;
                            }
                            row.hits += 1;
                            Span::add(&mut row.selected, ns);
                            Ok(true)
                        },
                    )
                    .with_context(|| format!("filtering {}", row.path.display()))?;
                if row.hits == 0 {
                    continue;
                }
            } else if window.is_none() {
                row.hits = table.frames;
                row.selected = table.span;
            }
            row.show = true;
            if let Some(s) = row.selected {
                Span::add(&mut counts.selected, s.min_ns);
                Span::add(&mut counts.selected, s.max_ns);
            }
            counts.files += 1;
            counts.packets += row.hits;
            counts.matched_bytes += entry.size();
        }

        Ok(counts)
    }
}

impl Row {
    fn growing(&self) -> bool {
        self.growing.load(Ordering::Relaxed)
    }
    fn report(&self, tz: &TimeZone, candidates: bool, out: &mut Output) -> Result<()> {
        let entry = &self.entry;
        let table = &entry.table;
        let state = if table.incomplete {
            "INCOMPLETE_TAIL"
        } else if table.missing > 0 {
            "MISSING_TIME"
        } else if self.growing() {
            "GROWING"
        } else if table.frames == 0 {
            "EMPTY"
        } else {
            "OK"
        };
        let selected = if candidates {
            table.span
        } else {
            self.selected
        };
        let hits = (!candidates).then_some(self.hits);
        let fields = json!({
            "path":self.path.to_string_lossy(),"size":entry.size(),"span":table.span,
            "frames":table.frames,"backwards":table.backwards,"missing":table.missing,
            "shortened":table.shortened,"incomplete_tail":table.incomplete,"growing":self.growing(),
            "status":state,"selected":selected,"matches":hits
        });
        out.row(
            "time_file",
            fields,
            format_args!(
                "{}  {}  {} bytes  {}  {}{}{}",
                self.path.display(),
                interval(tz, selected),
                entry.size(),
                state,
                hits.map_or_else(
                    || "candidate".into(),
                    |n| format!("{n}/{} frames", table.frames)
                ),
                if table.backwards > 0 {
                    "  OUT_OF_ORDER"
                } else {
                    ""
                },
                if table.shortened > 0 {
                    "  SHORT_CAPTURE"
                } else {
                    ""
                },
            ),
        )
    }
}

impl Input {
    pub fn run(
        &self,
        query: Option<&Query>,
        candidates: bool,
        output: Option<&Path>,
        opts: &Options,
        out: &mut Output,
    ) -> Result<()> {
        let tz = clock::zone(&self.read.tz)?;
        let window = query.map(|q| q.window(&tz)).transpose()?;
        let root = fs::canonicalize(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        let mut export = output.map(Export::new).transpose()?;
        let mut inv = Inventory::build(root, &self.read, opts)?;
        let mut counts = inv.select(window, candidates, export.as_mut())?;
        // Flush all output before testing the snapshot again. Unpublished
        // NamedTempFiles are removed on any error, including a rotation race.
        let staged = export.map(Export::finish).transpose()?;
        inv.verify(window.is_some() && !candidates)?;
        counts.growing = inv.rows.iter().filter(|r| r.growing()).count();
        inv.cache.save(inv.rows.iter().map(|r| r.entry.as_ref()))?;
        let coverage = quality::Coverage::new(window, counts.observed);
        coverage.warn(&tz, counts.observed);
        self.read
            .validate(&counts, inv.errors, &coverage, output.is_some())?;
        if counts.growing != 0 {
            eprintln!(
                "{} growing file(s): bounded to the initial size of each file",
                counts.growing
            );
        }
        let mut output_bytes = None;
        if let (Some(tmp), Some(dest)) = (staged, output) {
            ensure!(
                counts.packets > 0,
                "no packets in this window; no output created"
            );
            output_bytes = Some(tmp.as_file().metadata()?.len());
            tmp.persist_noclobber(dest)
                .with_context(|| format!("publishing {} without overwriting", dest.display()))?;
        }
        if let Some(w) = window {
            out.row(
                "time_window",
                json!(w),
                format_args!(
                    "window [{} .. {})",
                    clock::display(&tz, w.from_ns),
                    clock::display(&tz, w.to_ns)
                ),
            )?;
        }
        for row in inv.rows.iter().filter(|r| r.show) {
            row.report(&tz, candidates, out)?;
        }
        let label = if candidates {
            "candidates"
        } else if window.is_some() {
            "matched"
        } else {
            "timeline"
        };
        let packets = (!candidates).then_some(counts.packets);
        let duration = counts.observed.map(|s| s.max_ns.abs_diff(s.min_ns));
        let fields = json!({
            "mode":label,"files":inv.rows.len(),"bytes":counts.total_bytes,"observed":counts.observed,
            "duration_ns":duration,"outside_observed":coverage.outside,"coverage":coverage,
            "selected":counts.selected,"selected_files":counts.files,
            "selected_bytes":counts.matched_bytes,"matches":packets,"partial":counts.partial,
            "growing":counts.growing,"skipped_block_bytes":counts.skipped_bytes,"errors":inv.errors,"ignored":inv.ignored,
            "derived_skipped":inv.cache.derived,"incomplete_tails":counts.tails,"missing_timestamps":counts.missing,
            "reused":inv.cache.reused,"scanned":inv.cache.scanned,"output":output.map(|p|p.to_string_lossy()),
            "output_bytes":output_bytes,
        });
        let detail = match (output, output_bytes, duration) {
            (Some(p), Some(n), _) => format!(" output={} ({n} bytes)", p.display()),
            (_, _, Some(ns)) if window.is_none() => format!(
                " duration={}.{:09}s",
                ns / 1_000_000_000,
                ns % 1_000_000_000
            ),
            _ => String::new(),
        };
        out.row("time_summary",fields,format_args!(
            "{label} files={}/{} source_bytes={}/{} frames={} scanned={} reused={} growing={} partial={} errors={} ignored={} derived_skipped={} coverage={}{}",
            counts.files,inv.rows.len(),counts.matched_bytes,counts.total_bytes,
            packets.map_or_else(||"-".into(),|n|n.to_string()),inv.cache.scanned,inv.cache.reused,
            counts.growing,counts.partial,inv.errors,inv.ignored,inv.cache.derived,coverage.status,detail,
        ))
    }
}
