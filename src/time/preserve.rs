//! A failed or interrupted rescue must not invalidate already saved parts.
//! Checkpoint only complete matching packets, never hard-link a live ring slot.
use super::{
    Counts, Export, Input, Output, Query, Span, Window,
    catalog::{self, Fingerprint, Probe},
    clock, enumerate,
    quality::Coverage,
};
use crate::{capture, file_io::Stamp};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

#[derive(Args)]
pub struct Preserve {
    #[command(flatten)]
    input: Input,
    #[command(flatten)]
    query: Query,
    /// A new private directory outside the capture tree
    #[arg(short, long)]
    output: PathBuf,
    /// Wait at most this long for a future window end, after starting rescue
    #[arg(long, default_value="30s", value_parser=clock::duration)]
    wait: i64,
    /// Rescan interval while waiting (minimum 10ms)
    #[arg(long, default_value="250ms", value_parser=clock::duration)]
    poll: i64,
}

fn digest(mut file: &File, size: u64) -> Result<blake3::Hash> {
    file.rewind()?;
    let mut hash = blake3::Hasher::new();
    let mut bounded = file.take(size);
    hash.update_reader(&mut bounded)?;
    ensure!(
        bounded.limit() == 0,
        "file truncated while reading a bounded prefix"
    );
    Ok(hash.finalize())
}

struct Seen {
    id: Fingerprint,
    digest: blake3::Hash,
    frames: u64,
    incomplete: bool,
    generation: u64,
}

#[derive(Serialize)]
struct Part {
    name: String,
    path: String,
    generation: u64,
    first_source_frame: u64,
    last_source_frame: u64,
    selected: Span,
    packets: u64,
    output_first_frame: Option<u64>,
    blake3: String,
}

struct Rescue {
    window: Window,
    dir: PathBuf,
    journal: File,
    seen: HashMap<PathBuf, Seen>,
    parts: Vec<Part>,
    errors: usize,
    rotations: usize,
    growing: usize,
    orphan_tails: usize,
    orphan_empty_tails: usize,
    missing: u64,
    observed: Option<Span>,
    selected: Option<Span>,
    packets: u64,
}

fn log(file: &mut File, event: &Value) -> Result<()> {
    serde_json::to_writer(&mut *file, event)?;
    file.write_all(b"\n")?;
    Ok(())
}

impl Rescue {
    fn problem(&mut self, path: &Path, e: anyhow::Error) -> Result<()> {
        self.errors += 1;
        eprintln!("{}: rescue incomplete: {e:#}", path.display());
        log(
            &mut self.journal,
            &json!({"type":"input_error","path":path.to_string_lossy(),"error":format!("{e:#}")}),
        )
    }

    // A cheap look at one complete timestamp orders the emergency reads.
    // It never excludes a file: a later packet may have an earlier timestamp.
    fn priority(
        &self,
        path: &Path,
        explicit: bool,
        derived: bool,
    ) -> Result<Option<(i64, Fingerprint)>> {
        let Probe::Capture(file, id) = catalog::probe(path, explicit, derived)? else {
            ensure!(
                !self.seen.contains_key(path),
                "capture replaced by a different file type"
            );
            return Ok(None);
        };
        if self.seen.get(path).is_some_and(|old| old.id == id) {
            return Ok(None);
        }
        let mut first = None;
        let result = capture::frames::<true>(&file, id.stamp.size, &[], |f| {
            first = f.ns;
            Ok(first.is_none())
        });
        if let Err(e) = result
            && !e.is::<capture::Incomplete>()
        {
            return Err(e);
        }
        Ok(Some((first.unwrap_or(i64::MAX), id)))
    }

    fn sweep(&mut self, root: &Path, cmd: &Preserve) -> Result<()> {
        let read = &cmd.input.read;
        let mut pending = Vec::new();
        let mut absent: HashSet<_> = self.seen.keys().cloned().collect();
        let dirs = enumerate(root.to_owned(), read.recursive, |path, explicit| {
            absent.remove(&path);
            match self.priority(&path, explicit, read.include_derived) {
                Ok(Some((t, id))) => pending.push((t, path, explicit, id)),
                Ok(None) => {}
                Err(e) => self.problem(&path, e)?,
            }
            Ok(())
        })?;
        for path in absent {
            if let Some(old) = self.seen.remove(&path) {
                self.orphan_tails += usize::from(old.incomplete);
                self.orphan_empty_tails += usize::from(old.incomplete && old.frames == 0);
                self.problem(
                    &path,
                    anyhow::anyhow!("previously observed path disappeared"),
                )?;
            }
        }
        pending.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, path, explicit, id) in pending {
            if let Err(e) = self.freeze(&path, explicit, read.include_derived, id) {
                self.problem(&path, e)?;
            }
        }
        for d in dirs {
            let after = super::Directory::read(d.path.clone())?;
            if after.stamp != d.stamp {
                self.problem(
                    &d.path,
                    anyhow::anyhow!("directory changed during rescue sweep"),
                )?;
            }
        }
        self.journal.sync_data()?;
        Ok(())
    }

    fn freeze(
        &mut self,
        path: &Path,
        explicit: bool,
        include_derived: bool,
        queued: Fingerprint,
    ) -> Result<()> {
        let Probe::Capture(file, id) = catalog::probe(path, explicit, include_derived)? else {
            bail!("source changed before rescue");
        };
        let size = id.stamp.size;
        let replaced_in_queue = !queued.still_present(&file, &id)?;
        let previous = self.seen.get(path);
        // Appending can complete the previous partial record. Skip by complete
        // frame count, not by byte position, and only after proving the prefix.
        let old_size = previous.map_or(0, |p| p.id.stamp.size);
        let mut hasher = blake3::Hasher::new();
        let boundary = old_size.min(size);
        let mut first = (&file).take(boundary);
        hasher.update_reader(&mut first)?;
        ensure!(first.limit() == 0, "short source prefix");
        let append = previous.is_some_and(|p| size >= old_size && hasher.finalize() == p.digest);
        let mut rest = (&file).take(size - boundary);
        hasher.update_reader(&mut rest)?;
        ensure!(rest.limit() == 0, "short source suffix");
        let hash = hasher.finalize();
        let skip = previous.filter(|_| append).map_or(0, |p| p.frames);
        let generation = previous.map_or(1, |p| p.generation + u64::from(!append));
        let name = format!("part-{:06}.pcapng", self.parts.len() + 1);
        let part_path = self.dir.join("parts").join(&name);
        let mut export = None;
        let (mut selected, mut observed) = (None, None);
        let (mut frames, mut packets, mut missing) = (0u64, 0u64, 0u64);
        let (mut start, mut end) = (0, 0);
        let scan = capture::frames::<false>(&file, size, &[], |f| {
            frames += 1;
            if frames <= skip {
                return Ok(true);
            }
            let Some(ns) = f.ns else {
                missing += 1;
                return Ok(true);
            };
            Span::add(&mut observed, ns);
            if self.window.contains(ns) {
                if export.is_none() {
                    start = frames;
                    export = Some(Export::new(&part_path)?);
                }
                export.as_mut().unwrap().packet(&f, ns)?;
                Span::add(&mut selected, ns);
                packets += 1;
                end = frames;
            }
            Ok(true)
        });
        let incomplete = match scan {
            Ok(_) => false,
            Err(e) if e.is::<capture::Incomplete>() => true,
            Err(e) => return Err(e),
        };
        let staged = export.map(Export::finish).transpose()?;
        let after = Stamp::from_metadata(&fs::symlink_metadata(path)?)?;
        let grew = after.grew_from(&id.stamp);
        if after != id.stamp {
            ensure!(
                grew && Stamp::read(&file)?.grew_from(&id.stamp)
                    && digest(&file, size)? == hash
                    && Stamp::from_metadata(&fs::symlink_metadata(path)?)?.grew_from(&id.stamp),
                "source replaced or rewritten before checkpoint"
            );
        }
        if replaced_in_queue || (previous.is_some() && !append) {
            self.rotations += 1;
        }
        if !append && let Some(p) = previous {
            self.orphan_tails += usize::from(p.incomplete);
            self.orphan_empty_tails += usize::from(p.incomplete && p.frames == 0);
        }
        if let (Some(tmp), Some(span)) = (staged, selected) {
            let len = tmp.as_file().metadata()?.len();
            let checksum = digest(tmp.as_file(), len)?.to_hex().to_string();
            tmp.as_file().sync_all()?;
            tmp.persist_noclobber(&part_path)?;
            File::open(part_path.parent().unwrap())?.sync_all()?;
            self.parts.push(Part {
                name,
                path: path.to_string_lossy().into_owned(),
                generation,
                selected: span,
                packets,
                first_source_frame: start,
                last_source_frame: end,
                output_first_frame: None,
                blake3: checksum,
            });
            self.packets += packets;
            Span::add(&mut self.selected, span.min_ns);
            Span::add(&mut self.selected, span.max_ns);
        }
        if let Some(span) = observed {
            Span::add(&mut self.observed, span.min_ns);
            Span::add(&mut self.observed, span.max_ns);
        }
        self.missing += missing;
        self.growing += usize::from(grew);
        log(
            &mut self.journal,
            &json!({
                "type":"snapshot","path":path.to_string_lossy(),"stamp":id.stamp,"generation":generation,
                "prefix_blake3":hash.to_hex().as_str(),"append":append,"complete_frames":frames,
                "already_scanned":skip,"incomplete_tail":incomplete,"growing":grew,"missing_timestamps":missing,
                "replaced_in_queue":replaced_in_queue,
                "new_observed":observed,"selected":selected,"matches":packets,
                "part":if packets>0 {self.parts.last()} else {None}
            }),
        )?;
        if packets > 0 {
            self.journal.sync_data()?;
        }
        self.seen.insert(
            path.into(),
            Seen {
                id,
                digest: hash,
                frames,
                incomplete,
                generation,
            },
        );
        Ok(())
    }

    fn merge(&mut self, target: &Path) -> Result<String> {
        self.parts.sort_by_key(|part| part.selected.min_ns);
        let mut export = Export::new(target)?;
        let mut frames = 0;
        for part in &mut self.parts {
            let prior = frames;
            part.output_first_frame = Some(prior + 1);
            let file = catalog::open(&self.dir.join("parts").join(&part.name))?;
            let stamp = Stamp::read(&file)?;
            ensure!(
                digest(&file, stamp.size)?.to_hex().as_str() == part.blake3,
                "checkpoint {} changed before merge",
                part.name
            );
            export.next_source();
            capture::frames::<false>(&file, stamp.size, &[], |f| {
                export.packet(&f, f.ns.context("missing checkpoint timestamp")?)?;
                frames += 1;
                Ok(true)
            })?;
            ensure!(
                Stamp::read(&file)? == stamp && frames - prior == part.packets,
                "checkpoint {} changed during merge",
                part.name
            );
        }
        let tmp = export.finish()?;
        let hash = digest(tmp.as_file(), tmp.as_file().metadata()?.len())?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(target)?;
        Ok(hash.to_hex().to_string())
    }
}

pub(super) fn new_output(root: &Path, destination: &Path) -> Result<PathBuf> {
    let parent = destination
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)
        .with_context(|| format!("opening output parent {}", parent.display()))?;
    ensure!(
        !parent.starts_with(root),
        "output must be outside the input directory"
    );
    let dest = parent.join(
        destination
            .file_name()
            .context("expected a new output directory name")?,
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dest)
        .with_context(|| {
            format!(
                "creating {} (refusing to reuse a directory)",
                dest.display()
            )
        })?;
    Ok(dest)
}

pub(super) fn save_json(dir: &Path, name: &str, data: &Value) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(tmp.as_file_mut(), data)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(dir.join(name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

impl Preserve {
    pub fn run(&self, out: &mut Output) -> Result<()> {
        let read = &self.input.read;
        let tz = clock::zone(&read.tz)?;
        let window = self.query.window(&tz)?;
        ensure!(self.poll >= 10_000_000, "--poll must be at least 10ms");
        let root = fs::canonicalize(&self.input.path)?;
        ensure!(
            root.is_file() || root.is_dir(),
            "expected a regular file or directory"
        );
        let start = Instant::now();
        let now = i64::try_from(jiff::Timestamp::now().as_nanosecond())?;
        let remaining = window.to_ns.saturating_sub(now).max(0);
        let budget = Duration::from_nanos(remaining.min(self.wait) as u64);
        let dir = new_output(&root, &self.output)?;
        fs::create_dir(dir.join("parts"))?;
        let mut journal = File::create_new(dir.join("journal.ndjson"))?;
        log(
            &mut journal,
            &json!({"type":"start","input":root.to_string_lossy(),"window":window,"start_ns":now,
            "version":env!("CARGO_PKG_VERSION")}),
        )?;
        journal.sync_all()?;
        let mut rescue = Rescue {
            window,
            dir: dir.clone(),
            journal,
            seen: HashMap::new(),
            parts: vec![],
            errors: 0,
            rotations: 0,
            growing: 0,
            orphan_tails: 0,
            orphan_empty_tails: 0,
            missing: 0,
            observed: None,
            selected: None,
            packets: 0,
        };
        let mut sweeps = 0;
        loop {
            // Always do the first read immediately. A sweep started before the
            // deadline is followed by one last rescan at/after the deadline.
            let last = start.elapsed() >= budget;
            sweeps += 1;
            if let Err(e) = rescue.sweep(&root, self) {
                rescue.problem(&root, e)?;
            }
            if last {
                break;
            }
            let pause = budget
                .saturating_sub(start.elapsed())
                .min(Duration::from_nanos(self.poll as u64));
            if !pause.is_zero() {
                std::thread::sleep(pause);
            }
        }
        let tails = rescue.orphan_tails + rescue.seen.values().filter(|f| f.incomplete).count();
        let empty_tails = rescue.orphan_empty_tails
            + rescue
                .seen
                .values()
                .filter(|f| f.incomplete && f.frames == 0)
                .count();
        let wait_limited = remaining > self.wait && start.elapsed().as_nanos() < remaining as u128;
        let counts = Counts {
            observed: rescue.observed,
            selected: rescue.selected,
            packets: rescue.packets,
            missing: rescue.missing,
            tails,
            empty_tails,
            partial: tails > 0 || rescue.missing > 0 || rescue.errors > 0,
            ..Counts::default()
        };
        let coverage = Coverage::new(Some(window), rescue.observed);
        coverage.warn(&tz, rescue.observed);
        if rescue.rotations > 0 || wait_limited {
            eprintln!(
                "rescue: rotations={} wait_limited={wait_limited}. Packets between snapshots or beyond the wait limit may be unavailable",
                rescue.rotations
            );
        }
        let validation = read
            .validate(&counts, rescue.errors, &coverage, true)
            .and_then(|()| {
                ensure!(
                    !read.require_coverage || (rescue.rotations == 0 && !wait_limited),
                    "--require-coverage cannot verify a rotated or time-limited rescue"
                );
                Ok(())
            });
        let output = dir.join("fault.pcapng");
        let checksum = if rescue.packets != 0 && validation.is_ok() {
            Some(rescue.merge(&output)?)
        } else {
            None
        };
        let fields = json!({
            "version":env!("CARGO_PKG_VERSION"),"input":root.to_string_lossy(),"window":window,
            "observed":rescue.observed,"selected":rescue.selected,"coverage":coverage,
            "outside_observed":coverage.outside,"matches":rescue.packets,"sweeps":sweeps,
            "elapsed_ms":start.elapsed().as_millis(),"wait_limited":wait_limited,
            "rotations":rescue.rotations,"rotation_risk":rescue.rotations>0,
            "errors":rescue.errors,"partial":counts.partial,"incomplete_tails":tails,
            "missing_timestamps":rescue.missing,"growing_snapshots":rescue.growing,
            "output":checksum.as_ref().map(|_|output.to_string_lossy()),"blake3":checksum,
            "parts":rescue.parts,"journal":"journal.ndjson","published":checksum.is_some(),
        });
        save_json(&dir, "manifest.json", &fields)?;
        if checksum.is_some() {
            for part in &rescue.parts {
                fs::remove_file(dir.join("parts").join(&part.name))?;
            }
            fs::remove_dir(dir.join("parts"))?;
        }
        out.row("preserve_summary",fields,format_args!(
            "preserve {} frames={} parts={} sweeps={sweeps} rotations={} wait_limited={wait_limited} coverage={} partial={} errors={} published={}",
            dir.display(),rescue.packets,rescue.parts.len(),rescue.rotations,coverage.status,
            counts.partial,rescue.errors,checksum.is_some()
        ))?;
        validation.context("rescue incomplete, verified checkpoints retained under parts/")?;
        ensure!(rescue.packets > 0, "no matching packets, see manifest.json");
        Ok(())
    }
}
