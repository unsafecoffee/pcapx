//! Virtual concatenation of time-selected captures. The external TCP sorter
//! stores logical offsets; only the referenced original file is read for payload.
use super::{
    Counts, Inventory, Options, Output, Query, ReadOptions, Window, clock, quality::Coverage,
};
use crate::{
    Index, Payload, Track,
    capture::{Frame, Stats},
    file_io::read_at,
    flow::Tracker,
    packet,
    packet::Packet,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde_json::json;
use std::{
    cell::RefCell,
    collections::HashSet,
    fs::{self, File},
    path::Path,
};

#[derive(Args)]
pub struct Timed {
    #[command(flatten)]
    read: ReadOptions,
    #[command(flatten)]
    query: Query,
    /// Look beyond each edge for a split TCP match (default 5s, 0s disables)
    #[arg(long, value_parser=clock::duration)]
    context: Option<i64>,
}

impl Timed {
    pub fn zone(&self) -> Result<jiff::tz::TimeZone> {
        clock::zone(&self.read.tz)
    }
    pub fn open(&self, path: &Path, opts: &Options, raw: bool) -> Result<Option<Box<View>>> {
        let timed = self.query.at_present();
        ensure!(
            self.context.is_none() || (timed && !raw),
            "--context needs a time window and reassembled search"
        );
        if !timed && !path.is_dir() {
            ensure!(
                !self.read.recursive
                    && !self.read.allow_tail
                    && !self.read.allow_partial
                    && !self.read.require_coverage
                    && !self.read.include_derived,
                "directory options on a single file require a time window"
            );
            return Ok(None);
        }
        let tz = self.zone()?;
        let window = self.query.optional(&tz)?;
        let context = if raw {
            0
        } else {
            self.context.unwrap_or(5_000_000_000)
        };
        View::open(path, &self.read, window, context, opts).map(Some)
    }
}

// frame and pos refer to the start of the entire file, before skipping any
// blocks. Skipping 50,000 frames must not renumber a match as frame 1.
struct FileBase {
    row: usize,
    frame: u64,
    pos: u64,
}

pub struct View {
    inv: Inventory,
    slots: Vec<FileBase>,
    current: RefCell<Option<(usize, File)>>,
    pub size: u64,
    pub window: Option<Window>,
    expanded: Option<Window>,
    coverage: Coverage,
    counts: Counts,
}

impl View {
    pub(super) fn open(
        path: &Path,
        read: &ReadOptions,
        window: Option<Window>,
        context: i64,
        opts: &Options,
    ) -> Result<Box<Self>> {
        let root = fs::canonicalize(path).with_context(|| format!("opening {}", path.display()))?;
        let mut inv = Inventory::build(root, read, opts)?;
        let expanded = window.map(|w| Window {
            from_ns: w.from_ns.saturating_sub(context),
            to_ns: w.to_ns.saturating_add(context),
        });
        let counts = inv.select(expanded, true, None)?;
        let coverage = Coverage::new(window, counts.observed);
        coverage.warn(&clock::zone(&read.tz)?, counts.observed);
        read.validate(&counts, inv.errors, &coverage, true)?;
        Self::from_inventory(inv, counts, window, expanded, coverage)
    }

    pub(super) fn from_inventory(
        inv: Inventory,
        counts: Counts,
        window: Option<Window>,
        expanded: Option<Window>,
        coverage: Coverage,
    ) -> Result<Box<Self>> {
        let (mut size, mut frame) = (0u64, 0u64);
        let mut slots = Vec::with_capacity(counts.files);
        for (i, row) in inv.rows.iter().enumerate() {
            if !row.show || row.entry.table.frames == 0 {
                continue;
            }
            slots.push(FileBase {
                row: i,
                frame,
                pos: size,
            });
            size = size
                .checked_add(row.entry.size())
                .context("combined file size overflow")?;
            frame = frame
                .checked_add(row.entry.table.frames)
                .context("combined frame count overflow")?;
        }
        Ok(Box::new(Self {
            inv,
            slots,
            current: RefCell::new(None),
            size,
            window,
            expanded,
            coverage,
            counts,
        }))
    }

    fn frames(
        &self,
        mut visit: impl FnMut(&Frame<'_>, i64, u64, u64, usize) -> Result<bool>,
    ) -> Result<()> {
        let mut more = true;
        for base in &self.slots {
            let row = &self.inv.rows[base.row];
            let file = row.entry.source(&row.path)?;
            row.entry
                .table
                .visit(&file, self.expanded, Some(&row.proof), |f, ns, n| {
                    more = visit(f, ns, base.frame + n, base.pos + f.pos, base.row)?;
                    Ok(more)
                })
                .with_context(|| format!("selecting TCP window from {}", row.path.display()))?;
            if !more {
                break;
            }
        }
        Ok(())
    }

    pub fn scan(&self, mut visit: impl FnMut(Packet) -> Result<bool>) -> Result<Stats> {
        let mut stats = Stats {
            format: "capture_set".to_owned(),
            ..Default::default()
        };
        self.frames(|f, _, frame, offset, _| stats.packet(f, offset, frame, &mut visit))?;
        Ok(stats)
    }

    pub fn read(
        &self,
        bytes: &mut Vec<u8>,
        pos: u64,
        minimum: usize,
        preferred: usize,
    ) -> Result<()> {
        let i = self
            .slots
            .partition_point(|b| b.pos <= pos)
            .checked_sub(1)
            .context("no source for offset")?;
        let base = &self.slots[i];
        let row = &self.inv.rows[base.row];
        let offset = pos - base.pos;
        let size = row
            .entry
            .size()
            .saturating_sub(offset)
            .min(preferred as u64) as usize;
        ensure!(minimum <= size, "segment crosses a capture file boundary");
        let mut current = self.current.borrow_mut();
        if current.as_ref().is_none_or(|(k, _)| *k != i) {
            *current = Some((i, row.entry.source(&row.path)?));
        }
        bytes.resize(size, 0);
        read_at(&current.as_ref().unwrap().1, bytes, offset)?;
        Ok(())
    }

    pub fn origin(&self, frame: u64) -> Result<(&Path, u64, u64)> {
        let i = self
            .slots
            .partition_point(|b| b.frame < frame)
            .checked_sub(1)
            .context("missing source frame")?;
        let base = &self.slots[i];
        let row = &self.inv.rows[base.row];
        ensure!(
            frame - base.frame <= row.entry.table.frames,
            "invalid source frame number"
        );
        Ok((&row.path, frame - base.frame, base.pos))
    }

    pub fn verify(&self) -> Result<()> {
        self.inv.verify(true)
    }

    pub fn report(&self, out: &mut Output) -> Result<()> {
        self.inv
            .cache
            .save(self.inv.rows.iter().map(|r| r.entry.as_ref()))?;
        let growing = self.inv.rows.iter().filter(|r| r.growing()).count();
        out.row("capture_set",json!({
            "window":self.window,"read_window":self.expanded,"observed":self.counts.observed,
            "coverage":self.coverage,"files":self.inv.rows.len(),"candidates":self.slots.len(),
            "partial":self.counts.partial,"errors":self.inv.errors,"growing":growing,
            "derived_skipped":self.inv.cache.derived,"scanned":self.inv.cache.scanned,"reused":self.inv.cache.reused
        }),format_args!("capture set files={}/{} coverage={} partial={} growing={growing} errors={} scanned={} reused={}",
            self.slots.len(),self.inv.rows.len(),self.coverage.status,self.counts.partial,self.inv.errors,self.inv.cache.scanned,self.inv.cache.reused))
    }
    pub fn partial(&self) -> bool {
        self.counts.partial
    }
}

#[derive(Default, serde::Serialize)]
pub(super) struct Integrity {
    streams: usize,
    frames: u64,
    skipped: u64,
    gaps: u64,
    gap_bytes: u64,
    truncated: u64,
    repeat_bytes: u64,
    conflict_bytes: u64,
    ambiguous_directions: usize,
    streams_without_syn: usize,
}

impl Integrity {
    pub fn report(&self, out: &mut Output) -> Result<()> {
        out.row("tcp_quality",json!(self),format_args!(
            "tcp streams={} frames={} gaps={} gap_bytes={} repeated={} conflicts={} truncated={} skipped={} ambiguous_directions={} without_syn={} (observed sequences only)",
            self.streams,self.frames,self.gaps,self.gap_bytes,self.repeat_bytes,self.conflict_bytes,self.truncated,self.skipped,self.ambiguous_directions,self.streams_without_syn
        ))
    }
}

pub(super) fn integrity(index: &Index) -> Result<Integrity> {
    let mut data = Payload::new(&index.source)?;
    let mut sum = Integrity {
        streams: index.flows().len(),
        frames: index.stats().tcp,
        skipped: index.stats().skipped(),
        ..Default::default()
    };
    for flow in index.flows() {
        sum.streams_without_syn += usize::from(flow.sides.iter().all(|s| s.isn.is_none()));
        for (d, side) in flow.sides.iter().enumerate() {
            let mut track = Track::new(index.records(flow.key(d)), side.start, side.end, 0)?;
            while track.next(&mut data)?.is_some() {}
            sum.gaps += track.metrics.gaps;
            sum.gap_bytes += track.metrics.gap_bytes;
            sum.repeat_bytes += track.metrics.repeat_bytes;
            sum.conflict_bytes += track.metrics.conflict_bytes;
            sum.truncated += side.truncated;
            sum.ambiguous_directions += usize::from(side.ambiguous_seq);
        }
    }
    index.check_source()?;
    Ok(sum)
}

impl super::Slice {
    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        if !self.tcp_context {
            return self
                .input
                .run(Some(&self.query), false, Some(&self.output), opts, out);
        }
        let read = &self.input.read;
        let window = self.query.window(&clock::zone(&read.tz)?)?;
        let mut export = super::Export::new(&self.output)?;
        let view = View::open(
            &self.input.path,
            read,
            Some(window),
            self.context.unwrap_or(5_000_000_000),
            opts,
        )?;
        // Resolve the actual connection generation, including SYNs before
        // and after the requested window. A tuple alone may be reused.
        let mut active = HashSet::new();
        let mut tracker = Tracker::default();
        view.scan(|p| {
            let (flow, _, _) = tracker.observe(&p);
            if p.ns.is_some_and(|ns| window.contains(ns)) {
                active.insert(flow.id);
            }
            Ok(true)
        })?;
        drop(tracker);
        let mut tracker = Tracker::default();
        let (mut exact, mut before, mut after) = (0u64, 0u64, 0u64);
        let (mut previous, mut selected, mut files) = (None, None, 0);
        view.frames(|f, ns, frame, pos, row| {
            let same = packet::decode(f.link, f.data, pos, frame, Some(ns))
                .is_ok_and(|p| active.contains(&tracker.observe(&p).0.id));
            if window.contains(ns) {
                exact += 1;
            } else if !same {
                return Ok(true);
            } else if ns < window.from_ns {
                before += 1;
            } else {
                after += 1;
            }
            if previous != Some(row) {
                export.next_source();
                previous = Some(row);
                files += 1;
            }
            super::Span::add(&mut selected, ns);
            export.packet(f, ns)?;
            Ok(true)
        })?;
        let staged = export.finish()?;
        ensure!(exact > 0, "no packets in this window; no output created");
        // Audit the actual bytes that would be published, not unrelated
        // connections in the expanded search interval.
        let temporary = Options {
            cache_dir: None,
            rebuild: false,
            no_cache: true,
            sort_mib: opts.sort_mib,
        };
        let audit = integrity(&Index::open(staged.path(), &temporary)?)?;
        view.verify()?;
        view.report(out)?;
        let size = staged.as_file().metadata()?.len();
        staged
            .persist_noclobber(&self.output)
            .with_context(|| format!("publishing {} without overwriting", self.output.display()))?;
        audit.report(out)?;
        out.row("time_summary",json!({
            "mode":"tcp_context","window":window,"read_window":view.expanded,"selected":selected,
            "selected_files":files,"files":view.inv.rows.len(),"matches":exact,"context_before":before,
            "context_after":after,"context_packets":before+after,"exported":exact+before+after,
            "context_streams":active.len(),"output_bytes":size,"output":self.output.to_string_lossy(),
            "partial":view.counts.partial,"outside_observed":view.coverage.outside,"coverage":view.coverage,
            "errors":view.inv.errors,"gaps":audit.gaps,"gap_bytes":audit.gap_bytes
        }),format_args!(
            "tcp_context exact={exact} before={before} after={after} streams={} exported={} output={} ({size} bytes)",
            active.len(),exact+before+after,self.output.display()
        ))
    }
}
