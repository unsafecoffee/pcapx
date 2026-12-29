use crate::{
    Filter, Output,
    flow::{DIR, Flow, Tracker},
    index::{Index, Options, Segment, Source},
    stream::{Payload, Track},
};
use aho_corasick::AhoCorasick;
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use memchr::memmem;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader},
    path::PathBuf,
};

#[derive(Clone, Copy, ValueEnum)]
enum Endian {
    Be,
    Le,
    Both,
}

#[derive(Args)]
pub struct Search {
    pub file: PathBuf,
    #[cfg(unix)]
    #[command(flatten)]
    pub timed: crate::time::Timed,
    /// Unsigned ID, decimal or 0x-prefixed. Use u32 when it fits, else u64.
    #[arg(long = "id")]
    ids: Vec<String>,
    /// Hex bytes, e.g. 1234abcd or 12:34:ab:cd (repeatable)
    #[arg(long)]
    hex: Vec<String>,
    /// Literal UTF-8 bytes (repeatable)
    #[arg(long, visible_alias = "ascii")]
    text: Vec<String>,
    /// Unsigned decimal or 0x-prefixed 32-bit integer (repeatable)
    #[arg(long = "u32")]
    int32: Vec<String>,
    /// Unsigned decimal or 0x-prefixed 64-bit integer (repeatable)
    #[arg(long = "u64")]
    int64: Vec<String>,
    /// Byte order for all integer patterns
    #[arg(long, value_enum, default_value = "both")]
    endian: Endian,
    /// One hex, text:..., u32:... or u64:... pattern per line; # comments
    #[arg(long)]
    patterns: Option<PathBuf>,
    /// Single-pass packet search; count repeats, never cross frame boundaries
    #[arg(long)]
    raw: bool,
    #[command(flatten)]
    filter: Filter,
    /// Include matches whose first byte was observed at/after this epoch ns
    #[arg(long)]
    from_ns: Option<i64>,
    /// Exclude matches whose first byte was observed at/after this epoch ns
    #[arg(long)]
    to_ns: Option<i64>,
    /// Show counts per unique byte string instead of individual hits
    #[arg(long)]
    count: bool,
    /// Maximum hit rows to print; always count all matches unless --stop-after
    #[arg(long, default_value_t = 100)]
    limit: u64,
    /// Stop raw scanning immediately after this many hits (partial statistics)
    #[arg(long,requires="raw",value_parser=clap::value_parser!(u64).range(1..))]
    stop_after: Option<u64>,
}

#[derive(Default)]
struct Patterns {
    seen: HashSet<Vec<u8>>,
    needles: Vec<Vec<u8>>,
    labels: Vec<String>,
    total: usize,
}
impl Patterns {
    fn add(&mut self, bytes: Vec<u8>, label: String) -> Result<()> {
        ensure!(
            (1..=65536).contains(&bytes.len()),
            "patterns must be 1..65536 bytes"
        );
        if self.seen.insert(bytes.clone()) {
            self.total += bytes.len();
            ensure!(
                self.total <= 16 << 20 && self.needles.len() < 250_000,
                "pattern set exceeds 16 MiB or 250000 distinct byte strings"
            );
            self.needles.push(bytes);
            self.labels.push(label);
        }
        Ok(())
    }
    fn hex(&mut self, s: &str) -> Result<()> {
        let compact: String = s
            .trim()
            .trim_start_matches("0x")
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && !matches!(c, ':' | '-'))
            .collect();
        ensure!(
            compact.len() % 2 == 0 && compact.bytes().all(|v| v.is_ascii_hexdigit()),
            "invalid hexadecimal pattern {s:?}"
        );
        let bytes = (0..compact.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&compact[i..i + 2], 16).unwrap())
            .collect();
        self.add(bytes, format!("hex:{}", compact.to_ascii_lowercase()))
    }
    fn text(&mut self, s: &str) -> Result<()> {
        self.add(s.as_bytes().to_vec(), format!("text:{s:?}"))
    }
    fn number(&mut self, s: &str, width: usize, endian: Endian) -> Result<()> {
        let value = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(n) => u64::from_str_radix(n, 16),
            None => s.parse::<u64>(),
        }
        .with_context(|| format!("invalid unsigned integer {s:?}"))?;
        let width = if width == 0 {
            if u32::try_from(value).is_ok() { 4 } else { 8 }
        } else {
            width
        };
        ensure!(
            width == 8 || value <= u32::MAX as u64,
            "out of range for u32: {s}"
        );
        let mut bytes = value.to_be_bytes()[8 - width..].to_vec();
        let tag = format!("u{}:0x{value:0digits$x}", width * 8, digits = width * 2);
        if !matches!(endian, Endian::Le) {
            self.add(bytes.clone(), format!("{tag}:be"))?
        }
        if !matches!(endian, Endian::Be) {
            bytes.reverse();
            self.add(bytes, format!("{tag}:le"))?
        }
        Ok(())
    }
    fn load(cmd: &Search) -> Result<Self> {
        let mut p = Self::default();
        for s in &cmd.ids {
            p.number(s, 0, cmd.endian)?
        }
        for s in &cmd.hex {
            p.hex(s)?
        }
        for s in &cmd.text {
            p.text(s)?
        }
        for s in &cmd.int32 {
            p.number(s, 4, cmd.endian)?
        }
        for s in &cmd.int64 {
            p.number(s, 8, cmd.endian)?
        }
        if let Some(path) = &cmd.patterns {
            let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            for (i, line) in BufReader::new(file).lines().enumerate() {
                let line = line?;
                // Windows editors may prefix UTF-8 files with a BOM.
                let s = if i == 0 {
                    line.strip_prefix('\u{feff}').unwrap_or(&line)
                } else {
                    &line
                };
                let s = s.trim_start();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                if let Some(v) = s.strip_prefix("text:") {
                    p.text(v)
                } else if let Some(v) = s.strip_prefix("u32:") {
                    p.number(v.trim(), 4, cmd.endian)
                } else if let Some(v) = s.strip_prefix("u64:") {
                    p.number(v.trim(), 8, cmd.endian)
                } else {
                    p.hex(s.strip_prefix("hex:").unwrap_or(s))
                }
                .with_context(|| format!("{} line {}", path.display(), i + 1))?;
            }
        }
        ensure!(
            !p.needles.is_empty(),
            "provide --id, --hex, --text, --u32, --u64 or --patterns"
        );
        Ok(p)
    }
}

enum Matcher<'a> {
    Single(Box<memmem::Finder<'a>>),
    Multi(AhoCorasick),
}
impl Matcher<'_> {
    fn scan(
        &self,
        buf: &[u8],
        mut f: impl FnMut(usize, usize, usize) -> Result<bool>,
    ) -> Result<bool> {
        match self {
            Self::Single(finder) => {
                let mut base = 0;
                while let Some(off) = finder.find(&buf[base..]) {
                    let i = base + off;
                    if !f(0, i, i + finder.needle().len())? {
                        return Ok(false);
                    }
                    base = i + 1;
                }
            }
            Self::Multi(ac) => {
                for m in ac.find_overlapping_iter(buf) {
                    if !f(m.pattern().as_usize(), m.start(), m.end())? {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

struct Hits<'a> {
    cmd: &'a Search,
    out: &'a mut Output,
    labels: &'a [String],
    counts: Vec<u64>,
    total: u64,
    source: &'a Source,
    diagnose: bool,
    matched: HashMap<u64, u64>,
}
impl Hits<'_> {
    fn scan(
        &mut self,
        matcher: &Matcher,
        flow: &Flow,
        parts: &[Segment],
        bytes: &[u8],
        old: usize,
    ) -> Result<bool> {
        let base = parts[0].seq;
        let d = (parts[0].key % 2) as usize;
        let times = self.source.times();
        matcher.scan(bytes, |pattern, i, j| {
            if j <= old {
                return Ok(true);
            }
            let seq = base + i as i64;
            let end = base + j as i64;
            let show = !self.cmd.count && self.total < self.cmd.limit;
            if show || times.is_some() || self.cmd.from_ns.is_some() || self.cmd.to_ns.is_some() {
                let k = parts.partition_point(|p| p.end() <= seq);
                let first = parts[k];
                if self
                    .cmd
                    .from_ns
                    .is_some_and(|lo| first.ns.is_none_or(|t| t < lo))
                    || self
                        .cmd
                        .to_ns
                        .is_some_and(|hi| first.ns.is_none_or(|t| t >= hi))
                {
                    return Ok(true);
                }
                let matched = parts[k..].iter().take_while(|s| s.seq < end);
                if let Some((lo, hi)) = times
                    && !matched
                        .clone()
                        .any(|s| s.ns.is_some_and(|t| lo <= t && t < hi))
                {
                    return Ok(true);
                }
                if show {
                    self.show(flow, d, pattern, seq, end, &parts[k..])?;
                }
            }
            if self.diagnose {
                *self.matched.entry(flow.key(d)).or_default() += 1;
            }
            self.total += 1;
            self.counts[pattern] += 1;
            Ok(self.cmd.stop_after.is_none_or(|limit| self.total < limit))
        })
    }

    fn show(
        &mut self,
        flow: &Flow,
        d: usize,
        pattern: usize,
        seq: i64,
        end: i64,
        parts: &[Segment],
    ) -> Result<()> {
        let mut sources = vec![];
        let mut locations = Vec::new();
        let times = self.source.times();
        let mut context_bytes = 0;
        for s in parts.iter().take_while(|s| s.seq < end) {
            let slice = s.slice(s.seq.max(seq), s.end().min(end));
            let (path, frame, base) = self.source.origin(&self.cmd.file, s.frame)?;
            let offset = slice
                .pos
                .checked_sub(base)
                .context("invalid source offset")?;
            let context = times.is_some_and(|(lo, hi)| s.ns.is_none_or(|t| t < lo || t >= hi));
            if context {
                context_bytes += slice.len;
            }
            locations.push(format!("{}#{frame}@{offset}+{}", path.display(), slice.len));
            sources.push(json!({"path":path.to_string_lossy(),"frame":frame,"offset":offset,"bytes":slice.len,
                "time_ns":s.ns,"context":context}));
        }
        let label = &self.labels[pattern];
        let dir = DIR[d];
        let src = flow.endpoints[d];
        let dst = flow.endpoints[1 - d];
        let mut fields = json!({"stream":flow.id,"direction":dir,"src":src,"dst":dst,"pattern":label,"seq":seq,
            "end":end,"raw_seq":seq as u32,"sources":sources,"context_bytes":context_bytes});
        let mut ack_text = String::new();
        if self.diagnose {
            let side = &flow.sides[d];
            let state = match side.ack_max {
                _ if side.ambiguous_seq => "ambiguous",
                None => "not_observed",
                Some(n) if n >= end => "covers_end",
                _ => "below_end",
            };
            let mut source = None;
            if let Some(frame) = side.ack_frame {
                let (path, frame, _) = self.source.origin(&self.cmd.file, frame)?;
                source = Some(json!({"path":path.to_string_lossy(),"frame":frame}));
                ack_text = format!(" via {}#{frame}", path.display());
            }
            fields["tcp_ack"] = json!({"state":state,"max":side.ack_max,"source":source});
            ack_text = format!(" tcp_ack={state}{ack_text}");
        }
        self.out.row("hit",fields,format_args!(
            "stream={} {dir} {src} -> {dst} seq=[{seq},{end}) {} {label} context_bytes={context_bytes}{ack_text}",
            flow.id,locations.join(", ")))
    }

    fn diagnosis(&mut self, flow: &Flow, d: usize, track: &Track) -> Result<()> {
        let Some(count) = self.matched.remove(&flow.key(d)) else {
            return Ok(());
        };
        let side = &flow.sides[d];
        let m = &track.metrics;
        let direction = DIR[d];
        self.out.row("stream_diagnosis",json!({
            "stream":flow.id,"direction":direction,"src":flow.endpoints[d],"dst":flow.endpoints[1-d],
            "matches":count,"metrics":m,"truncated":side.truncated,"ambiguous_seq":side.ambiguous_seq,
            "syn_observed":side.isn.is_some(),"fin_observed":side.fin.is_some(),"rst":flow.rst,
        }),format_args!(
            "  stream={} {direction} hits={count} gap_bytes={} gaps={} repeat_bytes={} conflict_bytes={} truncated={} syn={} ambiguous_seq={}",
            flow.id,m.gap_bytes,m.gaps,m.repeat_bytes,m.conflict_bytes,side.truncated,side.isn.is_some(),side.ambiguous_seq
        ))
    }
}

// Search in batches for short segments. The retained suffix is only used for
// matches ending in new bytes, and is always dropped at a gap or stream end.
#[derive(Default)]
struct Window {
    bytes: Vec<u8>,
    parts: Vec<Segment>,
    old: usize,
}
impl Window {
    fn retain_tail(&mut self, keep: usize) {
        let cut = self.bytes.len().saturating_sub(keep);
        let start = self.parts[0].seq + cut as i64;
        self.bytes.drain(..cut);
        self.old = self.bytes.len();
        self.parts
            .drain(..self.parts.partition_point(|p| p.end() <= start));
        if let Some(first) = self.parts.first_mut() {
            *first = first.slice(start, first.end())
        }
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.parts.clear();
        self.old = 0
    }
}

enum Input {
    Raw(Source),
    Indexed(Box<Index>),
}
impl Search {
    fn open(&self, opts: &Options) -> Result<Input> {
        ensure!(!self.raw || !opts.rebuild, "--raw never builds a TCP index");
        #[cfg(unix)]
        if let Some(view) = self.timed.open(&self.file, opts, self.raw)? {
            ensure!(
                view.window.is_none() || (self.from_ns.is_none() && self.to_ns.is_none()),
                "use either --from-ns/--to-ns or --at/--from/--to"
            );
            return if self.raw {
                Ok(Input::Raw(Source::Window(view)))
            } else {
                Ok(Input::Indexed(Box::new(Index::window(view, opts)?)))
            };
        }
        if self.raw {
            let file = File::open(&self.file)
                .with_context(|| format!("opening {}", self.file.display()))?;
            Ok(Input::Raw(Source::Single(file)))
        } else {
            Ok(Input::Indexed(Box::new(Index::open(&self.file, opts)?)))
        }
    }

    pub fn run(&self, opts: &Options, out: &mut Output, diagnose: bool) -> Result<()> {
        ensure!(
            !diagnose || !self.raw,
            "diagnose needs reassembly, use search for --raw"
        );
        if let (Some(a), Some(b)) = (self.from_ns, self.to_ns)
            && a >= b
        {
            bail!("--from-ns must be less than --to-ns")
        }
        let patterns = Patterns::load(self)?;
        let keep = patterns.needles.iter().map(Vec::len).max().unwrap() - 1;
        let matcher = if patterns.needles.len() == 1 {
            Matcher::Single(Box::new(memmem::Finder::new(&patterns.needles[0])))
        } else {
            Matcher::Multi(AhoCorasick::new(&patterns.needles)?)
        };
        let input = self.open(opts)?;
        let source = match &input {
            Input::Raw(source) => source,
            Input::Indexed(idx) => &idx.source,
        };
        #[cfg(unix)]
        if matches!(source, Source::Window(_)) {
            // A live slot may rotate after early hits. Defer even stdout
            // until the directory and all participating paths pass review.
            out.pending = Some(std::io::BufWriter::new(tempfile::spooled_tempfile(
                256 << 10,
            )));
        }
        let mut hits = Hits {
            cmd: self,
            source,
            diagnose,
            matched: HashMap::new(),
            out,
            labels: &patterns.labels,
            counts: vec![0; patterns.labels.len()],
            total: 0,
        };
        let mut gaps = 0;
        let mut conflict = 0;
        let mut repeat = 0;
        let mut partial = false;
        if let Input::Raw(src) = &input {
            let mut tracker = Tracker::default();
            let stats = src.scan(|p| {
                let (flow, d, seq) = tracker.observe(&p);
                if p.payload.is_empty() || !self.filter.dir(d) || !self.filter.flow(flow) {
                    return Ok(true);
                }
                let part = Segment {
                    key: flow.key(d),
                    seq,
                    frame: p.frame,
                    ns: p.ns,
                    pos: p.pos,
                    len: p.payload.len() as u32,
                };
                partial = !hits.scan(&matcher, flow, &[part], p.payload, 0)?;
                Ok(!partial)
            })?;
            self.filter.check(tracker.flows.len())?;
            #[cfg(unix)]
            if let Source::Window(view) = src {
                view.verify()?;
            }
            hits.out
                .capture("input", &stats, tracker.flows.len(), None, false)?;
        } else if let Input::Indexed(idx) = &input {
            self.filter.check(idx.flows().len())?;
            hits.out.index("input", idx)?;
            let mut data = Payload::new(&idx.source)?;
            let mut sides = idx
                .flows()
                .iter()
                .filter(|f| self.filter.flow(f))
                .flat_map(|f| (0..2).filter(|d| self.filter.dir(*d)).map(move |d| (f, d)));
            // Reserve room for source metadata even for one-byte packets.
            let batch = (512_000 / (keep + 2048)).clamp(1, 128);
            loop {
                let mut jobs = Vec::new();
                for (flow, d) in sides.by_ref().take(batch) {
                    let side = &flow.sides[d];
                    let mut track = Track::new(idx.records(flow.key(d)), side.start, side.end, 0)?;
                    track.prefer(source.times());
                    let head = track.next(&mut data)?;
                    jobs.push((flow, track, head, Window::default(), d));
                }
                if jobs.is_empty() {
                    break;
                }
                crate::stream::in_file_order(
                    &mut jobs,
                    |job| job.2.map(|s| s.pos),
                    |(flow, track, head, window, _)| {
                        let s = head.unwrap();
                        if window.parts.last().is_some_and(|p| p.end() != s.seq) {
                            hits.scan(&matcher, flow, &window.parts, &window.bytes, window.old)?;
                            window.clear();
                        }
                        window.bytes.extend_from_slice(data.get(s)?);
                        window.parts.push(s);
                        if window.bytes.len() >= keep + (64 << 10)
                            || window.parts.len() >= keep + 2048
                        {
                            hits.scan(&matcher, flow, &window.parts, &window.bytes, window.old)?;
                            window.retain_tail(keep);
                        }
                        *head = track.next(&mut data)?;
                        Ok(())
                    },
                )?;
                for (flow, track, _, window, d) in jobs {
                    if window.bytes.len() > window.old {
                        hits.scan(&matcher, flow, &window.parts, &window.bytes, window.old)?;
                    }
                    gaps += track.metrics.gaps;
                    if diagnose {
                        hits.diagnosis(flow, d, &track)?;
                    }
                    conflict += track.metrics.conflict_bytes;
                    repeat += track.metrics.repeat_bytes;
                }
            }
            idx.check_source()?;
        }
        partial |= source.report(hits.out)?;
        if diagnose {
            let patterns = hits
                .labels
                .iter()
                .zip(&hits.counts)
                .take(20)
                .map(|(label, n)| json!({"pattern":label,"matches":n}))
                .collect::<Vec<_>>();
            let status = if hits.total != 0 {
                "matched"
            } else if partial || gaps > 0 || conflict > 0 {
                "inconclusive"
            } else {
                "no_observed_match"
            };
            hits.out.row("diagnosis_summary",json!({"matches":hits.total,"gaps":gaps,
                "conflict_bytes":conflict,"repeat_bytes":repeat,"partial":partial,
                "status":status,"patterns":patterns,"total_patterns":hits.counts.len(),
                "ip":self.filter.ip,"port":self.filter.port,"stream":self.filter.stream,
                "direction":self.filter.direction.map(|d|DIR[d as usize]),
                "first_byte_from_ns":self.from_ns,"first_byte_to_ns":self.to_ns,
                "ack_scope":"observed_tcp_only"}),
                format_args!("diagnosis status={status} hits={} (TCP ACKs do not prove application receipt, capture gaps do not prove network loss)", hits.total))?;
        }
        if self.count {
            for (label, n) in hits.labels.iter().zip(&hits.counts) {
                hits.out.row(
                    "pattern",
                    json!({"pattern":label,"matches":n}),
                    format_args!("{label}\t{n}"),
                )?;
            }
        }
        let shown = if self.count {
            0
        } else {
            hits.total.min(self.limit)
        };
        let mode = if self.raw { "raw" } else { "stream" };
        let extra = if self.raw {
            String::new()
        } else {
            format!(" gaps={gaps} repeat_bytes={repeat} conflict_bytes={conflict}")
        };
        hits.out.row("search_summary",json!({"mode":mode,"matches":hits.total,"shown":shown,"partial":partial,"patterns":hits.counts.len(),
            "gaps":(!self.raw).then_some(gaps),"repeat_bytes":(!self.raw).then_some(repeat),"conflict_bytes":(!self.raw).then_some(conflict)}),
            format_args!("mode={mode} matches={} shown={shown} partial={partial}{extra}",hits.total))
    }
}
