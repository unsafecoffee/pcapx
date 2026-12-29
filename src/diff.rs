//! Compare observations in the same extended sequence space. Never equate
//! capture-frame IDs, wall clock times, or independent pcapx stream numbers.
mod clock;
use crate::{
    Direction, Output,
    flow::{DIR, Flow, Pair, Side, WRAP, extend},
    index::{Index, Options, Segment},
    stream::{Payload, Track, unequal},
};
use anyhow::{Result, ensure};
use clap::Args;
use serde::Serialize;
use serde_json::json;
use std::{collections::HashMap, path::PathBuf};

#[derive(Args)]
pub struct Diff {
    left: PathBuf,
    right: PathBuf,
    /// Bound right-minus-left clock offset. Give the IP local to the LEFT capture.
    #[arg(long, value_name = "IP", conflicts_with = "direction")]
    clock_from: Option<std::net::IpAddr>,
    /// Select a known stream pair instead of automatic endpoint/ISN matching
    #[arg(long, requires = "right_stream")]
    left_stream: Option<usize>,
    #[arg(long, requires = "left_stream")]
    right_stream: Option<usize>,
    /// Right capture A corresponds to left B (e.g. NAT changed endpoint order)
    #[arg(long, requires = "left_stream")]
    flip_right: bool,
    /// Explicitly shift right SEQ by this many 2^32 cycles for left A->B
    #[arg(long, requires = "left_stream", allow_hyphen_values = true)]
    a2b_wraps: Option<i32>,
    /// Explicitly shift right SEQ by this many 2^32 cycles for left B->A
    #[arg(long, requires = "left_stream", allow_hyphen_values = true)]
    b2a_wraps: Option<i32>,
    /// Compare only connections with this TCP port
    #[arg(long, conflicts_with = "left_stream")]
    port: Option<u16>,
    #[arg(long, value_enum)]
    direction: Option<Direction>,
    /// Maximum difference ranges printed per direction (totals are complete)
    #[arg(long, default_value_t = 100)]
    limit: usize,
}

// A repeated identity is deliberately unusable for automatic pairing.
#[derive(Default)]
struct Identities {
    tuple: HashMap<Pair, Option<usize>>,
    syn: HashMap<(Pair, usize, u32), Option<usize>>,
}
impl Identities {
    fn of(flows: &[Flow]) -> Self {
        let mut ids = Self::default();
        for f in flows {
            ids.tuple
                .entry(f.endpoints)
                .and_modify(|v| *v = None)
                .or_insert(Some(f.id));
            for (d, s) in f.sides.iter().enumerate() {
                if let Some(isn) = s.isn {
                    ids.syn
                        .entry((f.endpoints, d, isn))
                        .and_modify(|v| *v = None)
                        .or_insert(Some(f.id));
                }
            }
        }
        ids
    }
    fn candidate(&self, f: &Flow) -> Option<usize> {
        let mut id = None;
        for (d, s) in f.sides.iter().enumerate() {
            if let Some(isn) = s.isn
                && let Some(&Some(n)) = self.syn.get(&(f.endpoints, d, isn))
            {
                if id.is_some_and(|old| old != n) {
                    return None;
                }
                id = Some(n);
            }
        }
        id.or_else(|| self.tuple.get(&f.endpoints).copied().flatten())
    }
}

fn compatible(a: &Flow, b: &Flow) -> Option<&'static str> {
    let mut shared = false;
    for d in 0..2 {
        if let (Some(x), Some(y)) = (a.sides[d].isn, b.sides[d].isn) {
            if x != y {
                return None;
            }
            shared = true;
        }
    }
    Some(if shared { "shared_isn" } else { "tuple_only" })
}

/// An unanchored capture may span several laps of the 32-bit sequence space.
/// There must be at most one possible overlapping alignment; do not silently
/// pick a lap if there are several.
fn align(a: &Side, b: &Side, wraps: Option<i32>) -> Option<(i64, &'static str)> {
    if let Some(n) = wraps {
        return Some((i64::from(n).checked_mul(WRAP)?, "manual"));
    }
    if a.ambiguous_seq || b.ambiguous_seq {
        return None;
    }
    if let (Some(x), Some(y)) = (a.isn, b.isn) {
        if x == y {
            return Some((0, "syn"));
        }
        return None;
    }
    let (Some(l), Some(le), Some(r), Some(re)) = (a.start, a.end, b.start, b.end) else {
        return Some((0, "one_sided"));
    };
    if le > l && re > r {
        // Strict overlap: l - re < k * WRAP < le - r.
        let min = (l - re).div_euclid(WRAP) + 1;
        let max = (le - r - 1).div_euclid(WRAP);
        if min > max {
            return Some((extend(r as u32, l) - r, "disjoint"));
        }
        if min < max {
            return None;
        }
        return Some((min * WRAP, "single_overlap"));
    }
    Some((extend(r as u32, l) - r, "one_sided"))
}

#[derive(Default, Serialize)]
struct Counts {
    matched: u64,
    left_only: u64,
    right_only: u64,
    different: u64,
    ranges: u64,
}
#[derive(Default, Serialize)]
struct Totals {
    pairs: usize,
    tuple_only: usize,
    unpaired_left: usize,
    unpaired_right: usize,
    unresolved_directions: usize,
    bytes: Counts,
}
impl Counts {
    fn add(&mut self, m: &Counts) {
        self.matched += m.matched;
        self.left_only += m.left_only;
        self.right_only += m.right_only;
        self.different += m.different;
        self.ranges += m.ranges;
    }
}

#[derive(Serialize)]
struct Evidence {
    first_time_ns: Option<i64>,
    last_time_ns: Option<i64>,
    first_frame: u64,
    last_frame: u64,
    first_offset: u64,
    last_offset: u64,
}
impl Evidence {
    fn new(s: Segment) -> Self {
        Self {
            first_time_ns: s.ns,
            last_time_ns: s.ns,
            first_frame: s.frame,
            last_frame: s.frame,
            first_offset: s.pos,
            last_offset: s.pos + u64::from(s.len) - 1,
        }
    }
    fn extend(&mut self, s: Segment) {
        self.last_time_ns = s.ns;
        self.last_frame = s.frame;
        self.last_offset = s.pos + u64::from(s.len) - 1
    }
}
#[derive(Serialize)]
struct Range {
    kind: &'static str,
    seq: i64,
    end: i64,
    left: Option<Evidence>,
    right: Option<Evidence>,
    ack_max_on_missing_side: Option<i64>,
    ack_frame: Option<u64>,
}
// An ACK-only capture has no local data-sequence anchor. Avoid treating
// its raw number as if the lap were known, especially around SEQ wrap.
fn ack_evidence(side: &Side, shift: i64) -> Option<(i64, u64)> {
    if side.ambiguous_seq || side.end.is_none() {
        return None;
    }
    Some((side.ack_max? + shift, side.ack_frame?))
}
struct Report {
    samples: Option<clock::Samples>,
    limit: usize,
    items: Vec<Range>,
    last: Option<(&'static str, i64)>,
    counts: Counts,
    left_ack: Option<(i64, u64)>,
    right_ack: Option<(i64, u64)>,
}
impl Report {
    fn record(&mut self, left: Option<Segment>, right: Option<Segment>) {
        let s = left.or(right).unwrap();
        let n = u64::from(s.len);
        let (kind, ack) = match (left, right) {
            (Some(_), Some(_)) => {
                self.counts.different += n;
                ("different", None)
            }
            (Some(_), None) => {
                self.counts.left_only += n;
                ("left_only", self.right_ack)
            }
            (None, Some(_)) => {
                self.counts.right_only += n;
                ("right_only", self.left_ack)
            }
            _ => unreachable!(),
        };
        let cont = self.last == Some((kind, s.seq));
        self.last = Some((kind, s.end()));
        if !cont {
            self.counts.ranges += 1
        }
        if self.counts.ranges > self.limit as u64 {
            return;
        }
        if cont {
            let r = self.items.last_mut().unwrap();
            r.end = s.end();
            if let (Some(e), Some(s)) = (&mut r.left, left) {
                e.extend(s)
            }
            if let (Some(e), Some(s)) = (&mut r.right, right) {
                e.extend(s)
            }
        } else {
            self.items.push(Range {
                kind,
                seq: s.seq,
                end: s.end(),
                left: left.map(Evidence::new),
                right: right.map(Evidence::new),
                ack_max_on_missing_side: ack.map(|a| a.0),
                ack_frame: ack.map(|a| a.1),
            });
        }
    }
    fn compare(&mut self, l: Segment, r: Segment, a: &[u8], b: &[u8]) {
        self.counts.matched += u64::from(l.len);
        if a == b {
            if let Some(samples) = &mut self.samples {
                samples.observe(l, r);
            }
            return;
        }
        for (i, j) in unequal(a, b) {
            self.counts.matched -= (j - i) as u64;
            let start = l.seq + i as i64;
            let end = l.seq + j as i64;
            self.record(Some(l.slice(start, end)), Some(r.slice(start, end)))
        }
    }
}

struct Half<'a> {
    track: Track<'a>,
    head: Option<Segment>,
    shift: i64,
}
impl<'a> Half<'a> {
    fn new(idx: &'a Index, f: &Flow, d: usize, data: &mut Payload<'a>, shift: i64) -> Result<Self> {
        let side = &f.sides[d];
        let track = Track::new(idx.records(f.key(d)), side.start, side.end, 0)?;
        let mut half = Self {
            track,
            head: None,
            shift,
        };
        half.advance(data)?;
        Ok(half)
    }
    fn advance(&mut self, data: &mut Payload) -> Result<()> {
        self.head = self.track.next(data)?.map(|s| Segment {
            seq: s.seq + self.shift,
            ..s
        });
        Ok(())
    }
    fn consume(&mut self, end: i64, data: &mut Payload) -> Result<()> {
        let s = self.head.unwrap();
        if end == s.end() {
            self.advance(data)
        } else {
            self.head = Some(s.slice(end, s.end()));
            Ok(())
        }
    }
}

struct Job<'a> {
    left: Half<'a>,
    right: Half<'a>,
    report: Report,
    alignment: &'static str,
}
impl Job<'_> {
    fn step(&mut self, ldata: &mut Payload, rdata: &mut Payload) -> Result<()> {
        let Self {
            left: l,
            right: r,
            report: rep,
            ..
        } = self;
        match (l.head, r.head) {
            (None, None) => return Ok(()),
            (Some(a), b) if b.is_none_or(|v| a.seq < v.seq) => {
                let end = b.map_or(a.end(), |v| v.seq.min(a.end()));
                rep.record(Some(a.slice(a.seq, end)), None);
                l.consume(end, ldata)?;
            }
            (a, Some(b)) if a.is_none_or(|v| b.seq < v.seq) => {
                let end = a.map_or(b.end(), |v| v.seq.min(b.end()));
                rep.record(None, Some(b.slice(b.seq, end)));
                r.consume(end, rdata)?;
            }
            (Some(a), Some(b)) => {
                let end = a.end().min(b.end());
                let a = a.slice(a.seq, end);
                let b = b.slice(b.seq, end);
                rep.compare(a, b, ldata.get(a)?, rdata.get(b)?);
                l.consume(end, ldata)?;
                r.consume(end, rdata)?;
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

struct Compare<'a, 'b> {
    clock: clock::Estimate,
    left: &'a Index,
    right: &'a Index,
    ldata: Payload<'a>,
    rdata: Payload<'a>,
    totals: Totals,
    out: &'b mut Output,
    cmd: &'b Diff,
}
impl Compare<'_, '_> {
    fn batch(&mut self, pairs: &[(&Flow, &Flow, &str)]) -> Result<()> {
        let mut jobs = Vec::new();
        for &(a, b, _) in pairs {
            for d in 0..2 {
                if self.cmd.direction.is_some_and(|v| v as usize != d) {
                    continue;
                }
                let rd = d ^ usize::from(self.cmd.flip_right);
                let sa = &a.sides[d];
                let sb = &b.sides[rd];
                let wraps = [self.cmd.a2b_wraps, self.cmd.b2a_wraps][d];
                let Some((shift, alignment)) = align(sa, sb, wraps) else {
                    jobs.push(None);
                    continue;
                };
                ensure!(
                    shift.unsigned_abs() < i64::MAX as u64 / 4,
                    "wrap shift too large"
                );
                let l = Half::new(self.left, a, d, &mut self.ldata, 0)?;
                let r = Half::new(self.right, b, rd, &mut self.rdata, shift)?;
                let report = Report {
                    samples: clock::Samples::new(self.cmd.clock_from, a, b, d),
                    limit: self.cmd.limit,
                    items: vec![],
                    last: None,
                    counts: Counts::default(),
                    left_ack: ack_evidence(sa, 0),
                    right_ack: ack_evidence(sb, shift),
                };
                jobs.push(Some(Job {
                    left: l,
                    right: r,
                    report,
                    alignment,
                }));
            }
        }
        crate::stream::in_file_order(
            &mut jobs,
            |job| {
                let j = job.as_ref()?;
                j.left.head.or(j.right.head).map(|s| s.pos)
            },
            |job| job.as_mut().unwrap().step(&mut self.ldata, &mut self.rdata),
        )?;
        let mut results = jobs.into_iter();
        for &(a, b, basis) in pairs {
            let (lid, rid) = (a.id, b.id);
            self.totals.pairs += 1;
            self.totals.tuple_only += usize::from(basis == "tuple_only");
            self.out.row("pair",json!({"left_stream":lid,"right_stream":rid,"left":a.endpoints,"right":b.endpoints,"basis":basis,"flip_right":self.cmd.flip_right}),
            format_args!("left={lid} right={rid} A={} B={} basis={basis} flip_right={}",a.endpoints[0],a.endpoints[1],self.cmd.flip_right))?;
            for (d, dir) in DIR.iter().enumerate() {
                if self.cmd.direction.is_some_and(|v| v as usize != d) {
                    continue;
                }
                let rd = d ^ usize::from(self.cmd.flip_right);
                let sa = &a.sides[d];
                let sb = &b.sides[rd];
                let Some(Job {
                    left: l,
                    right: r,
                    report,
                    alignment,
                }) = results.next().unwrap()
                else {
                    self.totals.unresolved_directions += 1;
                    self.out.row("unresolved",json!({"left_stream":lid,"right_stream":rid,"direction":dir,"reason":"ambiguous_sequence_space","left":sa,"right":sb}),
                    format_args!("  {dir} UNRESOLVED: ambiguous sequence space; verify streams and specify --{dir}-wraps"))?;
                    continue;
                };
                let shift = r.shift;
                for item in &report.items {
                    let ack = item.ack_max_on_missing_side.map(|v| v >= item.end);
                    let ack_note = match (ack, item.ack_frame) {
                        (Some(v), Some(frame)) => format!(" ack_covers={v} ack_frame={frame}"),
                        _ if item.kind == "different" => String::new(),
                        _ => " ack_covers=unknown".into(),
                    };
                    let frames = |ev: &Option<Evidence>| {
                        ev.as_ref()
                            .map(|e| {
                                if e.first_frame == e.last_frame {
                                    e.first_frame.to_string()
                                } else {
                                    format!("{}->{}", e.first_frame, e.last_frame)
                                }
                            })
                            .unwrap_or_else(|| "-".into())
                    };
                    self.out.row("difference",json!({"left_stream":lid,"right_stream":rid,"direction":dir,"range":item,"ack_covers":ack}),
                    format_args!("  {dir} {} [{},{}) bytes={} left_frames={} right_frames={}{ack_note}",item.kind,item.seq,item.end,item.end-item.seq,frames(&item.left),frames(&item.right)))?;
                }
                let c = &report.counts;
                self.totals.bytes.add(c);
                let lm = &l.track.metrics;
                let rm = &r.track.metrics;
                if self.cmd.clock_from.is_some() {
                    let reliable = basis == "shared_isn"
                        && c.different == 0
                        && sa.truncated == 0
                        && sb.truncated == 0
                        && !sa.ambiguous_seq
                        && !sb.ambiguous_seq;
                    self.clock.collect(report.samples, reliable, lm, rm);
                }
                self.out.row("direction",json!({"left_stream":lid,"right_stream":rid,"direction":dir,"alignment":alignment,"right_shift":shift,"bytes":c,
                "left":lm,"right":rm,"left_truncated":sa.truncated,"right_truncated":sb.truncated,"shown":report.items.len()}),
                format_args!("  {dir} alignment={alignment} right_shift={shift} matched={} left_only={} right_only={} different={} ranges={} overlap_conflicts={}/{} gap_bytes={}/{}",
                    c.matched,c.left_only,c.right_only,c.different,c.ranges,lm.conflict_bytes,rm.conflict_bytes,lm.gap_bytes,rm.gap_bytes))?;
            }
        }
        Ok(())
    }
    fn unpaired(&mut self, f: &Flow, side: &str, reason: &str) -> Result<()> {
        if side == "left" {
            self.totals.unpaired_left += 1
        } else {
            self.totals.unpaired_right += 1
        }
        self.out.row("unpaired",json!({"side":side,"stream":f.id,"endpoints":f.endpoints,"reason":reason,"sides":f.sides}),
            format_args!("unpaired {side} stream={} A={} B={} reason={reason}",f.id,f.endpoints[0],f.endpoints[1]))
    }
}

impl Diff {
    pub fn run(&self, opts: &Options, out: &mut Output) -> Result<()> {
        let left = Index::open(&self.left, opts)?;
        let right = Index::open(&self.right, opts)?;
        out.index("left", &left)?;
        out.index("right", &right)?;
        let mut cmp = Compare {
            clock: clock::Estimate::default(),
            left: &left,
            right: &right,
            ldata: Payload::new(&left.source)?,
            rdata: Payload::new(&right.source)?,
            totals: Totals::default(),
            out,
            cmd: self,
        };
        if let (Some(l), Some(r)) = (self.left_stream, self.right_stream) {
            ensure!(
                l < left.flows().len() && r < right.flows().len(),
                "stream pair out of range"
            );
            cmp.batch(&[(&left.flows()[l], &right.flows()[r], "manual")])?;
        } else {
            let a = Identities::of(left.flows());
            let b = Identities::of(right.flows());
            let mut paired = vec![false; right.flows().len()];
            let selected = |f: &&Flow| {
                self.port
                    .is_none_or(|p| f.endpoints.iter().any(|a| a.port() == p))
            };
            let mut batch = Vec::new();
            for l in left.flows().iter().filter(selected) {
                if let Some(rid) = b.candidate(l) {
                    let r = &right.flows()[rid];
                    if a.candidate(r) == Some(l.id)
                        && let Some(basis) = compatible(l, r)
                    {
                        batch.push((l, r, basis));
                        if batch.len() == 128 {
                            cmp.batch(&batch)?;
                            batch.clear()
                        }
                        paired[rid] = true;
                        continue;
                    }
                }
                let reason = if b.tuple.contains_key(&l.endpoints) {
                    "ambiguous_or_different_isn"
                } else {
                    "absent_tuple"
                };
                cmp.unpaired(l, "left", reason)?;
            }
            cmp.batch(&batch)?;
            for r in right.flows().iter().filter(selected) {
                if !paired[r.id] {
                    let reason = if a.tuple.contains_key(&r.endpoints) {
                        "ambiguous_or_different_isn"
                    } else {
                        "absent_tuple"
                    };
                    cmp.unpaired(r, "right", reason)?;
                }
            }
        }
        left.check_source()?;
        right.check_source()?;
        if let Some(ip) = self.clock_from {
            cmp.clock.report(ip, cmp.out)?;
        }
        let t = cmp.totals;
        let c = &t.bytes;
        out.row("diff_summary",json!(t),format_args!("pairs={} tuple_only={} unpaired={}/{} unresolved_directions={} matched={} left_only={} right_only={} different={}",
            t.pairs,t.tuple_only,t.unpaired_left,t.unpaired_right,t.unresolved_directions,c.matched,c.left_only,c.right_only,c.different))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_matches_interval_oracle() {
        // Check strict half-open endpoint semantics and multiple possible laps.
        let positions = [-3, 0, 1, WRAP - 1, WRAP, WRAP + 1, 2 * WRAP + 4];
        for &l in &positions {
            for &r in &positions {
                for len in [1, 2, WRAP - 1, WRAP, WRAP + 1] {
                    let a = Side {
                        start: Some(l),
                        end: Some(l + len),
                        ..Side::default()
                    };
                    let b = Side {
                        start: Some(r),
                        end: Some(r + 4),
                        ..Side::default()
                    };
                    let offsets: Vec<_> = (-5..=5)
                        .map(|i| i * WRAP)
                        .filter(|&delta| l < r + 4 + delta && r + delta < l + len)
                        .collect();
                    match offsets.as_slice() {
                        [] => assert_eq!(align(&a, &b, None).unwrap().1, "disjoint"),
                        [one] => assert_eq!(align(&a, &b, None), Some((*one, "single_overlap"))),
                        _ => assert_eq!(align(&a, &b, None), None),
                    }
                }
            }
        }
    }
}
