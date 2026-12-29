//! Ordered view of one TCP half stream. Overlaps follow the earliest captured
//! frame, even if that frame started at a higher SEQ than a later packet.
use crate::index::{Records, Segment, Source};
use anyhow::{Result, ensure};
use serde::Serialize;

const READ_AHEAD: usize = 1 << 20;

#[derive(Default)]
struct Page {
    offset: u64,
    bytes: Vec<u8>,
}
impl Page {
    fn contains(&self, s: Segment) -> bool {
        s.pos >= self.offset && s.pos + u64::from(s.len) <= self.offset + self.bytes.len() as u64
    }
}

/// Consecutive payloads share a large sequential read. For interleaved flows
/// a large prefetch per *packet* would reread the capture many times, so use
/// exact positioned reads until consecutive packets are close again.
pub struct Payload<'a> {
    file: &'a Source,
    size: u64,
    pages: [Page; 2],
    last: Option<u64>,
    scratch: Vec<u8>,
}
impl<'a> Payload<'a> {
    pub fn new(file: &'a Source) -> Result<Self> {
        Ok(Self {
            file,
            size: file.len()?,
            pages: Default::default(),
            last: None,
            scratch: Vec::new(),
        })
    }
    pub fn get(&mut self, s: Segment) -> Result<&[u8]> {
        let len = s.len as usize;
        let prev = self.last.replace(s.pos + len as u64);
        if !self.pages[0].contains(s) {
            if self.pages[1].contains(s) {
                self.pages.swap(0, 1);
            } else if prev.is_some_and(|pos| s.pos >= pos && s.pos - pos <= (2 * len as u64 + 256))
            {
                self.pages.swap(0, 1);
                let page = &mut self.pages[0];
                page.offset = s.pos;
                let size = self.size.saturating_sub(s.pos).min(READ_AHEAD as u64) as usize;
                ensure!(
                    len <= size,
                    "invalid capture offset {} in frame {}",
                    s.pos,
                    s.frame
                );
                self.file.read(&mut page.bytes, s.pos, len, size)?;
            } else {
                self.file.read(&mut self.scratch, s.pos, len, len)?;
                return Ok(&self.scratch);
            }
        }
        let page = &self.pages[0];
        let offset = (s.pos - page.offset) as usize;
        Ok(&page.bytes[offset..offset + len])
    }
}

#[derive(Default, Serialize, Debug)]
pub struct Metrics {
    pub unique_bytes: u64,
    pub repeat_bytes: u64,
    pub conflict_bytes: u64,
    pub conflict_ranges: u64,
    pub gap_bytes: u64,
    pub gaps: u64,
}
#[derive(Serialize, Debug)]
pub struct Conflict {
    pub seq: i64,
    pub end: i64,
    pub first_frame: u64,
    pub other_frame: u64,
}
pub struct Track<'a> {
    records: Records<'a>,
    pending: Option<Segment>,
    active: Vec<Segment>,
    next_seq: Option<i64>,
    end: Option<i64>,
    pub metrics: Metrics,
    pub conflicts: Vec<Conflict>,
    detail_limit: usize,
    compare: Vec<u8>,
    preferred: Option<(i64, i64)>,
}

impl<'a> Track<'a> {
    pub fn new(
        mut records: Records<'a>,
        start: Option<i64>,
        end: Option<i64>,
        detail_limit: usize,
    ) -> Result<Self> {
        let pending = records.next()?;
        Ok(Self {
            records,
            pending,
            active: vec![],
            next_seq: start,
            end,
            metrics: Metrics::default(),
            conflicts: vec![],
            detail_limit,
            compare: vec![],
            preferred: None,
        })
    }
    /// In a time-limited search, rank in-window observations ahead of context
    /// copies. Conflicting retransmissions still count as conflicts.
    pub fn prefer(&mut self, times: Option<(i64, i64)>) {
        self.preferred = times;
    }
    fn gap_until(&mut self, to: i64) {
        if let Some(prev) = self.next_seq
            && prev < to
        {
            self.metrics.gaps += 1;
            self.metrics.gap_bytes += (to - prev) as u64;
        }
        self.next_seq = Some(to);
    }

    pub fn next(&mut self, data: &mut Payload) -> Result<Option<Segment>> {
        if self.active.is_empty() {
            let Some(p) = self.pending else {
                if let Some(end) = self.end {
                    self.gap_until(end)
                }
                return Ok(None);
            };
            self.gap_until(p.seq);
            self.pending = self.records.next()?;
            if self.pending.is_none_or(|s| s.seq >= p.end()) {
                self.next_seq = Some(p.end());
                self.metrics.unique_bytes += p.len as u64;
                return Ok(Some(p));
            }
            self.active.push(p);
        }
        let seq = self.next_seq.unwrap();
        while let Some(p) = self.pending
            && p.seq == seq
        {
            ensure!(
                self.active.len() < 1_000_000,
                "too many overlapping segments at SEQ {seq}"
            );
            self.active.push(p);
            self.pending = self.records.next()?;
        }
        let mut chosen = self.active[0];
        let mut end = self.pending.map_or(i64::MAX, |s| s.seq);
        for &s in &self.active {
            end = end.min(s.end());
            let priority = |p: Segment| {
                (
                    self.preferred
                        .is_some_and(|(lo, hi)| p.ns.is_none_or(|t| t < lo || t >= hi)),
                    p.frame,
                )
            };
            if priority(s) < priority(chosen) {
                chosen = s
            }
        }
        let result = chosen.slice(seq, end);
        if self.active.len() > 1 {
            self.compare.clear();
            self.compare.extend_from_slice(data.get(result)?);
            for &s in &self.active {
                if s.frame == chosen.frame {
                    continue;
                }
                let other = data.get(s.slice(seq, end))?;
                let mut differs = 0;
                if self.compare != other {
                    for (i, j) in unequal(&self.compare, other) {
                        differs += j - i;
                        self.metrics.conflict_ranges += 1;
                        if self.conflicts.len() < self.detail_limit {
                            self.conflicts.push(Conflict {
                                seq: seq + i as i64,
                                end: seq + j as i64,
                                first_frame: chosen.frame,
                                other_frame: s.frame,
                            });
                        }
                    }
                }
                self.metrics.repeat_bytes += (other.len() - differs) as u64;
                self.metrics.conflict_bytes += differs as u64;
            }
        }
        self.metrics.unique_bytes += result.len as u64;
        self.active.retain(|s| s.end() > end);
        self.next_seq = Some(end);
        Ok(Some(result))
    }
}

/// Maximal differing runs inside two equally-sized slices.
pub fn unequal<'a>(a: &'a [u8], b: &'a [u8]) -> impl Iterator<Item = (usize, usize)> + 'a {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < a.len() && a[i] == b[i] {
            i += 1
        }
        let start = i;
        while i < a.len() && a[i] != b[i] {
            i += 1
        }
        (i > start).then_some((start, i))
    })
}

/// Advance each flow in TCP sequence order, choosing the next ready piece by
/// file position across flows. This preserves per-flow semantics while avoiding
/// a full read of every disk page per connection on interleaved captures.
pub fn in_file_order<T>(
    jobs: &mut [T],
    position: impl Fn(&T) -> Option<u64>,
    mut advance: impl FnMut(&mut T) -> Result<()>,
) -> Result<()> {
    use std::{cmp::Reverse, collections::BinaryHeap};
    if let [job] = jobs {
        while position(job).is_some() {
            advance(job)?
        }
        return Ok(());
    }
    let mut queue: BinaryHeap<_> = jobs
        .iter()
        .enumerate()
        .filter_map(|(i, job)| position(job).map(|pos| Reverse((pos, i))))
        .collect();
    while let Some(Reverse((_, i))) = queue.pop() {
        let job = &mut jobs[i];
        advance(job)?;
        if let Some(pos) = position(job) {
            queue.push(Reverse((pos, i)))
        }
    }
    Ok(())
}
