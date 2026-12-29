//! Causal bounds, not a symmetric-delay estimate. For a packet traveling
//! L -> R, t_R - t_L = offset + delay. In reverse it is offset - delay.
use super::{Flow, Segment};
use crate::{Output, stream::Metrics};
use anyhow::Result;
use serde::Serialize;
use serde_json::json;
use std::net::IpAddr;

#[derive(Serialize)]
struct Anchor {
    left_stream: usize,
    right_stream: usize,
    left_frame: u64,
    right_frame: u64,
    left_ns: i64,
    right_ns: i64,
    delta_ns: i64,
    seq: i64,
    end: i64,
}

#[derive(Default, Serialize)]
struct Bound {
    chunks: u64,
    bytes: u64,
    tightest: Option<Anchor>,
}

impl Bound {
    fn add(&mut self, point: Anchor, upper: bool) {
        if self.tightest.as_ref().is_none_or(|old| {
            if upper {
                point.delta_ns < old.delta_ns
            } else {
                point.delta_ns > old.delta_ns
            }
        }) {
            self.tightest = Some(point);
        }
    }
}

pub(super) struct Samples {
    left: usize,
    right: usize,
    upper: bool,
    bound: Bound,
}

impl Samples {
    pub fn new(ip: Option<IpAddr>, left: &Flow, right: &Flow, d: usize) -> Option<Self> {
        let ip = ip?;
        let src = left.endpoints[d].ip() == ip;
        let dst = left.endpoints[1 - d].ip() == ip;
        (src != dst).then(|| Self {
            left: left.id,
            right: right.id,
            upper: src,
            bound: Bound::default(),
        })
    }
    pub fn observe(&mut self, l: Segment, r: Segment) {
        let (Some(left_ns), Some(right_ns)) = (l.ns, r.ns) else {
            return;
        };
        let Some(delta_ns) = right_ns.checked_sub(left_ns) else {
            return;
        };
        self.bound.chunks += 1;
        self.bound.bytes += u64::from(l.len);
        self.bound.add(
            Anchor {
                left_stream: self.left,
                right_stream: self.right,
                left_frame: l.frame,
                right_frame: r.frame,
                left_ns,
                right_ns,
                delta_ns,
                seq: l.seq,
                end: l.end(),
            },
            self.upper,
        );
    }
}

#[derive(Default)]
pub(super) struct Estimate {
    lower: Bound,
    upper: Bound,
    rejected: u64,
    unoriented: u64,
}

impl Estimate {
    pub fn collect(
        &mut self,
        samples: Option<Samples>,
        reliable: bool,
        left: &Metrics,
        right: &Metrics,
    ) {
        let Some(samples) = samples else {
            self.unoriented += 1;
            return;
        };
        // A captured retransmission can appear on only one side. Reject the
        // whole ambiguous direction rather than choosing a convenient copy.
        if !reliable
            || [left, right]
                .iter()
                .any(|s| s.repeat_bytes != 0 || s.conflict_bytes != 0)
        {
            self.rejected += 1;
            return;
        }
        if let Some(point) = samples.bound.tightest {
            let into = if samples.upper {
                &mut self.upper
            } else {
                &mut self.lower
            };
            into.chunks += samples.bound.chunks;
            into.bytes += samples.bound.bytes;
            into.add(point, samples.upper);
        }
    }
    pub fn report(&self, ip: IpAddr, out: &mut Output) -> Result<()> {
        let lo = self.lower.tightest.as_ref().map(|v| v.delta_ns);
        let hi = self.upper.tightest.as_ref().map(|v| v.delta_ns);
        let (status, interval, detail) = match (lo, hi) {
            (Some(l), Some(h)) if l <= h => (
                "bounded",
                Some((l, h)),
                format!(" right_minus_left_ns=[{l},{h}] width_ns={}", h.abs_diff(l)),
            ),
            (Some(_), Some(_)) => (
                "inconsistent",
                None,
                " (clock, path or capture order inconsistent)".into(),
            ),
            (None, None) => (
                "insufficient",
                None,
                " (no reliable matching bidirectional payload)".into(),
            ),
            _ => ("one_sided", None, " (both directions required)".into()),
        };
        out.row("clock_estimate",json!({
            "status":status,"left_endpoint_ip":ip,"convention":"right_minus_left",
            "min_offset_ns":interval.map(|v|v.0),"max_offset_ns":interval.map(|v|v.1),
            "width_ns":interval.map(|(l,h)|h.abs_diff(l)),"left_to_right":self.upper,
            "right_to_left":self.lower,"unoriented_directions":self.unoriented,
            "rejected_directions":self.rejected
        }),format_args!("clock {status}{detail} matched_chunks={}/{} rejected={} unoriented={} (constant offset and causal capture order assumed)",
            self.upper.chunks,self.lower.chunks,self.rejected,self.unoriented))
    }
}
