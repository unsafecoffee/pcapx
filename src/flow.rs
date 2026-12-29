use crate::packet::{ACK, FIN, Packet, RST, SYN};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::SocketAddr};

pub type Pair = [SocketAddr; 2];
pub const DIR: [&str; 2] = ["a2b", "b2a"];
pub const WRAP: i64 = 1_i64 << 32;

/// Map a 32-bit sequence number to its nearest occurrence around a known
/// sequence. Like TCP serial arithmetic this assumes a distance < 2^31.
pub fn extend(raw: u32, anchor: i64) -> i64 {
    anchor + i64::from(raw.wrapping_sub(anchor as u32) as i32)
}

#[derive(Default, Serialize, Deserialize, Debug)]
pub struct Side {
    pub isn: Option<u32>,
    pub fin: Option<i64>,
    pub packets: u64,
    pub payload_packets: u64,
    pub captured: u64,
    pub wire: u64,
    pub truncated: u64,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub ack_max: Option<i64>,
    pub ack_frame: Option<u64>,
    pub out_of_order_or_repeat: u64,
    pub ambiguous_seq: bool,
}
impl Side {
    fn observe(&mut self, p: &Packet) -> i64 {
        self.packets += 1;
        let syn = p.flags & SYN != 0;
        let raw = p.seq.wrapping_add(u32::from(syn));
        let seq = match self.end {
            Some(ref_seq) => {
                if raw.wrapping_sub(ref_seq as u32) == 1 << 31 {
                    self.ambiguous_seq = true;
                }
                extend(raw, ref_seq)
            }
            None => i64::from(p.seq) + i64::from(syn),
        };
        if syn {
            self.isn = Some(p.seq)
        }
        let end = seq + i64::from(p.wire);
        if p.flags & FIN != 0 {
            self.fin = Some(end)
        }
        if p.wire > 0 {
            self.payload_packets += 1;
            self.captured += p.payload.len() as u64;
            self.wire += u64::from(p.wire);
            self.truncated += u64::from(p.wire > p.payload.len() as u32);
            if self.end.is_some_and(|last| seq < last) {
                self.out_of_order_or_repeat += 1
            }
        }
        if syn || p.wire > 0 || p.flags & FIN != 0 {
            if self.end.is_none() {
                self.ack_max = self.ack_max.map(|ack| extend(ack as u32, seq));
            }
            self.start = Some(self.start.map_or(seq, |x| x.min(seq)));
            self.end = Some(self.end.map_or(end, |x| x.max(end)));
            if self.isn.is_some_and(|isn| seq <= i64::from(isn))
                || self.fin.is_some_and(|fin| fin < self.end.unwrap())
            {
                self.ambiguous_seq = true;
            }
        }
        seq
    }
    fn ack(&mut self, raw: u32, frame: u64) {
        let n = extend(raw, self.end.or(self.ack_max).unwrap_or(i64::from(raw)));
        if self.ack_max.is_none_or(|previous| n > previous) {
            self.ack_max = Some(n);
            self.ack_frame = Some(frame);
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Flow {
    pub id: usize,
    pub endpoints: Pair,
    pub first_frame: u64,
    pub last_frame: u64,
    pub first_ns: Option<i64>,
    pub last_ns: Option<i64>,
    pub sides: [Side; 2],
    pub rst: bool,
}

impl Flow {
    fn new_generation(&self, p: &Packet, d: usize) -> bool {
        if p.flags & SYN == 0 {
            // A missed SYN or a late segment after reset cannot safely
            // continue the old byte stream. A FIN closes only its own side:
            // allow retransmission up to its sequence and data in reverse.
            return p.wire != 0
                && (self.rst
                    || self.sides[d]
                        .fin
                        .is_some_and(|fin| extend(p.seq, fin) + i64::from(p.wire) > fin));
        }
        let side = &self.sides[d];
        let other = &self.sides[1 - d];
        if self.rst || self.sides.iter().all(|s| s.fin.is_some()) {
            return true;
        }
        if let Some(isn) = side.isn {
            return p.seq != isn;
        }
        // A first SYN-ACK can arrive after SYN, or be captured before its
        // SYN. Keep these together; do not attach a new open to midstream data.
        if other.isn.is_none() || side.wire != 0 || side.fin.is_some() {
            return true;
        }
        if p.flags & ACK != 0 {
            // An ACK in SYN-ACK must cover at least the peer's SYN.
            return extend(p.ack, i64::from(other.isn.unwrap())) <= i64::from(other.isn.unwrap());
        }
        // SYN-ACK was observed first. A different client's SYN can share the
        // tuple; require its sequence to agree with the previous SYN-ACK.
        side.ack_max
            .is_none_or(|n| n as u32 != p.seq.wrapping_add(1).wrapping_add(p.wire))
    }
    pub fn key(&self, d: usize) -> u64 {
        self.id as u64 * 2 + d as u64
    }
}

#[derive(Default)]
pub struct Tracker {
    current: HashMap<Pair, usize>,
    pub flows: Vec<Flow>,
}
impl Tracker {
    pub fn observe(&mut self, p: &Packet) -> (&Flow, usize, i64) {
        let d = usize::from(p.src > p.dst);
        let endpoints = if d == 0 {
            [p.src, p.dst]
        } else {
            [p.dst, p.src]
        };
        let id = match self.current.get(&endpoints) {
            Some(&id) if !self.flows[id].new_generation(p, d) => id,
            _ => {
                let id = self.flows.len();
                let after_close =
                    self.current.insert(endpoints, id).is_some() && p.flags & SYN == 0;
                let mut flow = Flow {
                    id,
                    endpoints,
                    first_frame: p.frame,
                    last_frame: p.frame,
                    first_ns: p.ns,
                    last_ns: p.ns,
                    sides: Default::default(),
                    rst: false,
                };
                flow.sides[d].ambiguous_seq = after_close;
                self.flows.push(flow);
                id
            }
        };
        let flow = &mut self.flows[id];
        flow.last_frame = p.frame;
        flow.last_ns = p.ns;
        flow.rst |= p.flags & RST != 0;
        let seq = flow.sides[d].observe(p);
        if !flow.rst && p.flags & ACK != 0 {
            flow.sides[1 - d].ack(p.ack, p.frame)
        }
        (flow, d, seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extend_around_multiple_wraps() {
        for base in [-2 * WRAP - 5, -1, 0, 1, WRAP - 1, 15 * WRAP + 18] {
            for step in [-2_147_483_647, -1000, -1, 0, 1, 1000, 2_147_483_647] {
                let want = base + step;
                assert_eq!(extend(want as u32, base), want);
            }
        }
    }
}
