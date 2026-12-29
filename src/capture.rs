//! One sequential pass through classic PCAP or multi-section PCAPNG.
//! Borrow the reader's buffer on the hot path; copy only at buffer boundaries.
use crate::packet::{self, Packet, Skip};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};

const MAX_BLOCK: usize = 64 << 20;
const SHB: [u8; 4] = [10, 13, 13, 10];

#[derive(Clone, Copy, Default)]
struct Endian {
    le: bool,
}
impl Endian {
    fn word(self, p: &[u8]) -> u16 {
        let v = u16::from_le_bytes(p[..2].try_into().unwrap());
        if self.le { v } else { v.swap_bytes() }
    }
    fn long(self, p: &[u8]) -> u32 {
        let v = u32::from_le_bytes(p[..4].try_into().unwrap());
        if self.le { v } else { v.swap_bytes() }
    }
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Stats {
    pub format: String,
    pub frames: u64,
    pub tcp: u64,
    pub payload_bytes: u64,
    pub non_tcp: u64,
    pub ip_fragments: u64,
    pub unsupported_link: u64,
    pub short_headers: u64,
    pub invalid_headers: u64,
    pub jumbo: u64,
    pub truncated_payloads: u64,
    pub missing_timestamp: u64,
}
impl Stats {
    pub fn skipped(&self) -> u64 {
        self.ip_fragments
            + self.unsupported_link
            + self.short_headers
            + self.invalid_headers
            + self.jumbo
    }
    pub fn packet(
        &mut self,
        frame: &Frame<'_>,
        offset: u64,
        number: u64,
        visit: &mut impl FnMut(Packet) -> Result<bool>,
    ) -> Result<bool> {
        self.frames += 1;
        if frame.ns.is_none() {
            self.missing_timestamp += 1
        }
        match packet::decode(frame.link, frame.data, offset, number, frame.ns) {
            Ok(p) => {
                self.tcp += 1;
                self.payload_bytes += p.payload.len() as u64;
                self.truncated_payloads += u64::from(p.payload.len() < p.wire as usize);
                return visit(p);
            }
            Err(Skip::NonTcp) => self.non_tcp += 1,
            Err(Skip::Fragment) => self.ip_fragments += 1,
            Err(Skip::Link) => self.unsupported_link += 1,
            Err(Skip::Incomplete) => self.short_headers += 1,
            Err(Skip::Invalid) => self.invalid_headers += 1,
            Err(Skip::Jumbo) => self.jumbo += 1,
        }
        Ok(true)
    }
}

struct Reader<'a> {
    input: BufReader<&'a File>,
    scratch: Vec<u8>,
    pos: u64,
    end: u64,
    skip: &'a [(u64, u64)],
}

#[derive(Debug)]
pub struct Incomplete(u64, usize);
impl std::fmt::Display for Incomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "incomplete record at byte {} (need {} bytes)",
            self.0, self.1
        )
    }
}
impl std::error::Error for Incomplete {}

impl Reader<'_> {
    // Ranges only span complete records. PCAPNG section and interface
    // definitions must always be parsed, even when no nearby frames match.
    fn more(&mut self) -> Result<bool> {
        let before = self.pos;
        while let Some(&(start, end)) = self.skip.first() {
            ensure!(
                start >= self.pos && start < end && end <= self.end,
                "invalid time index range"
            );
            if self.pos != start {
                break;
            }
            self.pos = end;
            self.skip = &self.skip[1..];
        }
        if self.pos != before {
            self.input.seek(std::io::SeekFrom::Start(self.pos))?;
        }
        Ok(self.pos < self.end)
    }
    fn available(&self, n: usize) -> Result<()> {
        ensure!(n <= MAX_BLOCK, "record exceeds 64 MiB at byte {}", self.pos);
        if self.end - self.pos < n as u64 {
            return Err(Incomplete(self.pos, n).into());
        }
        Ok(())
    }
    fn take<T>(&mut self, n: usize, f: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        self.available(n)?;
        let data = self.input.fill_buf()?;
        self.pos += n as u64;
        if data.len() >= n {
            let result = f(&data[..n]);
            self.input.consume(n);
            result
        } else {
            self.scratch.resize(n, 0);
            self.input.read_exact(&mut self.scratch)?;
            f(&self.scratch)
        }
    }
    fn header<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N, |p| Ok(p.try_into().unwrap()))
    }
}

#[derive(Clone, Copy)]
struct Interface {
    #[cfg(unix)]
    id: u64,
    link: u16,
    snap: usize,
    units: u128,
    offset: i64,
}
impl Interface {
    fn parse(e: Endian, body: &[u8], _id: u64) -> Result<Self> {
        ensure!(body.len() >= 8, "short interface block");
        let mut iface = Self {
            #[cfg(unix)]
            id: _id,
            link: e.word(body),
            snap: e.long(&body[4..]) as usize,
            units: 1_000_000,
            offset: 0,
        };
        let mut rest = &body[8..];
        while !rest.is_empty() {
            let code = e.word(rest);
            let n = usize::from(e.word(&rest[2..]));
            let size = 4 + pad(n);
            ensure!(size <= rest.len(), "bad interface option length");
            match code {
                0 => {
                    ensure!(n == 0, "bad option terminator");
                    break;
                }
                9 => {
                    ensure!(n == 1, "bad if_tsresol");
                    let v = rest[4];
                    iface.units = if v < 128 {
                        10_u128.saturating_pow(v as u32)
                    } else {
                        1_u128 << (v & 127)
                    };
                }
                14 => {
                    ensure!(n == 8, "bad if_tsoffset");
                    let v = i64::from_le_bytes(rest[4..12].try_into().unwrap());
                    iface.offset = if e.le { v } else { v.swap_bytes() };
                }
                _ => {}
            }
            rest = &rest[size..];
        }
        Ok(iface)
    }
    fn time(self, ticks: u64) -> Option<i64> {
        let t = (ticks as u128 * 1_000_000_000 / self.units) as i128;
        i64::try_from(t + self.offset as i128 * 1_000_000_000).ok()
    }
}
fn pad(n: usize) -> usize {
    (n + 3) & !3
}

/// A complete capture record before network protocol decoding.
pub struct Frame<'a> {
    pub link: u16,
    pub data: &'a [u8],
    pub pos: u64,
    pub ns: Option<i64>,
    #[cfg(unix)]
    pub record: Record,
}

#[cfg(unix)]
pub struct Record {
    pub start: u64,
    pub end: u64,
    pub wire: u32,
    pub captured: u32,
    pub interface: u64,
    pub last_definition: u64,
}

pub fn scan(file: &File, mut visit: impl FnMut(Packet) -> Result<bool>) -> Result<Stats> {
    let mut stats = Stats::default();
    let format = frames::<false>(file, file.metadata()?.len(), &[], |frame| {
        stats.packet(&frame, frame.pos, stats.frames + 1, &mut visit)
    })?;
    stats.format = format.into();
    Ok(stats)
}

fn classic(magic: [u8; 4]) -> Option<(bool, bool)> {
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => Some((true, false)),
        [0xa1, 0xb2, 0xc3, 0xd4] => Some((false, false)),
        [0x4d, 0x3c, 0xb2, 0xa1] => Some((true, true)),
        [0xa1, 0xb2, 0x3c, 0x4d] => Some((false, true)),
        _ => None,
    }
}

#[cfg(unix)]
pub fn recognized(magic: [u8; 4]) -> bool {
    magic == SHB || classic(magic).is_some()
}

/// The time index never consumes frame bytes. In that pass a classic PCAP
/// can advance directly to the next header without materializing payloads.
pub fn frames<const HEADERS_ONLY: bool>(
    mut file: &File,
    end: u64,
    skip: &[(u64, u64)],
    mut visit: impl FnMut(Frame<'_>) -> Result<bool>,
) -> Result<&'static str> {
    file.rewind()?;
    let mut r = Reader {
        input: BufReader::with_capacity(
            (end.min(if HEADERS_ONLY {
                64 << 10
            } else if skip.is_empty() {
                2 << 20
            } else {
                128 << 10
            }) as usize)
                .max(1),
            file,
        ),
        scratch: Vec::new(),
        pos: 0,
        end,
        skip,
    };
    let magic = r.header::<4>()?;
    if magic == SHB {
        ng(&mut r, &mut visit)?;
        Ok("pcapng")
    } else {
        let (le, nano) = classic(magic).with_context(|| {
            format!("unknown capture magic {magic:02x?}; expected uncompressed PCAP or PCAPNG")
        })?;
        let e = Endian { le };
        let h = r.header::<20>()?;
        ensure!(e.word(&h) == 2 && e.word(&h[2..]) == 4, "expected pcap 2.4");
        let link = e.long(&h[16..]) as u16;
        while r.more()? {
            let h = r.header::<16>()?;
            let cap = e.long(&h[8..]) as usize;
            let secs = e.long(&h) as i64;
            let frac = e.long(&h[4..]) as i64 * if nano { 1 } else { 1000 };
            let ns = (frac < 1_000_000_000).then_some(secs * 1_000_000_000 + frac);
            let pos = r.pos;
            let mut emit = |data: &[u8]| {
                visit(Frame {
                    link,
                    data,
                    pos,
                    ns,
                    #[cfg(unix)]
                    record: Record {
                        start: pos - 16,
                        end: pos + cap as u64,
                        wire: e.long(&h[12..]),
                        captured: cap as u32,
                        interface: 0,
                        last_definition: 0,
                    },
                })
            };
            let more = if HEADERS_ONLY {
                r.available(cap)?;
                r.input.seek_relative(cap as i64)?;
                r.pos += cap as u64;
                emit(&[])?
            } else {
                r.take(cap, emit)?
            };
            if !more {
                break;
            }
        }
        Ok("pcap")
    }
}

fn ng(r: &mut Reader, visit: &mut impl FnMut(Frame<'_>) -> Result<bool>) -> Result<()> {
    let mut interfaces = Vec::<Interface>::new();
    let mut e = Endian::default();
    let mut kind = SHB;
    #[cfg(unix)]
    let mut last_definition = 0;
    loop {
        let start = r.pos - 4;
        let size = r.header::<4>()?;
        let shb = kind == SHB;
        if shb {
            e.le = match r.header::<4>()? {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => bail!("invalid section byte order at byte {start}"),
            };
            interfaces.clear();
        }
        let len = e.long(&size) as usize;
        ensure!(
            len % 4 == 0 && len >= if shb { 28 } else { 12 },
            "invalid block length {len} at byte {start}"
        );
        let pos = r.pos;
        #[cfg(unix)]
        if shb || e.long(&kind) == 1 {
            last_definition = start;
        }
        let more = r
            .take(len - (pos - start) as usize, |rest| {
                let (body, tail) = rest.split_at(rest.len() - 4);
                ensure!(tail == size, "block length trailer mismatch");
                match e.long(&kind) {
                    0x0a0d0d0a => ensure!(e.word(body) == 1, "unsupported pcapng version"),
                    1 => interfaces.push(Interface::parse(e, body, start)?),
                    v @ (2 | 6) => {
                        ensure!(body.len() >= 20, "short packet block");
                        let id = if v == 2 {
                            u32::from(e.word(body))
                        } else {
                            e.long(body)
                        };
                        let iface = interfaces
                            .get(id as usize)
                            .context("unknown packet interface")?;
                        let ticks =
                            (e.long(&body[4..]) as u64) << 32 | u64::from(e.long(&body[8..]));
                        let cap = e.long(&body[12..]) as usize;
                        ensure!(pad(cap) <= body.len() - 20, "invalid captured length");
                        return visit(Frame {
                            link: iface.link,
                            data: &body[20..20 + cap],
                            pos: pos + 20,
                            ns: iface.time(ticks),
                            #[cfg(unix)]
                            record: Record {
                                start,
                                end: start + len as u64,
                                wire: e.long(&body[16..]),
                                captured: cap as u32,
                                interface: iface.id,
                                last_definition,
                            },
                        });
                    }
                    3 => {
                        ensure!(body.len() >= 4, "short simple packet");
                        let iface = interfaces
                            .first()
                            .context("missing interface for simple packet")?;
                        let wire = e.long(body) as usize;
                        let cap = if iface.snap == 0 {
                            wire
                        } else {
                            wire.min(iface.snap)
                        };
                        ensure!(pad(cap) == body.len() - 4, "wrong simple packet size");
                        return visit(Frame {
                            link: iface.link,
                            data: &body[4..4 + cap],
                            pos: pos + 4,
                            ns: None,
                            #[cfg(unix)]
                            record: Record {
                                start,
                                end: start + len as u64,
                                wire: wire as u32,
                                captured: cap as u32,
                                interface: iface.id,
                                last_definition,
                            },
                        });
                    }
                    _ => {}
                }
                Ok(true)
            })
            .with_context(|| format!("pcapng block at byte {start}"))?;
        if !more || !r.more()? {
            break;
        }
        kind = r.header::<4>()?;
    }
    Ok(())
}
