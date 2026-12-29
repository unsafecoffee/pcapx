//! Extract only the TCP header and the observed portion of its payload.
//! Never treat link padding or missing snaplen bytes as TCP data.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

pub struct Packet<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub wire: u32,
    pub payload: &'a [u8],
    pub pos: u64,
    pub frame: u64,
    pub ns: Option<i64>,
}

#[derive(Debug)]
pub enum Skip {
    NonTcp,
    Fragment,
    Link,
    Incomplete,
    Invalid,
    Jumbo,
}

fn be16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn need(data: &[u8], n: usize) -> Result<(), Skip> {
    if data.len() < n {
        Err(Skip::Incomplete)
    } else {
        Ok(())
    }
}

fn ip_offset(link: u16, data: &[u8]) -> Result<(usize, u16), Skip> {
    let (mut off, mut kind) = match link {
        1 => {
            need(data, 14)?;
            (14, be16(data, 12))
        }
        113 => {
            need(data, 16)?;
            (16, be16(data, 14))
        }
        276 => {
            need(data, 20)?;
            (20, be16(data, 0))
        }
        0 | 108 => {
            need(data, 4)?;
            let af = u32::from_be_bytes(data[..4].try_into().unwrap());
            let af = if link == 0 && af > 255 {
                af.swap_bytes()
            } else {
                af
            };
            (
                4,
                match af {
                    2 => 0x0800,
                    10 | 24 | 28 | 30 => 0x86dd,
                    _ => return Err(Skip::NonTcp),
                },
            )
        }
        101 => {
            need(data, 1)?;
            (
                0,
                match data[0] >> 4 {
                    4 => 0x0800,
                    6 => 0x86dd,
                    _ => return Err(Skip::Invalid),
                },
            )
        }
        228 => (0, 0x0800),
        229 => (0, 0x86dd),
        _ => return Err(Skip::Link),
    };
    while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
        need(data, off + 4)?;
        kind = be16(data, off + 2);
        off += 4;
    }
    Ok((off, kind))
}

pub fn decode(
    link: u16,
    data: &[u8],
    pos: u64,
    frame: u64,
    ns: Option<i64>,
) -> Result<Packet<'_>, Skip> {
    let (off, kind) = ip_offset(link, data)?;
    let ip = &data[off..];
    let (src, dst, hlen, total) = match kind {
        0x0800 => {
            need(ip, 20)?;
            let len = usize::from(ip[0] & 15) * 4;
            if ip[0] >> 4 != 4 || len < 20 {
                return Err(Skip::Invalid);
            }
            if ip[9] != 6 {
                return Err(Skip::NonTcp);
            }
            if be16(ip, 6) & 0x3fff != 0 {
                return Err(Skip::Fragment);
            }
            let addr =
                |i: usize| IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&ip[i..i + 4]).unwrap()));
            (addr(12), addr(16), len, be16(ip, 2) as usize)
        }
        0x86dd => {
            need(ip, 40)?;
            if ip[0] >> 4 != 6 {
                return Err(Skip::Invalid);
            }
            let len = be16(ip, 4) as usize;
            if len == 0 {
                return Err(Skip::Jumbo);
            }
            let mut next = ip[6];
            let mut i = 40;
            while next != 6 {
                let ext = match next {
                    0 | 43 | 60 | 51 => {
                        need(ip, i + 2)?;
                        if next == 51 {
                            (ip[i + 1] as usize + 2) * 4
                        } else {
                            (ip[i + 1] as usize + 1) * 8
                        }
                    }
                    44 => {
                        need(ip, i + 8)?;
                        if be16(ip, i + 2) & 0xfff9 != 0 {
                            return Err(Skip::Fragment);
                        }
                        8
                    }
                    _ => return Err(Skip::NonTcp),
                };
                next = ip[i];
                i += ext;
                if i > 40 + len {
                    return Err(Skip::Invalid);
                }
            }
            let addr = |i: usize| {
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&ip[i..i + 16]).unwrap(),
                ))
            };
            (addr(8), addr(24), i, 40 + len)
        }
        _ => return Err(Skip::NonTcp),
    };
    if total < hlen + 20 {
        return Err(Skip::Invalid);
    }
    need(ip, hlen + 20)?;
    let tcp = &ip[hlen..total.min(ip.len())];
    let start = (tcp[12] >> 4) as usize * 4;
    if start < 20 || start > total - hlen {
        return Err(Skip::Invalid);
    }
    need(tcp, start)?;
    Ok(Packet {
        src: SocketAddr::new(src, be16(tcp, 0)),
        dst: SocketAddr::new(dst, be16(tcp, 2)),
        seq: u32::from_be_bytes(tcp[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(tcp[8..12].try_into().unwrap()),
        flags: tcp[13],
        wire: (total - hlen - start) as u32,
        payload: &tcp[start..],
        pos: pos + (off + hlen + start) as u64,
        frame,
        ns,
    })
}
