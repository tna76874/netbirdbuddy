//! A minimal DNS client (UDP, TCP when truncated) to ask the authoritative name servers of a
//! zone directly. Recursive resolvers cache; for debugging a CNAME chain it matters what each
//! name server of each zone answers right now.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const DNAME: u16 = 39;

pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const REFUSED: u8 = 5;

const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq)]
pub struct Rr {
    pub name: String,
    pub rtype: u16,
    pub data: String,
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub rcode: u8,
    /// authoritative answer (AA bit)
    pub aa: bool,
    pub answers: Vec<Rr>,
    pub authority: Vec<Rr>,
}

pub fn rcode_name(rc: u8) -> String {
    match rc {
        NOERROR => "NOERROR".into(),
        1 => "FORMERR".into(),
        SERVFAIL => "SERVFAIL".into(),
        NXDOMAIN => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        REFUSED => "REFUSED".into(),
        n => format!("RCODE{n}"),
    }
}

/// lower case, no trailing dot
pub fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(&id.to_be_bytes());
    // flags 0: no recursion desired (we ask authoritative servers)
    m.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in norm(name).split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            bail!("label too long in {name}");
        }
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    Ok(m)
}

fn u16_at(m: &[u8], p: usize) -> Result<u16> {
    m.get(p..p + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .context("short DNS message")
}

fn read_name(m: &[u8], pos: &mut usize) -> Result<String> {
    let mut labels: Vec<String> = vec![];
    let mut p = *pos;
    let mut jumped = false;
    for _ in 0..128 {
        let len = *m.get(p).context("short DNS message")? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = (u16_at(m, p)? & 0x3FFF) as usize;
            if !jumped {
                *pos = p + 2;
            }
            jumped = true;
            p = ptr;
            continue;
        }
        if len == 0 {
            if !jumped {
                *pos = p + 1;
            }
            return Ok(labels.join("."));
        }
        let l = m.get(p + 1..p + 1 + len).context("short DNS message")?;
        labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
        p += 1 + len;
    }
    bail!("DNS name compression loop")
}

fn read_rr(m: &[u8], pos: &mut usize) -> Result<Rr> {
    let name = read_name(m, pos)?;
    let rtype = u16_at(m, *pos)?;
    let rdlen = u16_at(m, *pos + 8)? as usize;
    let start = *pos + 10;
    let rdata = m.get(start..start + rdlen).context("short DNS message")?;
    let data = match rtype {
        A if rdlen == 4 => IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]).to_string(),
        AAAA if rdlen == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(rdata);
            IpAddr::from(b).to_string()
        }
        NS | CNAME | DNAME | SOA => {
            let mut p = start;
            read_name(m, &mut p)?
        }
        TXT => {
            let mut s = String::new();
            let mut i = 0;
            while i < rdata.len() {
                let l = rdata[i] as usize;
                s.push_str(&String::from_utf8_lossy(
                    rdata.get(i + 1..i + 1 + l).context("bad TXT record")?,
                ));
                i += 1 + l;
            }
            s
        }
        _ => hex::encode(rdata),
    };
    *pos = start + rdlen;
    Ok(Rr { name, rtype, data })
}

pub fn parse(m: &[u8], id: u16) -> Result<Reply> {
    if u16_at(m, 0)? != id {
        bail!("DNS reply with a wrong id");
    }
    let flags = u16_at(m, 2)?;
    let (qd, an, ns) = (u16_at(m, 4)?, u16_at(m, 6)?, u16_at(m, 8)?);
    let mut pos = 12;
    for _ in 0..qd {
        read_name(m, &mut pos)?;
        pos += 4;
    }
    let mut answers = vec![];
    for _ in 0..an {
        answers.push(read_rr(m, &mut pos)?);
    }
    let mut authority = vec![];
    for _ in 0..ns {
        authority.push(read_rr(m, &mut pos)?);
    }
    Ok(Reply {
        rcode: (flags & 0x000F) as u8,
        aa: flags & 0x0400 != 0,
        answers,
        authority,
    })
}

/// ask `server` (port 53) directly, no recursion (authoritative servers)
pub fn query(server: IpAddr, name: &str, qtype: u16) -> Result<Reply> {
    query_flags(SocketAddr::new(server, 53), name, qtype, 0, 0)
}

/// ask a recursive resolver (RD), `cd`: DNSSEC checking disabled
pub fn query_recursive(server: IpAddr, name: &str, qtype: u16, cd: bool) -> Result<Reply> {
    query_recursive_at(SocketAddr::new(server, 53), name, qtype, cd)
}

/// the same at any address and port
pub fn query_recursive_at(addr: SocketAddr, name: &str, qtype: u16, cd: bool) -> Result<Reply> {
    query_flags(addr, name, qtype, 0x01, if cd { 0x10 } else { 0 })
}

/// the same over TCP only (some networks drop UDP to public resolvers)
pub fn query_recursive_tcp(server: IpAddr, name: &str, qtype: u16) -> Result<Reply> {
    let mut idb = [0u8; 2];
    getrandom::getrandom(&mut idb).ok();
    let id = u16::from_be_bytes(idb);
    let mut q = build_query(id, name, qtype)?;
    q[2] |= 0x01;
    query_tcp(SocketAddr::new(server, 53), &q, id).with_context(|| format!("{server} TCP port 53"))
}

fn query_flags(addr: SocketAddr, name: &str, qtype: u16, f2: u8, f3: u8) -> Result<Reply> {
    let server = addr.ip();
    let mut idb = [0u8; 2];
    getrandom::getrandom(&mut idb).ok();
    let id = u16::from_be_bytes(idb);
    let mut q = build_query(id, name, qtype)?;
    q[2] |= f2;
    q[3] |= f3;
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind)?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    let mut buf = vec![0u8; 4096];
    let mut last = None;
    for _ in 0..2 {
        sock.send_to(&q, addr)?;
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from == addr => {
                let truncated = buf.len() > 2 && buf[2] & 0x02 != 0;
                if truncated {
                    return query_tcp(addr, &q, id);
                }
                return parse(&buf[..n], id);
            }
            Ok(_) => continue,
            Err(e) => last = Some(e),
        }
    }
    Err(last
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("no reply")))
    .with_context(|| format!("{server} port {}", addr.port()))
}

fn query_tcp(addr: SocketAddr, q: &[u8], id: u16) -> Result<Reply> {
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.write_all(&(q.len() as u16).to_be_bytes())?;
    s.write_all(q)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut m)?;
    parse(&m, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a reply: _acme-challenge.wiki.nb.example.org CNAME wiki.acme.other.net (compressed)
    fn reply() -> Vec<u8> {
        let id = 0x1234;
        let mut m = build_query(id, "_acme-challenge.wiki.nb.example.org", TXT).unwrap();
        m[2] = 0x84; // QR + AA
        m[3] = 0x00;
        m[7] = 2; // two answers
                  // answer 1: name = pointer to the question (offset 12), CNAME
        m.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 1, 44]);
        let target = [
            &[4u8][..],
            b"wiki",
            &[4],
            b"acme",
            &[5],
            b"other",
            &[3],
            b"net",
            &[0],
        ]
        .concat();
        let target_off = m.len() + 2;
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        m.extend_from_slice(&target);
        // answer 2: wiki.acme.other.net TXT "abc" "def"
        m.extend_from_slice(&[0xC0, target_off as u8, 0, 16, 0, 1, 0, 0, 0, 60, 0, 8]);
        m.extend_from_slice(&[3, b'a', b'b', b'c', 3, b'd', b'e', b'f']);
        m
    }

    #[test]
    fn parse_chain() {
        let r = parse(&reply(), 0x1234).unwrap();
        assert!(r.aa);
        assert_eq!(r.rcode, NOERROR);
        assert_eq!(
            r.answers[0],
            Rr {
                name: "_acme-challenge.wiki.nb.example.org".into(),
                rtype: CNAME,
                data: "wiki.acme.other.net".into()
            }
        );
        assert_eq!(r.answers[1].name, "wiki.acme.other.net");
        assert_eq!(r.answers[1].data, "abcdef");
        assert!(parse(&reply(), 0x9999).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(norm("Wiki.Example.ORG."), "wiki.example.org");
        assert!(build_query(1, &format!("{}.org", "a".repeat(64)), A).is_err());
        assert!(parse(&[0x12, 0x34, 0x84], 0x1234).is_err());
    }
}
