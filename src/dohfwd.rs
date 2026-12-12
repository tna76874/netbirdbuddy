//! A local DNS forwarder for lego: plain DNS on 127.0.0.1 (UDP and TCP), relayed to public
//! resolvers over HTTPS (RFC 8484, by IP address). For networks that block port 53 to public
//! resolvers but let HTTPS through. lego runs on the host network and reaches it there.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const UPSTREAMS: [&str; 2] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

/// a running forwarder; it lives until the process ends
pub struct Forwarder {
    pub addr: SocketAddr,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build()
}

/// one DNS message over HTTPS; the reply keeps the id of the query
pub fn relay(agent: &ureq::Agent, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() < 12 {
        bail!("short DNS message");
    }
    let mut last = None;
    for url in UPSTREAMS {
        let r = agent
            .post(url)
            .set("content-type", "application/dns-message")
            .set("accept", "application/dns-message")
            .send_bytes(query);
        match r {
            Ok(resp) => {
                let mut body = vec![];
                resp.into_reader()
                    .take(65_535)
                    .read_to_end(&mut body)
                    .context("DNS over HTTPS reply")?;
                if body.len() < 12 {
                    last = Some(anyhow::anyhow!("{url}: short reply"));
                    continue;
                }
                body[0] = query[0];
                body[1] = query[1];
                return Ok(body);
            }
            Err(e) => last = Some(anyhow::Error::from(e).context(url)),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no upstream")))
}

/// start on 127.0.0.1, the same free port for UDP and TCP
pub fn start() -> Result<Forwarder> {
    let (udp, tcp) = bind().context("local DNS forwarder: no free port on 127.0.0.1")?;
    let addr = udp.local_addr()?;
    let agent = agent();
    let udp = Arc::new(udp);
    {
        let udp = udp.clone();
        let agent = agent.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                let q = buf[..n].to_vec();
                let (udp, agent) = (udp.clone(), agent.clone());
                thread::spawn(move || {
                    if let Ok(r) = relay(&agent, &q) {
                        // longer than a UDP reply may be: send the TC bit, lego retries on TCP
                        let r = if r.len() > 1232 { truncated(&q) } else { r };
                        let _ = udp.send_to(&r, from);
                    }
                });
            }
        });
    }
    thread::spawn(move || {
        for s in tcp.incoming().flatten() {
            let agent = agent.clone();
            thread::spawn(move || {
                let _ = serve_tcp(s, &agent);
            });
        }
    });
    Ok(Forwarder { addr })
}

fn bind() -> Result<(UdpSocket, TcpListener)> {
    for _ in 0..20 {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)) {
            return Ok((udp, tcp));
        }
    }
    bail!("no port free for both UDP and TCP")
}

fn serve_tcp(mut s: TcpStream, agent: &ureq::Agent) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).is_err() {
            return Ok(());
        }
        let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut q)?;
        let r = relay(agent, &q)?;
        s.write_all(&(r.len() as u16).to_be_bytes())?;
        s.write_all(&r)?;
    }
}

/// header + question of the query with QR and TC set, no records
fn truncated(q: &[u8]) -> Vec<u8> {
    let mut r = q.to_vec();
    r[2] |= 0x82; // QR, TC
    r[6..12].fill(0); // no answer, authority, additional records
                      // drop an EDNS OPT record of the query (additional section): keep header + question
    let mut pos = 12;
    while pos < r.len() && r[pos] != 0 {
        pos += 1 + r[pos] as usize;
    }
    let end = (pos + 5).min(r.len());
    r.truncate(end);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_reply() {
        let mut q =
            crate::dnswire::build_query(0x4242, "a.example.org", crate::dnswire::TXT).unwrap();
        // pretend one additional record (EDNS) follows
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let r = truncated(&q);
        assert_eq!(&r[..2], &[0x42, 0x42]);
        assert_eq!(r[2] & 0x82, 0x82);
        assert_eq!(&r[6..12], &[0; 6]);
        // header (12) + name (15) + type/class (4)
        assert_eq!(r.len(), 12 + 15 + 4);
    }
}
