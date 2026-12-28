use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::AsyncReadExt;

const PROXY_V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

pub(crate) async fn read(
    io: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Option<SocketAddr>> {
    let mut prefix = [0; 6];
    io.read_exact(&mut prefix).await?;
    if &prefix == b"PROXY " {
        let mut line = Vec::new();
        // Nginx's PROXY v1 header buffer is 107 bytes including CRLF.
        for _ in 6..107 {
            line.push(io.read_u8().await?);
            if let Some(payload) = line.strip_suffix(b"\r\n") {
                return parse_v1(payload).ok_or_else(bad_proxy_header);
            }
        }
        return Err(bad_proxy_header());
    }
    if prefix != PROXY_V2[..6] {
        return Err(bad_proxy_header());
    }
    let mut rest = [0; 10];
    io.read_exact(&mut rest).await?;
    if rest[..6] != PROXY_V2[6..] || rest[6] >> 4 != 2 {
        return Err(bad_proxy_header());
    }
    let len = u16::from_be_bytes([rest[8], rest[9]]) as usize;
    // nginx reads at most 4096 bytes including the v2 preamble.
    if len > 4096 - 16 {
        return Err(bad_proxy_header());
    }
    let mut data = vec![0; len];
    io.read_exact(&mut data).await?;
    if rest[6] & 15 != 1 || rest[7] & 15 != 1 {
        return Ok(None);
    }
    match (rest[7] >> 4, data.as_slice()) {
        (1, [a, b, c, d, _, _, _, _, hi, lo, ..]) => Ok(Some(SocketAddr::new(
            Ipv4Addr::new(*a, *b, *c, *d).into(),
            u16::from_be_bytes([*hi, *lo]),
        ))),
        (2, data) if data.len() >= 36 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).unwrap());
            Ok(Some(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([data[32], data[33]]),
            )))
        }
        (1 | 2, _) => Err(bad_proxy_header()),
        _ => Ok(None),
    }
}

fn parse_v1(data: &[u8]) -> Option<Option<SocketAddr>> {
    let mut parts = std::str::from_utf8(data).ok()?.split(' ');
    let family = parts.next()?;
    if family == "UNKNOWN" {
        return Some(None);
    }
    let ipv4 = match family {
        "TCP4" => true,
        "TCP6" => false,
        _ => return None,
    };
    let source = parts.next()?.parse::<IpAddr>().ok()?;
    let destination = parts.next()?.parse::<IpAddr>().ok()?;
    let port = parts.next()?.parse::<u16>().ok()?;
    parts.next()?.parse::<u16>().ok()?;
    (parts.next().is_none() && source.is_ipv4() == ipv4 && destination.is_ipv4() == ipv4)
        .then_some(Some(SocketAddr::new(source, port)))
}

fn bad_proxy_header() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid PROXY protocol header")
}
