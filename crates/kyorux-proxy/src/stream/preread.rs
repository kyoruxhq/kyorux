use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const PREREAD_LIMIT: usize = 16 * 1024;

/// Read only the records needed to route a ClientHello. The complete records
/// are replayed byte-for-byte, including any data following the handshake.
pub(super) async fn client_hello(io: &mut TcpStream) -> io::Result<(Vec<u8>, Option<String>)> {
    let mut prefix = Vec::new();
    let mut hello = Vec::new();
    loop {
        let mut header = [0; 5];
        io.read_exact(&mut header).await?;
        prefix.extend_from_slice(&header);
        if header[0] != 22 || header[1] != 3 {
            return Ok((prefix, None));
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let end = prefix.len() + len;
        if end > PREREAD_LIMIT || len == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid TLS preread record length",
            ));
        }
        let start = prefix.len();
        prefix.resize(end, 0);
        io.read_exact(&mut prefix[start..]).await?;
        hello.extend_from_slice(&prefix[start..]);
        if hello.first() != Some(&1) {
            return Ok((prefix, None));
        }
        if let [_, a, b, c, ..] = hello[..] {
            let size = u32::from_be_bytes([0, a, b, c]) as usize;
            if let Some(body) = hello.get(4..4 + size) {
                return Ok((prefix, sni(body).map(str::to_owned)));
            }
        }
    }
}

fn take<'a>(slice: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (value, rest) = slice.split_at_checked(count)?;
    *slice = rest;
    Some(value)
}

fn field<'a>(slice: &mut &'a [u8], bytes: usize) -> Option<&'a [u8]> {
    let len = take(slice, bytes)?
        .iter()
        .fold(0, |acc, &b| (acc << 8) | usize::from(b));
    take(slice, len)
}

fn sni(mut hello: &[u8]) -> Option<&str> {
    take(&mut hello, 34)?;
    field(&mut hello, 1)?;
    field(&mut hello, 2)?;
    field(&mut hello, 1)?;
    let mut extensions = field(&mut hello, 2)?;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut value = field(&mut extensions, 2)?;
        if kind == [0, 0] {
            let mut list = field(&mut value, 2)?;
            while !list.is_empty() {
                let kind = take(&mut list, 1)?;
                let name = field(&mut list, 2)?;
                if kind == [0] && !name.is_empty() && !name.contains(&0) {
                    return std::str::from_utf8(name).ok();
                }
            }
        }
    }
    None
}

pub(super) struct Replay {
    pub io: TcpStream,
    pub prefix: std::io::Cursor<Vec<u8>>,
}

impl AsyncRead for Replay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let offset = self.prefix.position() as usize;
        let rest = &self.prefix.get_ref()[offset..];
        if rest.is_empty() {
            Pin::new(&mut self.io).poll_read(cx, out)
        } else {
            let count = rest.len().min(out.remaining());
            out.put_slice(&rest[..count]);
            self.prefix.set_position((offset + count) as u64);
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for Replay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
