use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use hyper::http::uri::Authority;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

use crate::case::Request;

pub type Headers = Vec<(String, Vec<u8>)>;

pub struct Response {
    pub status: u16,
    pub headers: Headers,
    pub trailers: Headers,
    pub body: Vec<u8>,
}

pub fn header_values<'a>(headers: &'a Headers, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter_map(move |(key, value)| key.eq_ignore_ascii_case(name).then_some(value.as_slice()))
}

pub fn owned_headers(headers: &[httparse::Header<'_>]) -> Headers {
    headers
        .iter()
        .map(|header| (header.name.to_owned(), header.value.to_vec()))
        .collect()
}

pub async fn send(address: &Authority, request: &Request) -> Result<Response> {
    timeout(Duration::from_secs(10), exchange(address, request))
        .await
        .context("HTTP request timed out")?
}

async fn exchange(address: &Authority, request: &Request) -> Result<Response> {
    let mut stream = TcpStream::connect((
        address.host().trim_matches(['[', ']']),
        address.port_u16().unwrap_or(80),
    ))
    .await
    .with_context(|| format!("connecting to {address}"))?;
    // Emit the case's header lines directly to preserve interleaved duplicate names.
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, request.target);
    for (name, value) in &request.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let has_header = |name| {
        request
            .headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    if !has_header("host") {
        head.push_str(&format!("Host: {address}\r\n"));
    }
    if !has_header("connection") {
        head.push_str("Connection: close\r\n");
    }
    let request_body = request.body_bytes()?;
    if request.chunks.is_some() {
        head.push_str("Transfer-Encoding: chunked\r\n");
    } else if !request_body.is_empty() && !has_header("content-length") {
        head.push_str(&format!("Content-Length: {}\r\n", request_body.len()));
    }
    head.push_str("\r\n");
    let mut initial = request.connection_prefix()?;
    initial.extend_from_slice(head.as_bytes());
    stream.write_all(&initial).await?;
    if let Some(chunks) = &request.chunks {
        for chunk in chunks {
            stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            stream.write_all(chunk.as_bytes()).await?;
            stream.write_all(b"\r\n").await?;
        }
        stream.write_all(b"0\r\n\r\n").await?;
    } else {
        stream.write_all(&request_body).await?;
    }

    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    let (status, headers) = loop {
        loop {
            let start = head.len();
            read_line(&mut reader, &mut head).await?;
            if &head[start..] == b"\r\n" {
                break;
            }
        }
        let mut storage = [httparse::EMPTY_HEADER; 256];
        let mut parsed = httparse::Response::new(&mut storage);
        ensure!(
            parsed.parse(&head)?.is_complete(),
            "incomplete HTTP response head"
        );
        let status = parsed.code.context("missing response status")?;
        if !(100..200).contains(&status) || status == 101 {
            break (status, owned_headers(parsed.headers));
        }
        head.clear();
    };

    let (body, trailers) = if request.method == "HEAD"
        || matches!(status, 101 | 204 | 304)
        || (request.method == "CONNECT" && (200..300).contains(&status))
    {
        (Vec::new(), Vec::new())
    } else {
        read_body(&mut reader, &headers).await?
    };
    Ok(Response {
        status,
        headers,
        trailers,
        body,
    })
}

async fn read_line(reader: &mut BufReader<TcpStream>, line: &mut Vec<u8>) -> Result<()> {
    const MAX_HEAD: usize = 64 * 1024;
    let limit = MAX_HEAD.saturating_sub(line.len());
    let read = (&mut *reader)
        .take(limit as u64)
        .read_until(b'\n', line)
        .await?;
    ensure!(
        read > 0 && line.len() < MAX_HEAD && line.ends_with(b"\r\n"),
        "invalid or oversized HTTP response line"
    );
    Ok(())
}

async fn read_body(
    reader: &mut BufReader<TcpStream>,
    headers: &Headers,
) -> Result<(Vec<u8>, Headers)> {
    let mut body = Vec::new();
    let codings: Vec<_> = header_values(headers, "transfer-encoding").collect();
    if !codings.is_empty() {
        ensure!(
            codings.len() == 1 && codings[0].eq_ignore_ascii_case(b"chunked"),
            "unsupported response transfer-encoding {:?}",
            codings
                .iter()
                .map(|value| String::from_utf8_lossy(value))
                .collect::<Vec<_>>(),
        );
        let mut line = Vec::new();
        loop {
            line.clear();
            read_line(reader, &mut line).await?;
            let httparse::Status::Complete((_, size)) = httparse::parse_chunk_size(&line)
                .map_err(|_| anyhow::anyhow!("invalid HTTP chunk size"))?
            else {
                bail!("incomplete HTTP chunk size");
            };
            if size == 0 {
                line.clear();
                loop {
                    let start = line.len();
                    read_line(reader, &mut line).await?;
                    if &line[start..] == b"\r\n" {
                        let mut storage = [httparse::EMPTY_HEADER; 256];
                        let httparse::Status::Complete((_, trailers)) =
                            httparse::parse_headers(&line, &mut storage)?
                        else {
                            bail!("incomplete HTTP response trailers");
                        };
                        return Ok((body, owned_headers(trailers)));
                    }
                }
            }
            read_bytes(reader, size, &mut body).await?;
            let mut ending = [0; 2];
            reader.read_exact(&mut ending).await?;
            ensure!(ending == *b"\r\n", "invalid HTTP chunk terminator");
        }
    }

    let mut lengths = header_values(headers, "content-length");
    if let Some(length) = lengths.next() {
        if lengths.any(|other| other != length) {
            bail!("conflicting response content-length headers");
        }
        read_bytes(reader, std::str::from_utf8(length)?.parse()?, &mut body).await?;
    } else {
        reader.read_to_end(&mut body).await?;
    }
    Ok((body, Vec::new()))
}

async fn read_bytes(
    reader: &mut BufReader<TcpStream>,
    size: u64,
    body: &mut Vec<u8>,
) -> Result<()> {
    let read = reader.take(size).read_to_end(body).await?;
    ensure!(read as u64 == size, "truncated HTTP response body");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn sends_literal_target_and_reads_chunked_response_with_trailers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap().to_string().parse().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let expected = b"POST /p?x=%2F&x= HTTP/1.1\r\nX-Test: first\r\nX-Other: yes\r\nx-test: second\r\nHost: local\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx";
            let mut bytes = vec![0; expected.len()];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: one\r\nX-Test: two\r\n\r\n2\r\nab\r\n1;extra=true\r\nc\r\n0\r\nX-Trailer: yes\r\n\r\n").await.unwrap();
        });
        let response = send(
            &authority,
            &Request {
                method: "POST".into(),
                chunks: None,
                target: "/p?x=%2F&x=".into(),
                headers: vec![
                    ("X-Test".into(), "first".into()),
                    ("X-Other".into(), "yes".into()),
                    ("x-test".into(), "second".into()),
                    ("Host".into(), "local".into()),
                ],
                body: "x".into(),
                body_base64: None,
                connection_prefix_base64: None,
            },
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"abc");
        assert_eq!(
            header_values(&response.headers, "x-test").collect::<Vec<_>>(),
            [b"one", b"two"]
        );
    }
}
