//! Read and filter every Cookie field without requiring UTF-8.
use http::{HeaderMap, HeaderValue, header::COOKIE};

fn pairs(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter(|p| !p.is_empty())
        .map(<[u8]>::trim_ascii_start)
}

/// Like nginx's $cookie_name, use the first case-insensitive match.
pub fn first<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    pairs(headers).find_map(|pair| {
        let i = pair.iter().position(|b| *b == b'=')?;
        pair[..i]
            .trim_ascii_end()
            .eq_ignore_ascii_case(name.as_bytes())
            .then(|| pair[i + 1..].trim_ascii_start())
    })
}

/// Read lua-resty-session chunks in order, stopping at the first missing
/// suffix. Callers verify the authenticated length before using the payload.
pub fn chunks(headers: &HeaderMap, name: &str) -> Option<Vec<u8>> {
    let mut value = first(headers, name)?.to_vec();
    for i in 2..=9 {
        let Some(chunk) = first(headers, &format!("{name}{i}")) else {
            break;
        };
        value.extend_from_slice(chunk);
    }
    Some(value)
}

pub fn retain(headers: &mut HeaderMap, keep: impl Fn(&[u8]) -> bool) {
    let mut result = Vec::new();
    for pair in pairs(headers) {
        let name = pair
            .split(|b| *b == b'=' || b.is_ascii_whitespace())
            .next()
            .unwrap();
        if keep(name) {
            if !result.is_empty() {
                result.extend_from_slice(b"; ");
            }
            result.extend_from_slice(pair);
        }
    }
    headers.remove(COOKIE);
    if !result.is_empty() {
        headers.insert(
            COOKIE,
            HeaderValue::from_bytes(&result).expect("joined header values"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_and_filter_across_multiple_fields() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, "A = 1; keep=x".parse().unwrap());
        h.append(COOKIE, "a=2; a2=3".parse().unwrap());
        assert_eq!(first(&h, "a"), Some(b"1".as_slice()));
        assert_eq!(first(&h, "A2"), Some(b"3".as_slice()));
        assert_eq!(chunks(&h, "a"), Some(b"13".to_vec()));
        retain(&mut h, |name| name == b"keep");
        assert_eq!(h[COOKIE], "keep=x");
        retain(&mut h, |_| false);
        assert!(!h.contains_key(COOKIE));
    }
}
