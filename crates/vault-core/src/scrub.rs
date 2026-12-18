//! Masks secret values (and common encodings) in output.
//! Values shorter than 4 chars are ignored: masking them would mangle ordinary text.
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

pub const MASK: &[u8] = b"[pvault:masked]";
// RFC 3986 unreserved characters stay literal.
const PCT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

// encodeURIComponent leaves these literal too.
const URI_COMPONENT: &AsciiSet = &PCT.remove(b'!').remove(b'*').remove(b'\'').remove(b'(').remove(b')');
/// Shortest core of a misaligned base64 match worth masking; shorter would hit ordinary text.
const MIN_CORE: usize = 8;

/// Every form a server or tool commonly prints a value in (review R1 #2, #3).
fn encodings(v: &str) -> Vec<String> {
    let mut out = vec![v.to_string()];
    let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
    out.push(hex.to_uppercase());
    out.push(hex);
    for set in [PCT, URI_COMPONENT] {
        let up = utf8_percent_encode(v, set).to_string();
        let low = lower_pct(&up);
        out.extend([up.replace("%20", "+"), low.replace("%20", "+"), up, low]);
    }
    // JSON escapes: serde-style, PHP (\/), and \u00XX for every non-alphanumeric (.NET / JS escapers)
    let serde = v.replace('\\', "\\\\").replace('"', "\\\"");
    out.push(serde.replace('/', "\\/"));
    out.push(serde);
    for upper in [false, true] {
        out.push(v.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_string() } else if upper { format!("\\u{:04X}", c as u32) } else { format!("\\u{:04x}", c as u32) }).collect());
    }
    // base64 at all three byte alignments, so a value embedded after a prefix ("Bearer ", "user:") is still caught.
    for k in 0..3usize {
        let mut buf = vec![b'\0'; k];
        buf.extend_from_slice(v.as_bytes());
        for enc in [STANDARD.encode(&buf), URL_SAFE_NO_PAD.encode(&buf)] {
            let start = if k == 0 { 0 } else { 4 }; // first group mixes prefix bytes
            let full = (buf.len() / 3) * 4;          // groups made only of whole input bytes
            let end = if k == 0 && buf.len() % 3 == 0 { enc.len() } else { full };
            if k == 0 { out.push(enc.clone()); }
            if end > start && end - start >= MIN_CORE { out.push(enc[start..end].to_string()); }
        }
    }
    out.retain(|p| !p.is_empty());
    out
}

fn lower_pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            o.push('%');
            o.push_str(&s[i + 1..i + 3].to_ascii_lowercase());
            i += 3;
        } else {
            o.push(b[i] as char);
            i += 1;
        }
    }
    o
}

#[derive(Clone)]
pub struct Scrubber {
    patterns: Vec<Vec<u8>>, // longest first, so the longest match wins
}

impl Scrubber {
    pub fn new(values: &[&str]) -> Scrubber {
        let mut patterns = Vec::new();
        for v in values.iter().filter(|v| v.chars().count() >= 4) {
            patterns.extend(encodings(v).into_iter().map(String::into_bytes));
        }
        patterns.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        patterns.dedup();
        Scrubber { patterns }
    }

    fn max_len(&self) -> usize {
        self.patterns.first().map_or(0, Vec::len)
    }

    pub fn scrub_all(&self, s: &str) -> String {
        let mut out = Vec::new();
        self.scan(s.as_bytes(), true, &mut out);
        // matches start on char boundaries (patterns are valid UTF-8), so this is lossless
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Scrubs `buf` into `out`; unless `all`, stops where fewer than max_len bytes remain. Returns bytes consumed.
    fn scan(&self, buf: &[u8], all: bool, out: &mut Vec<u8>) -> usize {
        let max = self.max_len();
        let mut i = 0;
        while i < buf.len() && (all || buf.len() - i >= max) {
            match self.patterns.iter().find(|p| buf[i..].starts_with(p)) {
                Some(p) => {
                    out.extend_from_slice(MASK);
                    i += p.len();
                }
                None => {
                    out.push(buf[i]);
                    i += 1;
                }
            }
        }
        i
    }
}

/// Byte-oriented streaming scrubber; holds back up to `max_pattern_len - 1` bytes between pushes.
pub struct StreamScrubber {
    scrubber: Scrubber,
    pending: Vec<u8>,
}

impl StreamScrubber {
    pub fn new(scrubber: &Scrubber) -> StreamScrubber {
        StreamScrubber { scrubber: scrubber.clone(), pending: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::new();
        let n = self.scrubber.scan(&self.pending, false, &mut out);
        self.pending.drain(..n);
        out
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out = Vec::new();
        self.scrubber.scan(&self.pending, true, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "[pvault:masked]";

    #[test]
    fn each_encoding_masked() {
        let v = "s3cr3t/val+ue?";
        let s = Scrubber::new(&[v]);
        let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
        for enc in [v.to_string(), STANDARD.encode(v), URL_SAFE_NO_PAD.encode(v), utf8_percent_encode(v, PCT).to_string(), hex] {
            assert_eq!(s.scrub_all(&format!("a {enc} b")), format!("a {M} b"), "{enc}");
        }
    }

    #[test]
    fn twice_short_and_overlap() {
        let s = Scrubber::new(&["abc", "token1234"]);
        assert_eq!(s.scrub_all("abc token1234 x token1234"), format!("abc {M} x {M}"));
        let s = Scrubber::new(&["abcd", "abcdefgh"]);
        assert_eq!(s.scrub_all("xabcdefghy abcdz"), format!("x{M}y {M}z"));
        assert_eq!(Scrubber::new(&[]).scrub_all("hi"), "hi");
    }

    #[test]
    fn split_at_every_offset() {
        let v = "my-secret-value-42";
        let s = Scrubber::new(&[v]);
        let text = format!("pre {v} post");
        let want = format!("pre {M} post").into_bytes();
        for cut in 0..=text.len() {
            let mut st = StreamScrubber::new(&s);
            let mut out = st.push(&text.as_bytes()[..cut]);
            out.extend(st.push(&text.as_bytes()[cut..]));
            out.extend(st.finish());
            assert_eq!(out, want, "cut at {cut}");
        }
    }

    #[test]
    fn stream_byte_at_a_time_non_utf8() {
        let s = Scrubber::new(&["abcdef"]);
        let mut st = StreamScrubber::new(&s);
        let mut out = Vec::new();
        for b in b"\xff abcdef \xfe" {
            out.extend(st.push(&[*b]));
        }
        out.extend(st.finish());
        assert_eq!(out, [b"\xff ".as_slice(), MASK, b" \xfe"].concat());
    }

    #[test]
    fn review_r1_encodings_are_masked() {
        use base64::Engine;
        let v = "ab/c+d e'f(9)x";
        let sc = Scrubber::new(&[v]);
        let cases = [
            v.bytes().map(|b| format!("{b:02X}")).collect::<String>(),             // uppercase hex
            "ab\\/c+d e'f(9)x".to_string(),                                        // PHP json \/
            "ab\\u002fc\\u002bd\\u0020e\\u0027f\\u00289\\u0029x".to_string(), // \u escapes
            "ab%2fc%2bd+e%27f%289%29x".to_string(),                                  // lowercase pct, + for space
            "ab%2Fc%2Bd%20e'f(9)x".to_string(),                                      // encodeURIComponent
        ];
        for c in cases {
            let out = sc.scrub_all(&format!("<<{c}>>"));
            assert!(out.contains("[pvault:masked]"), "not masked: {c} -> {out}");
        }
        // base64 of a whole header: value misaligned behind "Bearer "
        let tok = "pvt_test_0123456789abcdef0123456789abcdef";
        let sc = Scrubber::new(&[tok]);
        for prefix in ["Bearer ", "user:", "x"] {
            let enc = base64::engine::general_purpose::STANDARD.encode(format!("{prefix}{tok}"));
            let out = sc.scrub_all(&enc);
            assert!(out.contains("[pvault:masked]"), "prefix {prefix:?} not masked: {out}");
            // what is left visible must not decode to more than a few bytes of the token
            let left: String = out.replace("[pvault:masked]", "");
            assert!(left.len() <= 12, "too much left visible: {left}");
        }
    }
}
