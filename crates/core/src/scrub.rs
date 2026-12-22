use std::fmt;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, Input, MatchKind};
use base64::Engine;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use credshim_verified::scrub::{self, Emitted, Match, Matcher};
use http::{HeaderMap, HeaderValue};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub const MIN_SCRUB_LEN: usize = 8;

const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Default)]
pub struct Scrubber {
    automaton: Option<AhoCorasick>,
    patterns: Vec<Zeroizing<Vec<u8>>>,
    replacements: Vec<Bytes>,
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubber")
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

impl Scrubber {
    pub fn new<'a>(pairs: impl IntoIterator<Item = (&'a SecretString, &'a str)>) -> Self {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut replacements = Vec::new();
        for (secret, dummy) in pairs {
            let bytes = secret.expose_secret().as_bytes();
            if bytes.len() < MIN_SCRUB_LEN {
                continue;
            }
            for (pattern, replacement) in encodings(bytes, dummy.as_bytes()) {
                if pattern.len() < MIN_SCRUB_LEN
                    || patterns
                        .iter()
                        .any(|seen| seen.as_slice() == pattern.as_slice())
                {
                    continue;
                }
                patterns.push(pattern);
                replacements.push(replacement);
            }
        }
        let automaton = (!patterns.is_empty()).then(|| {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(patterns.iter().map(|pattern| pattern.as_slice()))
                .expect("scrub patterns are bounded in number and length")
        });
        Self {
            automaton,
            patterns,
            replacements,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn scrub(&self, haystack: &[u8]) -> Option<Vec<u8>> {
        scrub::scrub(self, haystack).map(|(clean, _)| clean)
    }

    pub fn scrub_headers(&self, headers: &mut HeaderMap) -> usize {
        let mut replaced = 0;
        let mut unrepresentable = Vec::new();
        for (name, value) in headers.iter_mut() {
            let Some(clean) = self.scrub(value.as_bytes()) else {
                continue;
            };
            replaced += 1;
            match HeaderValue::from_bytes(&clean) {
                Ok(mut clean) => {
                    clean.set_sensitive(true);
                    *value = clean;
                }
                Err(_) => unrepresentable.push(name.clone()),
            }
        }
        for name in unrepresentable {
            headers.remove(name);
        }
        replaced
    }

    pub fn stream(self: &Arc<Self>) -> ScrubStream {
        ScrubStream {
            scrubber: self.clone(),
            pending: Zeroizing::new(Vec::new()),
            replaced: 0,
        }
    }
}

impl Matcher for Scrubber {
    fn count(&self) -> usize {
        self.patterns.len()
    }

    fn pattern(&self, k: usize) -> &[u8] {
        &self.patterns[k]
    }

    fn replacement(&self, k: usize) -> &[u8] {
        &self.replacements[k]
    }

    fn find(&self, haystack: &[u8], from: usize) -> Option<Match> {
        let found = self
            .automaton
            .as_ref()?
            .find(Input::new(haystack).range(from..))?;
        Some(Match {
            start: found.start(),
            end: found.end(),
            pattern: found.pattern().as_usize(),
        })
    }
}

fn encodings(secret: &[u8], dummy: &[u8]) -> Vec<(Zeroizing<Vec<u8>>, Bytes)> {
    let mut out = vec![(
        Zeroizing::new(secret.to_vec()),
        Bytes::copy_from_slice(dummy),
    )];
    let query = Zeroizing::new(percent_encode(secret, QUERY_VALUE).to_string());
    let mut form = Zeroizing::new(String::with_capacity(secret.len() * 3));
    form.extend(form_urlencoded::byte_serialize(secret));
    for upper in [&query, &form] {
        let lower = Zeroizing::new(lowercase_escapes(upper));
        for encoded in [upper, &lower] {
            out.push((
                Zeroizing::new(encoded.as_bytes().to_vec()),
                Bytes::copy_from_slice(dummy),
            ));
        }
    }
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        for offset in 0..3 {
            out.push((
                base64_at(engine, secret, offset),
                Bytes::from(base64_at(engine, dummy, offset).to_vec()),
            ));
        }
    }
    out
}

fn lowercase_escapes(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut escape = 0;
    for c in encoded.chars() {
        if c == '%' {
            escape = 2;
            out.push(c);
        } else if escape > 0 {
            escape -= 1;
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn base64_at(engine: &GeneralPurpose, bytes: &[u8], offset: usize) -> Zeroizing<Vec<u8>> {
    let mut shifted = Zeroizing::new(vec![0u8; offset]);
    shifted.extend_from_slice(bytes);
    let encoded = Zeroizing::new(engine.encode(&*shifted).into_bytes());
    let skip = (offset * 8).div_ceil(6);
    let bits = shifted.len() * 8;
    let keep = bits / 6;
    Zeroizing::new(encoded[skip.min(keep)..keep].to_vec())
}

pub struct ScrubStream {
    scrubber: Arc<Scrubber>,
    pending: Zeroizing<Vec<u8>>,
    replaced: usize,
}

impl fmt::Debug for ScrubStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubStream")
            .field("held", &self.pending.len())
            .field("replaced", &self.replaced)
            .finish()
    }
}

impl ScrubStream {
    pub fn push(&mut self, chunk: Bytes) -> Bytes {
        let (emitted, replaced) = scrub::push(&*self.scrubber, &mut self.pending, &chunk);
        self.replaced += replaced;
        match emitted {
            Emitted::Chunk(len) => chunk.slice(..len),
            Emitted::Owned(bytes) => Bytes::from(bytes),
        }
    }

    pub fn finish(&mut self) -> Bytes {
        let pending = Zeroizing::new(std::mem::take(&mut *self.pending));
        match scrub::scrub(&*self.scrubber, &pending) {
            Some((clean, replaced)) => {
                self.replaced += replaced;
                Bytes::from(clean)
            }
            None => Bytes::copy_from_slice(&pending),
        }
    }

    pub fn replaced(&self) -> usize {
        self.replaced
    }

    pub fn scrubber(&self) -> &Scrubber {
        &self.scrubber
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_find(scrubber: &Scrubber, haystack: &[u8], from: usize) -> Option<(usize, usize)> {
        (from..haystack.len()).find_map(|start| {
            scrubber
                .patterns
                .iter()
                .filter(|pattern| haystack[start..].starts_with(pattern))
                .map(|pattern| (start, start + pattern.len()))
                .max()
        })
    }

    #[test]
    fn the_automaton_finds_the_leftmost_longest_match_the_proofs_rely_on() {
        let secrets = [
            "abababab",
            "babababa",
            "ababababab",
            "aabbaabbaabb",
            "bbbbbbbb",
        ]
        .map(|secret| (SecretString::from(secret), "DUMMY"));
        let scrubber = Scrubber::new(secrets.iter().map(|(secret, dummy)| (secret, *dummy)));
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut found = 0;
        for _ in 0..20_000 {
            let haystack: Vec<u8> = (0..24)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    if seed >> 63 == 0 { b'a' } else { b'b' }
                })
                .collect();
            for from in [0, 1, 7] {
                let fast = scrubber.find(&haystack, from);
                found += usize::from(fast.is_some());
                if let Some(fast) = &fast {
                    assert_eq!(
                        &haystack[fast.start..fast.end],
                        scrubber.pattern(fast.pattern)
                    );
                }
                assert_eq!(
                    fast.map(|m| (m.start, m.end)),
                    slow_find(&scrubber, &haystack, from)
                );
            }
        }
        assert!(found > 1_000, "{found}");
    }
}
