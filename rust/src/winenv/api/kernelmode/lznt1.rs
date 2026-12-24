//! LZNT1 compression.
//!
//! A buffer is a list of chunks of up to 4096 bytes. A chunk has a header and, if it is compressed, groups of eight
//! literals or back-references. The more bytes of the chunk precede a back-reference, the more of its 16 bits hold the
//! offset, and the fewer hold the length.

const CHUNK_SIZE: usize = 0x1000;
/// The bytes that a repeated pattern covers at least.
const PATTERN_SIZE: usize = 0xFFF;

fn repeat(pattern: &[u8]) -> Vec<u8> {
    pattern.repeat(PATTERN_SIZE / pattern.len() + 1)
}

/// Get the bits that hold the length in a back-reference after `position` bytes.
fn get_length_bits(position: usize) -> u32 {
    let mut bits = 12;
    let mut position = position.saturating_sub(1);
    while position >= 0x10 {
        bits -= 1;
        position >>= 1;
    }
    bits
}

fn decompress_chunk(mut chunk: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some((flags, rest)) = chunk.split_first() {
        chunk = rest;
        for bit in 0..8 {
            if flags >> bit & 1 == 0 {
                if let Some((literal, rest)) = chunk.split_first() {
                    out.push(*literal);
                    chunk = rest;
                }
            } else {
                let (symbol, rest) = chunk.split_first_chunk()?;
                let symbol = usize::from(u16::from_le_bytes(*symbol));
                let length_bits = get_length_bits(out.len());
                let length = (symbol & ((1 << length_bits) - 1)) + 3;
                let offset = (symbol >> length_bits) + 1;
                if length >= offset {
                    let pattern = &out[out.len().saturating_sub(offset)..];
                    if pattern.is_empty() {
                        return None;
                    }
                    let mut data = repeat(pattern);
                    data.truncate(length);
                    out.extend(data);
                } else {
                    let end = (out.len() + length).saturating_sub(offset);
                    out.extend_from_within(out.len().saturating_sub(offset)..end);
                }
                chunk = rest;
            }
            if chunk.is_empty() {
                break;
            }
        }
    }
    Some(out)
}

/// Decompress a buffer. The result is `None` if the data is not valid.
pub fn decompress(mut buf: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (header, rest) = buf.split_first_chunk()?;
        let header = u16::from_le_bytes(*header);
        let (chunk, rest) = rest.split_at_checked(usize::from(header & 0xFFF) + 1)?;
        if header & 0x8000 != 0 {
            out.extend(decompress_chunk(chunk)?);
        } else {
            out.extend_from_slice(chunk);
        }
        buf = rest;
    }
    Some(out)
}

/// Find the last position at or before `last` where `src` has `target`.
fn find_last(src: &[u8], target: &[u8], last: usize) -> Option<usize> {
    let last = last.min(src.len().checked_sub(target.len())?);
    (0..=last).rev().find(|position| src[*position..].starts_with(target))
}

/// Find the longest back-reference for the start of `target`. Return the offset and the length.
fn find(src: &[u8], target: &[u8], max_len: usize) -> Option<(usize, usize)> {
    let mut best = (0, 0);
    // The last match of a longer prefix is not after the last match of a shorter prefix.
    let mut last = src.len();
    for length in 1..max_len {
        let Some(position) = find_last(src, &target[..length.min(target.len())], last) else { break };
        last = position;
        let offset = src.len() - position;
        let mut match_length = length;
        if offset == length {
            let pattern = repeat(&src[position..]);
            let mut last = pattern.len();
            for length in length..=max_len {
                let Some(position) = find_last(&pattern, &target[..length.min(target.len())], last) else {
                    break;
                };
                last = position;
                match_length = length;
            }
        }
        if match_length > best.1 {
            best = (offset, match_length);
        }
    }
    (best.1 >= 3).then_some(best)
}

fn compress_chunk(chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut position = 0;
    while position < chunk.len() {
        let mut flags = 0u8;
        let mut group = Vec::new();
        for bit in 0..8 {
            let length_bits = get_length_bits(position);
            let max_len = ((1 << length_bits) + 2).min(chunk.len() - position);
            let found = find(&chunk[..position], &chunk[position..], max_len);
            // A literal is better when the next byte starts a longer match.
            let next = find(&chunk[..position + 1], &chunk[position + 1..], max_len);
            match found {
                Some((offset, length)) if next.is_none_or(|(_, next)| length >= next) => {
                    let symbol = ((offset - 1) << length_bits) | (length - 3);
                    group.extend((symbol as u16).to_le_bytes());
                    flags |= 1 << bit;
                    position += length;
                }
                _ => {
                    group.push(chunk[position]);
                    position += 1;
                }
            }
            if position == chunk.len() {
                break;
            }
        }
        out.push(flags);
        out.extend(group);
    }
    out
}

pub fn compress(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in buf.chunks(CHUNK_SIZE) {
        let compressed = compress_chunk(chunk);
        let (flags, data) =
            if compressed.len() < chunk.len() { (0xB000, &compressed[..]) } else { (0x3000, chunk) };
        out.extend((flags | (data.len() - 1) as u16).to_le_bytes());
        out.extend_from_slice(data);
    }
    out
}
