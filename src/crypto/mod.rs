mod hash;
mod schnorr;

pub(crate) use hash::{sha1, sha256};
pub(crate) use schnorr::verify;

pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    if text.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    for (pair, byte) in text.as_bytes().as_chunks::<2>().0.iter().zip(&mut result) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(result)
}
