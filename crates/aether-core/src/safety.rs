//! Signal-style safety numbers for safer first contact.
//!
//! A safety number is derived from BOTH parties' fingerprints, so two people
//! can compare one 60-digit value over a trusted channel (voice, in person)
//! instead of reading 64 hex characters. It is symmetric: both sides compute
//! the same digits. It proves nothing by itself; the comparison channel must
//! be independent of the one that delivered the contact card.
use anyhow::{bail, Result};
use sha2::{Digest, Sha256, Sha512};

const DOMAIN: &[u8] = b"AETHER_SAFETY_NUMBER_V1";
const ITERATIONS: u32 = 5200;

fn half(id: &[u8; 32]) -> String {
    let mut hash = {
        let mut h = Sha512::new();
        h.update(DOMAIN);
        h.update(id);
        h.update(id);
        h.finalize()
    };
    for _ in 1..ITERATIONS {
        let mut h = Sha512::new();
        h.update(DOMAIN);
        h.update(hash);
        h.update(id);
        hash = h.finalize();
    }
    // Six 5-byte chunks, each reduced to five decimal digits (30 digits).
    hash[..30]
        .chunks(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
        .collect()
}

fn parse_id(id: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(id.to_ascii_lowercase())
        .map_err(|_| anyhow::anyhow!("fingerprint must be 64 hexadecimal characters"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("fingerprint must be 64 hexadecimal characters"))
}

/// 60 digits in 12 groups of five, identical for `(a, b)` and `(b, a)`.
pub fn safety_number(a: &str, b: &str) -> Result<String> {
    let (a, b) = (parse_id(a)?, parse_id(b)?);
    if a == b {
        bail!("safety number needs two different identities");
    }
    let (mut left, mut right) = (half(&a), half(&b));
    if left > right {
        std::mem::swap(&mut left, &mut right);
    }
    let digits = left + &right;
    Ok(digits
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" "))
}

/// Strip spaces/dashes; require exactly 60 ASCII digits.
pub fn normalize_safety_number(input: &str) -> Result<String> {
    let digits: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() != 60 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("safety number must contain exactly 60 digits (spaces ignored)");
    }
    Ok(digits)
}

/// True only when `expected` (any spacing) equals the computed safety number.
pub fn safety_number_matches(a: &str, b: &str, expected: &str) -> Result<bool> {
    let expected = normalize_safety_number(expected)?;
    Ok(safety_number(a, b)?.replace(' ', "") == expected)
}

const PAIRING_DOMAIN: &[u8] = b"AETHER_PAIRING_CODE_V1";

/// Short in-person check: 12 digits (about 39.9 bits) as `NNNN NNNN NNNN`,
/// the SHA-256 of the full safety number reduced mod 10^12. Symmetric like the
/// safety number. An attacker who can substitute BOTH cards live needs about
/// 2^20 candidate identities (birthday) to make the two sides show the same
/// code; each costs a few ms of safety-number stretching. Use the 60-digit
/// safety number whenever the channel is not face to face.
pub fn pairing_code(a: &str, b: &str) -> Result<String> {
    let digits = safety_number(a, b)?.replace(' ', "");
    let mut h = Sha256::new();
    h.update(PAIRING_DOMAIN);
    h.update(digits.as_bytes());
    let n = u64::from_be_bytes(h.finalize()[..8].try_into()?) % 1_000_000_000_000;
    let d = format!("{n:012}");
    Ok(format!("{} {} {}", &d[..4], &d[4..8], &d[8..]))
}

/// True only when `expected` (spaces/dashes ignored, exactly 12 digits) equals
/// the computed pairing code.
pub fn pairing_code_matches(a: &str, b: &str, expected: &str) -> Result<bool> {
    let digits: String = expected
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("pairing code must contain exactly 12 digits (spaces ignored)");
    }
    Ok(pairing_code(a, b)?.replace(' ', "") == digits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn id() -> String {
        Identity::generate().contact_card().unwrap().id
    }

    #[test]
    fn symmetric_formatted_and_deterministic() {
        let (a, b) = (id(), id());
        let ab = safety_number(&a, &b).unwrap();
        assert_eq!(ab, safety_number(&b, &a).unwrap());
        assert_eq!(ab, safety_number(&a, &b).unwrap());
        let groups: Vec<_> = ab.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
        assert_ne!(ab, safety_number(&a, &id()).unwrap());
    }

    #[test]
    fn rejects_mismatch_bad_input_and_self() {
        let (a, b) = (id(), id());
        let good = safety_number(&a, &b).unwrap();
        assert!(safety_number_matches(&a, &b, &good).unwrap());
        assert!(safety_number_matches(&b, &a, &good.replace(' ', "")).unwrap());
        let mut wrong = good.replace(' ', "").into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        assert!(!safety_number_matches(&a, &b, std::str::from_utf8(&wrong).unwrap()).unwrap());
        assert!(safety_number_matches(&a, &b, "123").is_err());
        assert!(safety_number(&a, &a).is_err());
        assert!(safety_number(&a, "zz").is_err());
    }

    #[test]
    fn pairing_code_is_short_symmetric_and_checked() {
        let (a, b, c) = (id(), id(), id());
        let code = pairing_code(&a, &b).unwrap();
        assert_eq!(code, pairing_code(&b, &a).unwrap());
        assert_eq!(code.len(), 14);
        assert!(code.split(' ').all(|g| g.len() == 4));
        assert_ne!(code, pairing_code(&a, &c).unwrap());
        assert!(pairing_code_matches(&a, &b, &code).unwrap());
        assert!(pairing_code_matches(&b, &a, &code.replace(' ', "-")).unwrap());
        let wrong = if code.starts_with('0') { "1" } else { "0" }.to_string() + &code[1..];
        assert!(!pairing_code_matches(&a, &b, &wrong).unwrap());
        assert!(pairing_code_matches(&a, &b, "1234").is_err());
        assert!(pairing_code(&a, &a).is_err());
    }
}
