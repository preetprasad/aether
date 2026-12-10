//! Signal-style safety numbers for safer first contact.
//!
//! A safety number is derived from BOTH parties' fingerprints, so two people
//! can compare one 60-digit value over a trusted channel (voice, in person)
//! instead of reading 64 hex characters. It is symmetric: both sides compute
//! the same digits. It proves nothing by itself; the comparison channel must
//! be independent of the one that delivered the contact card.
use anyhow::{bail, Result};
use sha2::{Digest, Sha512};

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
}
