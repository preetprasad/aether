//! Local-only, payload-free timing statistics. This module never performs I/O.
//! Probe samples cover TCP connect + signed challenge/proof, not Olm delivery.
use serde::Serialize;
use std::time::Duration;

pub const MAX_PROBE_SAMPLES: usize = 20;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProbeBenchmarkReport {
    pub schema: &'static str,
    pub metric: &'static str,
    pub requested: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub min_us: Option<u64>,
    pub p50_us: Option<u64>,
    pub p95_us: Option<u64>,
    pub p99_us: Option<u64>,
    pub max_us: Option<u64>,
}

/// Nearest-rank percentiles, including successful samples only. Failures must
/// always be reported separately; never report a fast percentile while hiding
/// many timeouts. No keys, fingerprints, IPs or message payloads are captured.
pub fn summarize_probes(samples: &[Option<Duration>]) -> Result<ProbeBenchmarkReport, &'static str> {
    if samples.is_empty() || samples.len() > MAX_PROBE_SAMPLES {
        return Err("probe benchmark requires 1..=20 samples");
    }
    let mut elapsed: Vec<u64> = samples.iter().flatten().map(|d| {
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
    }).collect();
    elapsed.sort_unstable();
    let n = elapsed.len();
    let rank = |pct: usize| -> Option<u64> {
        if n == 0 { return None; }
        let index = (pct * n).div_ceil(100).saturating_sub(1);
        elapsed.get(index).copied()
    };
    Ok(ProbeBenchmarkReport {
        schema: "aether.bench.authenticated-probe.v1",
        metric: "tcp_connect_and_signed_challenge_rtt",
        requested: samples.len(),
        succeeded: n,
        failed: samples.len() - n,
        min_us: elapsed.first().copied(),
        p50_us: rank(50), p95_us: rank(95), p99_us: rank(99),
        max_us: elapsed.last().copied(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nearest_rank_is_deterministic() {
        let samples: Vec<_> = (1..=20).rev().map(|i| Some(Duration::from_micros(i))).collect();
        let report = summarize_probes(&samples).unwrap();
        assert_eq!((report.p50_us, report.p95_us, report.p99_us), (Some(10), Some(19), Some(20)));
        assert_eq!((report.min_us, report.max_us), (Some(1), Some(20)));
    }
    #[test]
    fn failure_only_has_no_misleading_latency() {
        let report = summarize_probes(&[None, None]).unwrap();
        assert_eq!((report.requested, report.succeeded, report.failed), (2, 0, 2));
        assert_eq!((report.min_us, report.p50_us, report.p95_us, report.p99_us), (None,None,None,None));
    }
    #[test]
    fn partial_success_reports_all_failures() {
        let report = summarize_probes(&[
            Some(Duration::from_millis(4)), None, Some(Duration::from_millis(10))
        ]).unwrap();
        assert_eq!((report.requested, report.succeeded, report.failed), (3,2,1));
        assert_eq!(report.p50_us, Some(4000));
        assert_eq!(report.p99_us, Some(10000));
    }
    #[test]
    fn sample_count_bounded() {
        assert!(summarize_probes(&[]).is_err());
        assert!(summarize_probes(&vec![None; MAX_PROBE_SAMPLES + 1]).is_err());
        assert!(summarize_probes(&[Some(Duration::ZERO)]).is_ok());
    }
}

/// Privacy-minimized timing report for ONE real message being encrypted and
/// atomically queued in a local SQLCipher database. This is not a synthetic
/// benchmark: calling the measured operation creates a durable queued packet.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QueueTiming {
    pub schema: &'static str,
    pub metric: &'static str,
    pub preparation_us: u64,
    pub olm_encrypt_us: u64,
    pub local_commit_us: u64,
    pub total_us: u64,
}

/// Timing of a single, opt-in attempt to transmit an ALREADY STORED v2 Olm
/// packet directly to its previously pinned recipient. Never includes message
/// content, packet hashes, identities, addresses or queue waiting time.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DeliveryTiming {
    pub schema: &'static str,
    pub metric: &'static str,
    /// delivered, failed, no_route, no_pending, or busy.
    pub outcome: &'static str,
    pub tcp_connect_us: Option<u64>,
    pub noise_handshake_us: Option<u64>,
    pub send_and_receipt_wait_us: Option<u64>,
    pub receipt_verification_us: Option<u64>,
    pub local_receipt_commit_us: Option<u64>,
    /// Monotonic process time, excluding any earlier time in an offline queue.
    pub total_active_us: Option<u64>,
}

impl DeliveryTiming {
    pub fn empty(outcome: &'static str) -> Self {
        Self {
            schema: "aether.bench.delivery.v1",
            metric: "one_stored_ratchet_packet_direct_noise_tcp",
            outcome,
            tcp_connect_us: None, noise_handshake_us: None,
            send_and_receipt_wait_us: None, receipt_verification_us: None,
            local_receipt_commit_us: None, total_active_us: None,
        }
    }
}

/// Saturate instead of truncating `Duration::as_micros()` on an extremely long
/// runtime. Only monotonic clocks are used for latency measurements.
pub fn as_microseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod delivery_tests {
    use super::*;
    #[test]
    fn undelivered_never_implies_successful_latency() {
        let report = DeliveryTiming::empty("no_route");
        assert!(report.total_active_us.is_none());
        assert!(report.receipt_verification_us.is_none());
        let json = serde_json::to_string(&report).unwrap();
        for key in ["private_key", "message_id", "fingerprint", "ip_address", "plaintext"] {
            assert!(!json.contains(key));
        }
        assert!(json.contains("\"outcome\":\"no_route\""));
    }
    #[test]
    fn monotonic_durations_have_unambiguous_units() {
        assert_eq!(as_microseconds(Duration::from_millis(2)), 2000);
        assert_eq!(as_microseconds(Duration::ZERO), 0);
    }
}
