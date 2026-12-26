//! Repeated-probe statistical divergence and timing-sensitivity classifier.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Timing statistics across repeated probes of the same action sequence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingStats {
    /// Minimum observed latency in microseconds.
    pub min_us: u64,
    /// Maximum observed latency in microseconds.
    pub max_us: u64,
    /// Arithmetic mean latency in microseconds.
    pub mean_us: f64,
    /// Ratio `max_us / max(min_us, 1)` flagging severe timing jitter.
    pub jitter_ratio: f64,
}

/// Flakiness verdict returned by [`FlakinessClassifier::classify`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlakinessVerdict {
    /// True when every repetition emitted the exact same canonical output.
    pub is_deterministic: bool,
    /// Fraction of repetitions that disagreed with the modal (most frequent) output (`0.0..=1.0`).
    pub divergence_rate: f64,
    /// Frequency counts of each distinct canonical output label observed.
    pub output_counts: BTreeMap<String, usize>,
    /// Latency distribution across repetitions.
    pub timing: TimingStats,
    /// True when high jitter suggests timing/race sensitivity.
    pub timing_sensitive: bool,
}

/// Stateless classifier distinguishing deterministic behavior from race/random flakiness.
#[derive(Debug, Default, Clone, Copy)]
pub struct FlakinessClassifier;

impl FlakinessClassifier {
    /// Classify a list of `(canonical_output, elapsed_us)` observations for identical input.
    #[must_use]
    pub fn classify(samples: &[(String, u64)]) -> FlakinessVerdict {
        if samples.is_empty() {
            return FlakinessVerdict {
                is_deterministic: true,
                divergence_rate: 0.0,
                output_counts: BTreeMap::new(),
                timing: TimingStats {
                    min_us: 0,
                    max_us: 0,
                    mean_us: 0.0,
                    jitter_ratio: 1.0,
                },
                timing_sensitive: false,
            };
        }

        let mut output_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut min_us = u64::MAX;
        let mut max_us = 0u64;
        let mut sum_us = 0u128;

        for (out, elapsed) in samples {
            *output_counts.entry(out.clone()).or_insert(0) += 1;
            min_us = min_us.min(*elapsed);
            max_us = max_us.max(*elapsed);
            sum_us += u128::from(*elapsed);
        }

        let n = samples.len();
        let modal_count = output_counts.values().copied().max().unwrap_or(n);
        let divergence_rate = (n.saturating_sub(modal_count) as f64) / (n as f64);
        let mean_us = (sum_us as f64) / (n as f64);
        let jitter_ratio = (max_us as f64) / (min_us.max(1) as f64);

        let is_deterministic = output_counts.len() <= 1;
        let timing_sensitive = !is_deterministic && jitter_ratio >= 5.0;

        FlakinessVerdict {
            is_deterministic,
            divergence_rate,
            output_counts,
            timing: TimingStats {
                min_us,
                max_us,
                mean_us,
                jitter_ratio,
            },
            timing_sensitive,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_deterministic_vs_flaky_samples() {
        let det = FlakinessClassifier::classify(&[
            ("200_OK".to_owned(), 100),
            ("200_OK".to_owned(), 120),
            ("200_OK".to_owned(), 110),
        ]);
        assert!(det.is_deterministic);
        assert_eq!(det.divergence_rate, 0.0);

        let flaky = FlakinessClassifier::classify(&[
            ("200_OK".to_owned(), 100),
            ("500_ERR".to_owned(), 900),
            ("200_OK".to_owned(), 110),
            ("200_OK".to_owned(), 105),
        ]);
        assert!(!flaky.is_deterministic);
        assert!((flaky.divergence_rate - 0.25).abs() < 1e-9);
        assert!(flaky.timing_sensitive);
    }
}
