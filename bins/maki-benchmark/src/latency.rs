//! Fixed-memory latency histogram. 32 subdivisions per power of two bound
//! quantile overestimation by 3.125%, without retaining one sample per I/O.

use std::fmt;
use std::time::Duration;

use serde::Serialize;

const SUBDIVISIONS: usize = 32;

pub struct Latencies {
    // On the heap: a run keeps several histograms, and debug builds copy
    // async state by value, so inline arrays overflowed a test thread's stack.
    buckets: Box<[u64]>,
    count: u64,
    zeroes: u64,
    sum_ns: u128,
    max_ns: u64,
}

/// Store exact nanoseconds until rendering the report in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(into = "f64")]
pub struct LatencyNs(u64);

impl From<LatencyNs> for f64 {
    fn from(value: LatencyNs) -> Self {
        value.0 as f64 / 1000.0
    }
}

impl fmt::Display for LatencyNs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:03}", self.0 / 1000, self.0 % 1000)
    }
}

#[derive(Serialize)]
pub struct LatencyReport {
    pub samples: u64,
    pub mean_us: f64,
    pub p50_upper_us: LatencyNs,
    pub p95_upper_us: LatencyNs,
    pub p99_upper_us: LatencyNs,
    pub max_us: LatencyNs,
}

impl Latencies {
    pub fn new() -> Self {
        Self {
            buckets: vec![0; 64 * SUBDIVISIONS].into_boxed_slice(),
            count: 0,
            zeroes: 0,
            sum_ns: 0,
            max_ns: 0,
        }
    }

    pub fn record(&mut self, duration: Duration) {
        let ns = duration.as_nanos().min(u64::MAX as u128) as u64;
        self.count += 1;
        self.sum_ns += ns as u128;
        self.max_ns = self.max_ns.max(ns);
        if ns == 0 {
            self.zeroes += 1;
            return;
        }
        let exponent = (63 - ns.leading_zeros()) as usize;
        let shift = exponent.saturating_sub(5);
        let subdivision = ((ns - (1u64 << exponent)) >> shift) as usize;
        self.buckets[exponent * SUBDIVISIONS + subdivision] += 1;
    }

    /// Resolve ascending ranks in one pass. Consecutive ranks can share
    /// the same bucket, including the separate count of zero durations.
    fn percentiles<const N: usize>(&self, percentages: [u64; N]) -> [u64; N] {
        debug_assert!(percentages.is_sorted());
        let mut buckets = self.buckets.iter().enumerate();
        let mut count = self.zeroes;
        let mut bound = 0;
        percentages.map(|percent| {
            let rank = (self.count as u128 * percent as u128).div_ceil(100) as u64;
            if count >= rank {
                return bound;
            }
            for (index, samples) in buckets.by_ref() {
                count += samples;
                if count >= rank {
                    let exponent = index / SUBDIVISIONS;
                    let subdivision = index % SUBDIVISIONS;
                    let upper = (1u128 << exponent)
                        + (((subdivision + 1) as u128) << exponent.saturating_sub(5))
                        - 1;
                    bound = upper.min(self.max_ns as u128) as u64;
                    break;
                }
            }
            bound
        })
    }

    pub fn report(&self) -> LatencyReport {
        let [p50, p95, p99] = self.percentiles([50, 95, 99]);
        LatencyReport {
            samples: self.count,
            mean_us: self.sum_ns as f64 / self.count.max(1) as f64 / 1000.0,
            p50_upper_us: LatencyNs(p50),
            p95_upper_us: LatencyNs(p95),
            p99_upper_us: LatencyNs(p99),
            max_us: LatencyNs(self.max_ns),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_bounds_include_the_full_nanosecond_remainder() {
        let mut histogram = Latencies::new();
        histogram.record(Duration::from_nanos(3_493_840));
        let report = histogram.report();
        for bound in [
            report.p50_upper_us,
            report.p95_upper_us,
            report.p99_upper_us,
        ] {
            assert_eq!(bound.to_string(), "3493.840");
            assert_eq!(serde_json::to_value(bound).unwrap(), 3493.84);
        }
        assert_eq!(LatencyNs(u64::MAX).to_string(), "18446744073709551.615");
    }

    #[test]
    fn quantile_bounds_cover_exact_ranks_across_bucket_edges() {
        let mut values = vec![0, 1, 2, 31, 32, 63, 64, 65, u64::MAX];
        for exponent in 6..64 {
            let value = 1u64 << exponent;
            values.extend([value - 1, value, value + 1]);
        }
        values.sort_unstable();
        let mut histogram = Latencies::new();
        for value in &values {
            histogram.record(Duration::from_nanos(*value));
        }
        let ranks: [u64; 100] = std::array::from_fn(|i| i as u64 + 1);
        for (percent, upper) in ranks.into_iter().zip(histogram.percentiles(ranks)) {
            let index = (values.len() * percent as usize).div_ceil(100) - 1;
            let exact = values[index];
            assert!(upper >= exact, "{percent}: {upper} < {exact}");
            assert!(
                upper as u128 * 32 <= exact as u128 * 33,
                "{percent}: {upper} exceeds the 3.125% bound for {exact}"
            );
        }
    }

    #[test]
    fn multiple_ranks_can_share_zero_or_a_capped_bucket() {
        let mut histogram = Latencies::new();
        for _ in 0..95 {
            histogram.record(Duration::ZERO);
        }
        for ns in 128..133 {
            histogram.record(Duration::from_nanos(ns));
        }
        let report = histogram.report();
        assert_eq!(report.p50_upper_us, LatencyNs(0));
        assert_eq!(report.p95_upper_us, LatencyNs(0));
        assert_eq!(report.p99_upper_us, LatencyNs(131));

        for _ in 0..100 {
            histogram.record(Duration::from_nanos(132));
        }
        let report = histogram.report();
        assert_eq!(report.p50_upper_us, LatencyNs(132));
        assert_eq!(report.p95_upper_us, LatencyNs(132));
        assert_eq!(report.p99_upper_us, LatencyNs(132));
    }

    #[test]
    fn empty_zero_and_repeated_samples_have_finite_consistent_reports() {
        let mut histogram = Latencies::new();
        assert_eq!(histogram.report().mean_us, 0.0);
        assert_eq!(histogram.percentiles([50, 95, 99]), [0; 3]);
        histogram.record(Duration::ZERO);
        for _ in 0..99 {
            histogram.record(Duration::from_micros(10));
        }
        let report = histogram.report();
        assert_eq!(report.samples, 100);
        assert_eq!(report.mean_us, 9.9);
        assert_eq!(report.p50_upper_us, LatencyNs(10_000));
        assert_eq!(report.p99_upper_us, LatencyNs(10_000));
        assert_eq!(report.max_us, LatencyNs(10_000));
    }
}
