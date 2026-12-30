use std::time::Instant;

use crypto_feasibility::{Probe, ProbeOperation};

const WARMUP: usize = 20;

fn percentile(sorted: &[u128], numerator: usize) -> u128 {
    let index = (sorted.len() - 1) * numerator / 100;
    sorted[index]
}

fn main() {
    let samples: usize = std::env::var("STAGE1_SAMPLES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000);
    let probe = Probe::new();

    println!(
        "{{\"target\":\"{}\",\"samples\":{},\"results\":[",
        std::env::consts::ARCH,
        samples
    );
    for (operation_index, operation) in ProbeOperation::ALL.into_iter().enumerate() {
        for _ in 0..WARMUP {
            assert_ne!(probe.measure(operation), 0, "{}", operation.name());
        }

        let mut elapsed = Vec::with_capacity(samples);
        let mut checksum = 0;
        for _ in 0..samples {
            let start = Instant::now();
            checksum = probe.measure(operation);
            elapsed.push(start.elapsed().as_nanos());
        }
        elapsed.sort_unstable();
        let min = elapsed[0];
        let median = percentile(&elapsed, 50);
        let p95 = percentile(&elapsed, 95);
        let p99 = percentile(&elapsed, 99);
        let max = elapsed[elapsed.len() - 1];

        if operation_index != 0 {
            print!(",");
        }
        println!(
            "{{\"operation\":\"{}\",\"samples\":{},\"min_ns\":{},\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"max_ns\":{},\"checksum\":{}}}",
            operation.name(),
            elapsed.len(),
            min,
            median,
            p95,
            p99,
            max,
            checksum,
        );
        assert_ne!(checksum, 0, "{}", operation.name());
    }
    println!("]}}");
}
