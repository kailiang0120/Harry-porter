use harry_porter_core::{Clock, DiscoveryService, ProcessInspector, SocketScanner, SystemClock};
use harry_porter_platform_windows::WindowsPlatformAdapter;
use std::sync::Arc;
use std::time::Instant;

const MEASURED_SCANS: usize = 20;

fn main() {
    let adapter = Arc::new(WindowsPlatformAdapter);
    let scanner: Arc<dyn SocketScanner> = adapter.clone();
    let inspector: Arc<dyn ProcessInspector> = adapter;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let discovery = DiscoveryService::new(scanner, inspector, clock);

    let _warmup = discovery.scan();
    let mut elapsed_micros = Vec::with_capacity(MEASURED_SCANS);
    let mut latest = None;
    for _ in 0..MEASURED_SCANS {
        let started = Instant::now();
        latest = Some(discovery.scan());
        elapsed_micros.push(started.elapsed().as_micros());
    }
    elapsed_micros.sort_unstable();

    if let Some(snapshot) = latest {
        let median = elapsed_micros[MEASURED_SCANS / 2] as f64 / 1_000.0;
        let p95 = elapsed_micros[(MEASURED_SCANS * 95 / 100) - 1] as f64 / 1_000.0;
        let maximum = elapsed_micros[MEASURED_SCANS - 1] as f64 / 1_000.0;
        println!(
            "scans={MEASURED_SCANS} listeners={} processes={} median_ms={median:.3} p95_ms={p95:.3} max_ms={maximum:.3} outcome={:?}",
            snapshot.listeners.len(),
            snapshot.processes.len(),
            snapshot.scan_outcome
        );
    }
}
