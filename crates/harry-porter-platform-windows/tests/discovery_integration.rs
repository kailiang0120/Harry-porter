#![cfg(windows)]

use harry_porter_core::{
    Clock, DiscoverySnapshot, ListenerEndpoint, ListenerRecord, Platform, ProcessController,
    ProcessInspectionError, ProcessInspector, ProcessSignalOutcome, ScanOutcome, SocketScanner,
    StableProcessTarget, StopOutcome, StopService, SystemClock, TerminationKind,
};
use harry_porter_platform_windows::WindowsPlatformAdapter;
use std::error::Error;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

const FIXTURE_MODE_ENV: &str = "HARRY_PORTER_TEST_FIXTURE";
const FIXTURE_HOST_ENV: &str = "HARRY_PORTER_TEST_HOST";
const FIXTURE_COUNT_ENV: &str = "HARRY_PORTER_TEST_LISTENER_COUNT";
static NEXT_FIXTURE_COPY_ID: AtomicU64 = AtomicU64::new(1);

struct FixtureProcess {
    child: Child,
    stdout: BufReader<ChildStdout>,
    cleanup_directory: Option<PathBuf>,
}

impl FixtureProcess {
    fn spawn(arguments: &[&str]) -> io::Result<Self> {
        Self::spawn_executable(&std::env::current_exe()?, arguments, None)
    }

    fn spawn_as_node(arguments: &[&str]) -> io::Result<Self> {
        let copy_id = NEXT_FIXTURE_COPY_ID.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "harry-porter-owned-fixture-{}-{copy_id}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        let executable = directory.join("node.exe");
        if let Err(error) = fs::copy(std::env::current_exe()?, &executable) {
            let _ = fs::remove_dir(&directory);
            return Err(error);
        }
        Self::spawn_executable(&executable, arguments, Some(directory))
    }

    fn spawn_executable(
        executable: &Path,
        arguments: &[&str],
        cleanup_directory: Option<PathBuf>,
    ) -> io::Result<Self> {
        let host = arguments
            .windows(2)
            .find_map(|pair| (pair[0] == "--host").then_some(pair[1]))
            .unwrap_or("127.0.0.1");
        let listener_count = arguments
            .windows(2)
            .filter(|pair| pair[0] == "--port")
            .count()
            .max(1);

        let result = (|| {
            let mut child = Command::new(executable)
                .arg("--exact")
                .arg("fixture_server_process")
                .arg("--nocapture")
                .env(FIXTURE_MODE_ENV, "1")
                .env(FIXTURE_HOST_ENV, host)
                .env(FIXTURE_COUNT_ENV, listener_count.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("fixture stdout was not captured"))?;
            Ok(Self {
                child,
                stdout: BufReader::new(stdout),
                cleanup_directory: cleanup_directory.clone(),
            })
        })();
        if result.is_err() {
            if let Some(directory) = cleanup_directory {
                let _ = fs::remove_dir_all(directory);
            }
        }
        result
    }

    fn next_listener(&mut self) -> io::Result<Option<(IpAddr, u16)>> {
        loop {
            let mut line = String::new();
            if self.stdout.read_line(&mut line)? == 0 {
                return Ok(None);
            }
            let mut fields = line.split_whitespace();
            if fields.next() != Some("LISTENING") {
                continue;
            }
            let address = fields
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "fixture omitted address")
                })?
                .parse()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "fixture address was invalid")
                })?;
            let port = fields
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "fixture omitted port"))?
                .parse()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "fixture port was invalid")
                })?;
            return Ok(Some((address, port)));
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        let running = self.child.try_wait().ok().flatten().is_none();
        if running {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(directory) = self.cleanup_directory.as_ref() {
            let _ = fs::remove_dir_all(directory);
        }
    }
}

fn find_endpoint(
    adapter: &WindowsPlatformAdapter,
    address: IpAddr,
    port: u16,
    pid: u32,
) -> Result<ListenerEndpoint, Box<dyn Error>> {
    const RETRY_DELAY: Duration = Duration::from_millis(20);
    const RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    let started = Instant::now();
    let deadline = started + RETRY_TIMEOUT;
    let mut last_error = None;
    let mut endpoint_rows = 0;

    loop {
        match adapter.enumerate_listening_tcp() {
            Ok(endpoints) => {
                endpoint_rows = endpoints.len();
                if let Some(endpoint) = endpoints.into_iter().find(|endpoint| {
                    endpoint.bind_address == address
                        && endpoint.port == port
                        && endpoint.owning_pids.contains(&pid)
                }) {
                    eprintln!(
                        "fixture scan: elapsed_ms={}, endpoint_rows={}",
                        started.elapsed().as_millis(),
                        endpoint_rows
                    );
                    return Ok(endpoint);
                }
            }
            Err(error) => last_error = Some(error),
        }

        if Instant::now() >= deadline {
            eprintln!(
                "fixture scan timeout: elapsed_ms={}, endpoint_rows={}",
                started.elapsed().as_millis(),
                endpoint_rows
            );
            return match last_error {
                Some(error) => Err(Box::new(error)),
                None => Err("fixture endpoint was not found in the native socket table".into()),
            };
        }
        thread::sleep(RETRY_DELAY);
    }
}

fn wait_for_endpoint_to_disappear(
    adapter: &WindowsPlatformAdapter,
    address: IpAddr,
    port: u16,
    pid: u32,
) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let still_owned = adapter
            .enumerate_listening_tcp()?
            .into_iter()
            .any(|endpoint| {
                endpoint.bind_address == address
                    && endpoint.port == port
                    && endpoint.owning_pids.contains(&pid)
            });
        if !still_owned {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("fixture endpoint remained after its process was terminated".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn ipv6_loopback_available() -> io::Result<bool> {
    match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(listener) => {
            drop(listener);
            Ok(true)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[test]
fn fixture_server_process() -> Result<(), Box<dyn Error>> {
    if std::env::var_os(FIXTURE_MODE_ENV).is_none() {
        return Ok(());
    }
    let host = std::env::var(FIXTURE_HOST_ENV)?;
    let listener_count = std::env::var(FIXTURE_COUNT_ENV)?.parse::<usize>()?;
    let mut listeners = Vec::with_capacity(listener_count);
    for _ in 0..listener_count {
        let listener = TcpListener::bind((host.as_str(), 0))?;
        let local = listener.local_addr()?;
        println!("LISTENING {} {}", local.ip(), local.port());
        listeners.push(listener);
    }
    io::stdout().flush()?;
    loop {
        thread::park_timeout(Duration::from_secs(60));
        let _ = &listeners;
    }
}

#[test]
fn discovers_fixture_and_reports_a_validated_process_identity() -> Result<(), Box<dyn Error>> {
    let mut fixture = FixtureProcess::spawn(&["--host", "127.0.0.1", "--port", "0"])?;
    let (address, port) = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting readiness"))?;
    let pid = fixture.pid();
    let adapter = WindowsPlatformAdapter;
    let endpoint = find_endpoint(&adapter, address, port, pid)?;
    let mut inspected = adapter.inspect_many(&[pid]);
    let metadata = inspected
        .remove(&pid)
        .ok_or_else(|| io::Error::other("batch inspection omitted the fixture PID"))??;

    assert_eq!(metadata.identity.pid, pid);
    assert!(metadata.has_stable_identity());
    assert!(!endpoint.is_network_exposed());
    eprintln!(
        "fixture completeness: executable={}, display={}, command={}, cwd={}, parent={}, owner_scope={:?}, start_time={}",
        metadata.executable_path.is_some(),
        metadata.display_name.is_some(),
        metadata.command_line.is_some(),
        metadata.working_directory.is_some(),
        metadata.parent_identity.is_some(),
        metadata.owner_scope,
        metadata.identity.start_time.is_some()
    );
    Ok(())
}

#[test]
fn discovers_multiple_endpoints_owned_by_one_fixture_process() -> Result<(), Box<dyn Error>> {
    let mut fixture =
        FixtureProcess::spawn(&["--host", "127.0.0.1", "--port", "0", "--port", "0"])?;
    let first = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting the first endpoint"))?;
    let second = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting the second endpoint"))?;
    let pid = fixture.pid();
    let adapter = WindowsPlatformAdapter;

    let first_endpoint = find_endpoint(&adapter, first.0, first.1, pid)?;
    let second_endpoint = find_endpoint(&adapter, second.0, second.1, pid)?;

    assert_ne!(
        first_endpoint.endpoint_key(),
        second_endpoint.endpoint_key()
    );
    Ok(())
}

#[test]
fn reports_wildcard_binding_as_network_exposed() -> Result<(), Box<dyn Error>> {
    let mut fixture = FixtureProcess::spawn(&["--host", "0.0.0.0", "--port", "0"])?;
    let (address, port) = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting readiness"))?;
    let endpoint = find_endpoint(&WindowsPlatformAdapter, address, port, fixture.pid())?;

    assert!(endpoint.is_network_exposed());
    Ok(())
}

#[test]
fn reports_fixture_exit_during_inspection_without_reusing_its_identity(
) -> Result<(), Box<dyn Error>> {
    let mut fixture = FixtureProcess::spawn(&["--host", "127.0.0.1", "--port", "0"])?;
    let _ = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting readiness"))?;
    let pid = fixture.pid();
    let adapter = WindowsPlatformAdapter;
    let before_exit = adapter.inspect(pid)?;
    assert!(before_exit.has_stable_identity());

    drop(fixture);

    assert!(matches!(
        adapter.inspect(pid),
        Err(ProcessInspectionError::MetadataUnavailable)
    ));
    Ok(())
}

#[test]
fn exercises_ipv6_loopback_when_the_host_supports_it() -> Result<(), Box<dyn Error>> {
    if !ipv6_loopback_available()? {
        eprintln!("fixture IPv6 scan skipped: IPv6 loopback is unavailable");
        return Ok(());
    }
    let mut fixture = FixtureProcess::spawn(&["--host", "::1", "--port", "0"])?;
    let (address, port) = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting IPv6 readiness"))?;
    let endpoint = find_endpoint(&WindowsPlatformAdapter, address, port, fixture.pid())?;

    assert_eq!(
        endpoint.address_family,
        harry_porter_core::AddressFamily::Ipv6
    );
    assert!(!endpoint.is_network_exposed());
    Ok(())
}

#[test]
fn force_stops_only_the_verified_fixture_process() -> Result<(), Box<dyn Error>> {
    let mut fixture = FixtureProcess::spawn(&["--host", "127.0.0.1", "--port", "0"])?;
    let (address, port) = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting readiness"))?;
    let pid = fixture.pid();
    let adapter = WindowsPlatformAdapter;
    let _ = find_endpoint(&adapter, address, port, pid)?;
    let metadata = adapter.inspect(pid)?;
    let target = StableProcessTarget::try_from(&metadata.identity)?;

    assert_eq!(
        adapter.terminate(&target, TerminationKind::Graceful)?,
        ProcessSignalOutcome::Unsupported
    );
    assert_eq!(
        adapter.terminate(&target, TerminationKind::Force)?,
        ProcessSignalOutcome::Sent
    );
    wait_for_endpoint_to_disappear(&adapter, address, port, pid)?;
    Ok(())
}

#[test]
fn confirmed_windows_stop_force_kills_and_verifies_the_fixture() -> Result<(), Box<dyn Error>> {
    let mut fixture = FixtureProcess::spawn_as_node(&["--host", "127.0.0.1", "--port", "0"])?;
    let (address, port) = fixture
        .next_listener()?
        .ok_or_else(|| io::Error::other("fixture exited before reporting readiness"))?;
    let pid = fixture.pid();
    let adapter = Arc::new(WindowsPlatformAdapter);
    let endpoint = find_endpoint(&adapter, address, port, pid)?;
    let owner = adapter.inspect(pid)?;
    let listener_id = endpoint.listener_id(Some(&owner.identity));
    let listener = ListenerRecord {
        id: listener_id.clone(),
        endpoint,
        owner: Some(owner.clone()),
        owner_candidates: vec![owner.clone()],
    };
    let snapshot = DiscoverySnapshot {
        version: 1,
        captured_at_unix_ms: 1,
        platform: Platform::Windows,
        scan_outcome: ScanOutcome::Complete,
        listeners: vec![listener],
        processes: vec![owner],
        warnings: Vec::new(),
    };
    let scanner: Arc<dyn SocketScanner> = adapter.clone();
    let inspector: Arc<dyn ProcessInspector> = adapter.clone();
    let controller: Arc<dyn ProcessController> = adapter;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let service = StopService::new(scanner, inspector, controller, clock);

    let confirmation = service.preview_stop(&snapshot, &listener_id)?;
    assert_eq!(confirmation.token.kind(), TerminationKind::Force);
    assert!(fixture.child.try_wait()?.is_none());
    assert!(matches!(
        service.confirm(confirmation.token)?,
        StopOutcome::VerifiedStopped {
            kind: TerminationKind::Force,
            ..
        }
    ));
    wait_for_endpoint_to_disappear(&WindowsPlatformAdapter, address, port, pid)?;
    Ok(())
}
