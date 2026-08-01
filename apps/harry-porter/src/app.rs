use crate::confirmation_dialog;
use crate::icon::harry_porter_icon;
use crate::menu::{ListenerActionState, MenuAction, TrayMenu};
use harry_porter_core::{
    Clock, DiscoveryService, DiscoverySnapshot, ProcessController, ProcessInspector, SocketScanner,
    StopOutcome, StopService, SystemClock,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tray_icon::menu::MenuEvent;
use tray_icon::{TrayIcon, TrayIconBuilder, TrayIconEvent};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
use winit::window::WindowId;

#[cfg(target_os = "macos")]
use harry_porter_platform_macos::MacosPlatformAdapter as PlatformAdapter;
#[cfg(windows)]
use harry_porter_platform_windows::WindowsPlatformAdapter as PlatformAdapter;

const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum UserEvent {
    Menu(MenuEvent),
    Tray(TrayIconEvent),
    Tick,
    ScanFinished(DiscoverySnapshot),
    StopFinished {
        listener_id: String,
        result: Result<StopOutcome, harry_porter_core::StopWorkflowError>,
    },
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let event_loop = EventLoop::<UserEvent>::with_user_event().build()?;
    let proxy = event_loop.create_proxy();
    install_event_forwarders(&proxy);
    install_refresh_timer(proxy.clone());

    let (discovery, stops) = services();
    let mut app = HarryPorterApp {
        proxy,
        discovery,
        stops,
        tray: None,
        menu: None,
        snapshot: None,
        scan_in_flight: false,
        paused: false,
        show_other: false,
        show_protected: false,
        action_states: HashMap::new(),
    };
    event_loop.run_app(&mut app)?;
    Ok(())
}

struct HarryPorterApp {
    proxy: EventLoopProxy<UserEvent>,
    discovery: Arc<DiscoveryService>,
    stops: Arc<StopService>,
    tray: Option<TrayIcon>,
    menu: Option<TrayMenu>,
    snapshot: Option<DiscoverySnapshot>,
    scan_in_flight: bool,
    paused: bool,
    show_other: bool,
    show_protected: bool,
    action_states: HashMap<String, ListenerActionState>,
}

impl HarryPorterApp {
    fn initialize_tray(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.tray.is_some() {
            return Ok(());
        }
        let menu = TrayMenu::new()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu.root()))
            .with_icon(harry_porter_icon()?)
            .with_tooltip(format!(
                "Harry Porter v{} · scanning ports",
                env!("CARGO_PKG_VERSION")
            ))
            .with_menu_on_left_click(true)
            .with_menu_on_right_click(true)
            .build()?;
        self.menu = Some(menu);
        self.tray = Some(tray);
        self.request_scan();
        Ok(())
    }

    fn request_scan(&mut self) {
        if self.scan_in_flight {
            return;
        }
        self.scan_in_flight = true;
        if let Some(menu) = self.menu.as_ref() {
            menu.set_scanning();
        }
        let discovery = Arc::clone(&self.discovery);
        let proxy = self.proxy.clone();
        thread::spawn(move || {
            let snapshot = discovery.scan();
            let _ = proxy.send_event(UserEvent::ScanFinished(snapshot));
        });
    }

    fn handle_menu_action(&mut self, event_loop: &ActiveEventLoop, action: MenuAction) {
        match action {
            MenuAction::ToggleOther => {
                self.show_other = !self.show_other;
                if let Some(menu) = self.menu.as_ref() {
                    menu.set_show_other(self.show_other);
                }
                self.render_menu();
                self.reopen_tray_menu();
            }
            MenuAction::ToggleProtected => {
                self.show_protected = !self.show_protected;
                if let Some(menu) = self.menu.as_ref() {
                    menu.set_show_protected(self.show_protected);
                }
                self.render_menu();
                self.reopen_tray_menu();
            }
            MenuAction::TogglePaused => {
                self.paused = !self.paused;
                if let Some(menu) = self.menu.as_ref() {
                    menu.set_paused(self.paused);
                }
                if !self.paused {
                    self.request_scan();
                }
                self.reopen_tray_menu();
            }
            MenuAction::Refresh => self.request_scan(),
            MenuAction::Quit => event_loop.exit(),
            MenuAction::PreviewStop(listener_id) => {
                let Some(snapshot) = self.snapshot.as_ref() else {
                    self.request_scan();
                    return;
                };
                match self.stops.preview_stop(snapshot, &listener_id) {
                    Ok(confirmation) => self.present_confirmation(listener_id, confirmation),
                    Err(error) => {
                        if let Some(menu) = self.menu.as_ref() {
                            menu.set_notice(error.user_message());
                        }
                        self.action_states.insert(
                            listener_id,
                            ListenerActionState::Message(error.user_message().to_owned()),
                        );
                    }
                }
                self.render_menu();
            }
            MenuAction::PreviewForce {
                listener_id,
                context,
            } => {
                match self.stops.preview_force(context) {
                    Ok(confirmation) => self.present_confirmation(listener_id, confirmation),
                    Err(error) => {
                        if let Some(menu) = self.menu.as_ref() {
                            menu.set_notice(error.user_message());
                        }
                        self.action_states.insert(
                            listener_id,
                            ListenerActionState::Message(error.user_message().to_owned()),
                        );
                    }
                }
                self.render_menu();
            }
            MenuAction::Confirm { listener_id, token } => {
                self.begin_confirmation(listener_id, token);
            }
        }
    }

    fn present_confirmation(
        &mut self,
        listener_id: String,
        confirmation: harry_porter_core::StopConfirmation,
    ) {
        match confirmation_dialog::confirm_stop(&confirmation) {
            Some(true) => self.begin_confirmation(listener_id, confirmation.token),
            Some(false) => {
                let message = "Stop cancelled. Nothing was terminated.";
                if let Some(menu) = self.menu.as_ref() {
                    menu.set_notice(message);
                }
                self.action_states.insert(
                    listener_id,
                    ListenerActionState::Message(message.to_owned()),
                );
                self.render_menu();
            }
            None => {
                if let Some(menu) = self.menu.as_ref() {
                    menu.set_notice("Stop review ready. Choose the same server again to confirm.");
                }
                self.action_states.insert(
                    listener_id,
                    ListenerActionState::AwaitingConfirmation(confirmation),
                );
                self.render_menu();
            }
        }
    }

    fn begin_confirmation(
        &mut self,
        listener_id: String,
        token: harry_porter_core::ConfirmationToken,
    ) {
        let progress = match token.kind() {
            harry_porter_core::TerminationKind::Graceful => "Stopping and verifying the port…",
            harry_porter_core::TerminationKind::Force => "Force stopping and verifying the port…",
        };
        self.action_states.insert(
            listener_id.clone(),
            ListenerActionState::Working(progress.to_owned()),
        );
        self.render_menu();
        let stops = Arc::clone(&self.stops);
        let proxy = self.proxy.clone();
        thread::spawn(move || {
            let result = stops.confirm(token);
            let _ = proxy.send_event(UserEvent::StopFinished {
                listener_id,
                result,
            });
        });
    }

    fn handle_stop_result(
        &mut self,
        listener_id: String,
        result: Result<StopOutcome, harry_porter_core::StopWorkflowError>,
    ) {
        let (state, notice) = match result {
            Ok(StopOutcome::ForceAvailable { context, message }) => {
                let notice = message.clone();
                (
                    ListenerActionState::ForceAvailable { context, message },
                    notice,
                )
            }
            Ok(StopOutcome::VerifiedStopped { message, .. })
            | Ok(StopOutcome::AlreadyStopped { message })
            | Ok(StopOutcome::PortReused { message })
            | Ok(StopOutcome::StillRunning { message }) => {
                let notice = message.clone();
                (ListenerActionState::Message(message), notice)
            }
            Err(error) => {
                let notice = error.user_message().to_owned();
                (ListenerActionState::Message(notice.clone()), notice)
            }
        };
        if let Some(menu) = self.menu.as_ref() {
            menu.set_notice(&notice);
        }
        self.action_states.insert(listener_id, state);
        self.render_menu();
        self.request_scan();
    }

    fn apply_snapshot(&mut self, snapshot: DiscoverySnapshot) {
        self.scan_in_flight = false;
        let snapshot = without_process(snapshot, std::process::id());
        self.action_states.retain(|listener_id, _| {
            snapshot
                .listeners
                .iter()
                .any(|listener| &listener.id == listener_id)
        });
        self.snapshot = Some(snapshot);
        self.render_menu();
    }

    fn render_menu(&mut self) {
        let (Some(menu), Some(snapshot)) = (self.menu.as_mut(), self.snapshot.as_ref()) else {
            return;
        };
        match menu.render(
            snapshot,
            self.show_other,
            self.show_protected,
            &self.action_states,
        ) {
            Ok(visible_count) => {
                if let Some(tray) = self.tray.as_ref() {
                    let _ = tray.set_tooltip(Some(format!(
                        "Harry Porter v{} · {visible_count} visible listening ports",
                        env!("CARGO_PKG_VERSION")
                    )));
                }
            }
            Err(_) => {
                tracing::error!(
                    code = "TRAY_MENU_RENDER_FAILED",
                    "Harry Porter could not refresh the native tray menu"
                );
            }
        }
    }

    fn reopen_tray_menu(&self) {
        if let Some(tray) = self.tray.as_ref() {
            tray.show_menu();
        }
    }
}

fn without_process(mut snapshot: DiscoverySnapshot, pid: u32) -> DiscoverySnapshot {
    snapshot
        .listeners
        .retain(|listener| !listener.endpoint.owning_pids.contains(&pid));
    snapshot
        .processes
        .retain(|process| process.identity.pid != pid);
    snapshot.warnings.retain(|warning| warning.pid != Some(pid));
    snapshot
}

impl ApplicationHandler<UserEvent> for HarryPorterApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if let Err(_error) = self.initialize_tray() {
            tracing::error!(
                code = "TRAY_INITIALIZATION_FAILED",
                "Harry Porter could not create its system-tray icon"
            );
            event_loop.exit();
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::Menu(event) => {
                let action = self
                    .menu
                    .as_ref()
                    .and_then(|menu| menu.action_for(&event.id));
                if let Some(action) = action {
                    self.handle_menu_action(event_loop, action);
                }
            }
            UserEvent::Tray(_event) => {
                if !self.paused {
                    self.request_scan();
                }
            }
            UserEvent::Tick => {
                if !self.paused {
                    self.request_scan();
                }
            }
            UserEvent::ScanFinished(snapshot) => self.apply_snapshot(snapshot),
            UserEvent::StopFinished {
                listener_id,
                result,
            } => self.handle_stop_result(listener_id, result),
        }
    }

    fn window_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        _event: WindowEvent,
    ) {
        // Harry Porter deliberately creates no application window.
    }
}

fn install_event_forwarders(proxy: &EventLoopProxy<UserEvent>) {
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event| {
        let _ = menu_proxy.send_event(UserEvent::Menu(event));
    }));

    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));
}

fn install_refresh_timer(proxy: EventLoopProxy<UserEvent>) {
    thread::spawn(move || loop {
        thread::sleep(REFRESH_INTERVAL);
        if proxy.send_event(UserEvent::Tick).is_err() {
            break;
        }
    });
}

#[cfg(any(windows, target_os = "macos"))]
fn services() -> (Arc<DiscoveryService>, Arc<StopService>) {
    let adapter = Arc::new(PlatformAdapter);
    let scanner: Arc<dyn SocketScanner> = adapter.clone();
    let inspector: Arc<dyn ProcessInspector> = adapter.clone();
    let controller: Arc<dyn ProcessController> = adapter;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let discovery = Arc::new(DiscoveryService::new(
        Arc::clone(&scanner),
        Arc::clone(&inspector),
        Arc::clone(&clock),
    ));
    let stops = Arc::new(StopService::new(scanner, inspector, controller, clock));
    (discovery, stops)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn services() -> (Arc<DiscoveryService>, Arc<StopService>) {
    let adapter = Arc::new(UnsupportedPlatform);
    let scanner: Arc<dyn SocketScanner> = adapter.clone();
    let inspector: Arc<dyn ProcessInspector> = adapter.clone();
    let controller: Arc<dyn ProcessController> = adapter;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let discovery = Arc::new(DiscoveryService::new(
        Arc::clone(&scanner),
        Arc::clone(&inspector),
        Arc::clone(&clock),
    ));
    let stops = Arc::new(StopService::new(scanner, inspector, controller, clock));
    (discovery, stops)
}

#[cfg(not(any(windows, target_os = "macos")))]
#[derive(Debug, Default)]
struct UnsupportedPlatform;

#[cfg(not(any(windows, target_os = "macos")))]
impl SocketScanner for UnsupportedPlatform {
    fn enumerate_listening_tcp(
        &self,
    ) -> Result<Vec<harry_porter_core::ListenerEndpoint>, harry_porter_core::SocketScanError> {
        Err(harry_porter_core::SocketScanError::Unsupported)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
impl ProcessInspector for UnsupportedPlatform {
    fn inspect(
        &self,
        _pid: u32,
    ) -> Result<harry_porter_core::ProcessMetadata, harry_porter_core::ProcessInspectionError> {
        Err(harry_porter_core::ProcessInspectionError::Unsupported)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
impl ProcessController for UnsupportedPlatform {
    fn terminate(
        &self,
        _target: &harry_porter_core::StableProcessTarget,
        _kind: harry_porter_core::TerminationKind,
    ) -> Result<harry_porter_core::ProcessSignalOutcome, harry_porter_core::ProcessControlError>
    {
        Err(harry_porter_core::ProcessControlError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::without_process;
    use harry_porter_core::{
        DiscoverySnapshot, ListenerEndpoint, ListenerRecord, OwnerScope, Platform, ProcessAccess,
        ProcessIdentity, ProcessMetadata, ScanOutcome,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn process(pid: u32, name: &str) -> ProcessMetadata {
        ProcessMetadata {
            identity: ProcessIdentity::new(pid, Some(u64::from(pid)), Platform::Windows),
            executable_path: None,
            display_name: Some(name.to_owned()),
            command_line: None,
            working_directory: None,
            parent_identity: None,
            owner_scope: OwnerScope::CurrentUser,
            access: ProcessAccess::Complete,
            unavailable_fields: Vec::new(),
        }
    }

    fn listener(port: u16, owner: &ProcessMetadata) -> ListenerRecord {
        let endpoint = ListenerEndpoint::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            vec![owner.identity.pid],
        );
        ListenerRecord {
            id: endpoint.listener_id(Some(&owner.identity)),
            endpoint,
            owner: Some(owner.clone()),
            owner_candidates: vec![owner.clone()],
        }
    }

    #[test]
    fn own_process_is_never_presented_as_a_listener() {
        let own = process(42, "harry-porter.exe");
        let other = process(77, "node.exe");
        let snapshot = DiscoverySnapshot {
            version: 1,
            captured_at_unix_ms: 1,
            platform: Platform::Windows,
            scan_outcome: ScanOutcome::Complete,
            listeners: vec![listener(43_123, &own), listener(43_124, &other)],
            processes: vec![own, other],
            warnings: Vec::new(),
        };

        let filtered = without_process(snapshot, 42);

        assert_eq!(filtered.listeners.len(), 1);
        assert_eq!(filtered.listeners[0].endpoint.port, 43_124);
        assert_eq!(filtered.processes.len(), 1);
        assert_eq!(filtered.processes[0].identity.pid, 77);
    }
}
