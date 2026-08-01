use harry_porter_core::{
    assess_listener, ConfirmationToken, DiscoverySnapshot, ForceStopContext, ListenerAssessment,
    ListenerCategory, ListenerRecord, StopConfirmation,
};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};

const STATUS_ID: &str = "status";
const NOTICE_ID: &str = "notice";
const DEVELOPMENT_ID: &str = "development";
const OTHER_ID: &str = "other";
const PROTECTED_ID: &str = "protected";
const SHOW_OTHER_ID: &str = "show-other";
const SHOW_PROTECTED_ID: &str = "show-protected";
const PAUSE_ID: &str = "pause";
const REFRESH_ID: &str = "refresh";
const QUIT_ID: &str = "quit";

#[derive(Clone, Debug)]
pub enum MenuAction {
    ToggleOther,
    ToggleProtected,
    TogglePaused,
    Refresh,
    Quit,
    PreviewStop(String),
    Confirm {
        listener_id: String,
        token: ConfirmationToken,
    },
    PreviewForce {
        listener_id: String,
        context: ForceStopContext,
    },
}

#[derive(Clone, Debug)]
pub enum ListenerActionState {
    AwaitingConfirmation(StopConfirmation),
    ForceAvailable {
        context: ForceStopContext,
        message: String,
    },
    Working(String),
    Message(String),
}

pub struct TrayMenu {
    root: Menu,
    status: MenuItem,
    notice: MenuItem,
    development: Submenu,
    other: Submenu,
    protected: Submenu,
    show_other_item: CheckMenuItem,
    show_protected_item: CheckMenuItem,
    pause_item: CheckMenuItem,
    dynamic_actions: HashMap<String, MenuAction>,
    next_action_id: u64,
}

impl TrayMenu {
    pub fn new() -> tray_icon::menu::Result<Self> {
        let root = Menu::new();
        let status = MenuItem::with_id(
            STATUS_ID,
            format!("Harry Porter v{} is starting…", env!("CARGO_PKG_VERSION")),
            false,
            None,
        );
        let notice = MenuItem::with_id(
            NOTICE_ID,
            "No process-control actions have run.",
            false,
            None,
        );
        let development = Submenu::with_id(DEVELOPMENT_ID, "Development servers", false);
        let other = Submenu::with_id(OTHER_ID, "Other ports", false);
        let protected = Submenu::with_id(PROTECTED_ID, "System / protected (hidden)", false);
        let show_other_item = CheckMenuItem::with_id(
            SHOW_OTHER_ID,
            "Show other / unknown ports",
            true,
            false,
            None,
        );
        let show_protected_item = CheckMenuItem::with_id(
            SHOW_PROTECTED_ID,
            "Show system and protected ports",
            true,
            false,
            None,
        );
        let pause_item =
            CheckMenuItem::with_id(PAUSE_ID, "Pause background monitoring", true, false, None);
        let refresh = MenuItem::with_id(REFRESH_ID, "Refresh now", true, None);
        let quit = MenuItem::with_id(QUIT_ID, "Quit Harry Porter", true, None);
        let separator_one = PredefinedMenuItem::separator();
        let separator_two = PredefinedMenuItem::separator();
        root.append_items(&[
            &status,
            &notice,
            &development,
            &other,
            &protected,
            &separator_one,
            &show_other_item,
            &show_protected_item,
            &pause_item,
            &refresh,
            &separator_two,
            &quit,
        ])?;

        Ok(Self {
            root,
            status,
            notice,
            development,
            other,
            protected,
            show_other_item,
            show_protected_item,
            pause_item,
            dynamic_actions: HashMap::new(),
            next_action_id: 1,
        })
    }

    #[must_use]
    pub fn root(&self) -> Menu {
        self.root.clone()
    }

    #[must_use]
    pub fn action_for(&self, id: &MenuId) -> Option<MenuAction> {
        match id.as_ref() {
            SHOW_PROTECTED_ID => Some(MenuAction::ToggleProtected),
            SHOW_OTHER_ID => Some(MenuAction::ToggleOther),
            PAUSE_ID => Some(MenuAction::TogglePaused),
            REFRESH_ID => Some(MenuAction::Refresh),
            QUIT_ID => Some(MenuAction::Quit),
            dynamic => self.dynamic_actions.get(dynamic).cloned(),
        }
    }

    pub fn set_paused(&self, paused: bool) {
        self.pause_item.set_checked(paused);
    }

    pub fn set_show_protected(&self, show: bool) {
        self.show_protected_item.set_checked(show);
    }

    pub fn set_show_other(&self, show: bool) {
        self.show_other_item.set_checked(show);
    }

    pub fn set_scanning(&self) {
        self.status.set_text("Scanning listening ports…");
    }

    pub fn set_notice(&self, message: &str) {
        self.notice
            .set_text(safe_menu_text(&format!("Last action: {message}"), 110));
    }

    pub fn render(
        &mut self,
        snapshot: &DiscoverySnapshot,
        show_other: bool,
        show_protected: bool,
        action_states: &HashMap<String, ListenerActionState>,
    ) -> tray_icon::menu::Result<usize> {
        while self.development.remove_at(0).is_some() {}
        while self.other.remove_at(0).is_some() {}
        while self.protected.remove_at(0).is_some() {}
        self.dynamic_actions.clear();

        let assessed = snapshot
            .listeners
            .iter()
            .map(|listener| (listener, assess_listener(listener)))
            .collect::<Vec<_>>();
        let mut development_groups: Vec<Vec<(&ListenerRecord, &ListenerAssessment)>> = Vec::new();
        for (listener, assessment) in &assessed {
            if assessment.category != ListenerCategory::Development {
                continue;
            }
            let group = development_groups
                .iter_mut()
                .find(|group| same_process_owner(group[0].0, listener));
            if let Some(group) = group {
                group.push((listener, assessment));
            } else {
                development_groups.push(vec![(listener, assessment)]);
            }
        }
        let protected_count = assessed
            .iter()
            .filter(|(_, assessment)| assessment.category == ListenerCategory::Protected)
            .count();
        self.status.set_text(format!(
            "{} active ports · {} dev servers · {} protected · {}",
            snapshot.listeners.len(),
            development_groups.len(),
            protected_count,
            scan_label(snapshot.scan_outcome)
        ));
        let other_count = assessed
            .iter()
            .filter(|(_, assessment)| assessment.category == ListenerCategory::Unknown)
            .count();
        self.development.set_text(format!(
            "Development servers ({})",
            development_groups.len()
        ));
        self.development.set_enabled(!development_groups.is_empty());
        self.other.set_text(if show_other {
            format!("Other / unknown ({other_count})")
        } else {
            format!("Other / unknown ({other_count} hidden)")
        });
        self.other.set_enabled(show_other && other_count > 0);
        self.protected.set_text(if show_protected {
            format!("System / protected ({protected_count})")
        } else {
            format!("System / protected ({protected_count} hidden)")
        });
        self.protected
            .set_enabled(show_protected && protected_count > 0);

        for group in development_groups {
            let (listener, assessment, state) = group
                .iter()
                .find_map(|(listener, assessment)| {
                    action_states
                        .get(&listener.id)
                        .map(|state| (*listener, *assessment, Some(state)))
                })
                .unwrap_or((group[0].0, group[0].1, None));
            let listeners = group
                .iter()
                .map(|(listener, _)| *listener)
                .collect::<Vec<_>>();
            let item = self.development_item(&listeners, listener, assessment, state);
            self.development.append(&item)?;
        }

        for (listener, assessment) in &assessed {
            match assessment.category {
                ListenerCategory::Development => {}
                ListenerCategory::Unknown if show_other => {
                    self.other
                        .append(&listener_information(listener, assessment))?;
                }
                ListenerCategory::Unknown => {}
                ListenerCategory::Protected if show_protected => {
                    self.protected
                        .append(&listener_information(listener, assessment))?;
                }
                ListenerCategory::Protected => {}
            }
        }

        let hidden_other = if show_other { 0 } else { other_count };
        let hidden_protected = if show_protected { 0 } else { protected_count };
        Ok(snapshot
            .listeners
            .len()
            .saturating_sub(hidden_other + hidden_protected))
    }

    fn development_item(
        &mut self,
        listeners: &[&ListenerRecord],
        listener: &ListenerRecord,
        assessment: &ListenerAssessment,
        action_state: Option<&ListenerActionState>,
    ) -> MenuItem {
        let exposure = if listeners
            .iter()
            .any(|listener| listener.endpoint.network_exposed)
        {
            "network exposed"
        } else {
            "local"
        };
        let ports = listeners
            .iter()
            .map(|listener| listener.endpoint.port)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let port_label = if ports.contains(',') { "ports" } else { "port" };
        let target = format!(
            "{} — {port_label} {ports} · {exposure}",
            development_label(listener, assessment)
        );

        match action_state {
            Some(ListenerActionState::AwaitingConfirmation(confirmation)) => {
                let verb = match confirmation.token.kind() {
                    harry_porter_core::TerminationKind::Graceful => "Confirm stop",
                    harry_porter_core::TerminationKind::Force => "Confirm FORCE STOP",
                };
                self.action_item(
                    &format!("{verb} {target}"),
                    MenuAction::Confirm {
                        listener_id: listener.id.clone(),
                        token: confirmation.token,
                    },
                )
            }
            Some(ListenerActionState::ForceAvailable { context, message }) => self.action_item(
                &format!("Force stop {target}… · {message}"),
                MenuAction::PreviewForce {
                    listener_id: listener.id.clone(),
                    context: *context,
                },
            ),
            Some(ListenerActionState::Working(message)) => MenuItem::new(
                safe_menu_text(&format!("{message} · {target}"), 90),
                false,
                None,
            ),
            Some(ListenerActionState::Message(message)) => {
                if assessment.stop_eligible {
                    self.action_item(
                        &format!("Retry {target}… · {message}"),
                        MenuAction::PreviewStop(listener.id.clone()),
                    )
                } else {
                    MenuItem::new(
                        safe_menu_text(&format!("{target} · stop unavailable"), 90),
                        false,
                        None,
                    )
                }
            }
            None if assessment.stop_eligible => self.action_item(
                &format!("Stop {target}…"),
                MenuAction::PreviewStop(listener.id.clone()),
            ),
            None => MenuItem::new(
                safe_menu_text(&format!("{target} · stop unavailable"), 90),
                false,
                None,
            ),
        }
    }

    fn action_item(&mut self, text: &str, action: MenuAction) -> MenuItem {
        let id = format!("dynamic-action-{}", self.next_action_id);
        self.next_action_id = self.next_action_id.saturating_add(1);
        self.dynamic_actions.insert(id.clone(), action);
        MenuItem::with_id(id, safe_menu_text(text, 90), true, None)
    }
}

fn same_process_owner(left: &ListenerRecord, right: &ListenerRecord) -> bool {
    match (left.owner.as_ref(), right.owner.as_ref()) {
        (Some(left), Some(right)) => left.identity == right.identity,
        _ => false,
    }
}

fn development_label(listener: &ListenerRecord, assessment: &ListenerAssessment) -> String {
    let project = listener
        .owner
        .as_ref()
        .and_then(|owner| owner.working_directory.as_deref())
        .and_then(|directory| Path::new(directory).file_name())
        .map(|name| name.to_string_lossy())
        .filter(|name| !name.is_empty());
    match project {
        Some(project) => format!("Project: {project} · Process: {}", assessment.label),
        None => assessment.label.clone(),
    }
}

fn listener_information(listener: &ListenerRecord, assessment: &ListenerAssessment) -> MenuItem {
    let exposure = if listener.endpoint.network_exposed {
        "network exposed"
    } else {
        "local"
    };
    MenuItem::new(
        safe_menu_text(
            &format!(
                "{} — {} · {} · {}",
                listener.endpoint.port, assessment.label, listener.endpoint.bind_address, exposure
            ),
            100,
        ),
        false,
        None,
    )
}

fn scan_label(outcome: harry_porter_core::ScanOutcome) -> &'static str {
    match outcome {
        harry_porter_core::ScanOutcome::Complete => "scan complete",
        harry_porter_core::ScanOutcome::Partial => "some details unavailable",
        harry_porter_core::ScanOutcome::Denied => "permission limited",
        harry_porter_core::ScanOutcome::Unsupported => "platform unsupported",
        harry_porter_core::ScanOutcome::Failed => "scan failed",
    }
}

fn safe_menu_text(value: &str, max_chars: usize) -> String {
    let mut safe = value
        .chars()
        .filter(|character| !character.is_control())
        .flat_map(|character| {
            if character == '&' {
                ['&', '&'].into_iter()
            } else {
                [character, '\0'].into_iter()
            }
        })
        .filter(|character| *character != '\0')
        .take(max_chars)
        .collect::<String>();
    if value
        .chars()
        .filter(|character| !character.is_control())
        .count()
        > max_chars
    {
        safe.push('…');
    }
    if safe.is_empty() {
        "Unnamed process".to_owned()
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::{safe_menu_text, ListenerActionState, MenuAction, TrayMenu};
    use harry_porter_core::{
        Clock, DiscoverySnapshot, ListenerEndpoint, ListenerRecord, OwnerScope, Platform,
        ProcessAccess, ProcessControlError, ProcessController, ProcessIdentity,
        ProcessInspectionError, ProcessInspector, ProcessMetadata, ProcessSignalOutcome,
        ScanOutcome, SocketScanError, SocketScanner, StableProcessTarget, StopService,
        TerminationKind,
    };
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    #[derive(Clone)]
    struct PreviewPlatform {
        endpoint: ListenerEndpoint,
        owner: ProcessMetadata,
    }

    impl SocketScanner for PreviewPlatform {
        fn enumerate_listening_tcp(&self) -> Result<Vec<ListenerEndpoint>, SocketScanError> {
            Ok(vec![self.endpoint.clone()])
        }
    }

    impl ProcessInspector for PreviewPlatform {
        fn inspect(&self, _pid: u32) -> Result<ProcessMetadata, ProcessInspectionError> {
            Ok(self.owner.clone())
        }
    }

    impl ProcessController for PreviewPlatform {
        fn terminate(
            &self,
            _target: &StableProcessTarget,
            _kind: TerminationKind,
        ) -> Result<ProcessSignalOutcome, ProcessControlError> {
            Ok(ProcessSignalOutcome::Unsupported)
        }
    }

    struct PreviewClock;

    impl Clock for PreviewClock {
        fn now_unix_millis(&self) -> u64 {
            1_000
        }
    }

    fn windows_snapshot() -> (DiscoverySnapshot, String, PreviewPlatform) {
        let owner = ProcessMetadata {
            identity: ProcessIdentity::new(42, Some(55), Platform::Windows),
            executable_path: Some("C:\\fixtures\\node.exe".to_owned()),
            display_name: Some("node.exe".to_owned()),
            command_line: Some("node fixture-server.js".to_owned()),
            working_directory: Some("C:\\fixtures".to_owned()),
            parent_identity: None,
            owner_scope: OwnerScope::CurrentUser,
            access: ProcessAccess::Complete,
            unavailable_fields: Vec::new(),
        };
        let endpoint = ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43_123, vec![42]);
        let listener_id = endpoint.listener_id(Some(&owner.identity));
        let listener = ListenerRecord {
            id: listener_id.clone(),
            endpoint: endpoint.clone(),
            owner: Some(owner.clone()),
            owner_candidates: vec![owner.clone()],
        };
        let snapshot = DiscoverySnapshot {
            version: 1,
            captured_at_unix_ms: 1,
            platform: Platform::Windows,
            scan_outcome: ScanOutcome::Complete,
            listeners: vec![listener],
            processes: vec![owner.clone()],
            warnings: Vec::new(),
        };
        (snapshot, listener_id, PreviewPlatform { endpoint, owner })
    }

    #[test]
    fn menu_text_removes_controls_escapes_mnemonics_and_limits_length() {
        assert_eq!(safe_menu_text("A&B\nC", 20), "A&&BC");
        assert_eq!(safe_menu_text("abcdef", 3), "abc…");
    }

    #[test]
    fn native_menu_renders_a_verified_development_listener() -> tray_icon::menu::Result<()> {
        let (snapshot, listener_id, _) = windows_snapshot();
        let mut menu = TrayMenu::new()?;

        assert_eq!(menu.render(&snapshot, false, false, &HashMap::new())?, 1);
        assert!(menu.dynamic_actions.values().any(|action| {
            matches!(
                action,
                MenuAction::PreviewStop(candidate) if candidate == &listener_id
            )
        }));
        assert!(menu.development.items()[0]
            .as_menuitem()
            .expect("development action")
            .text()
            .contains("fixtures"));
        Ok(())
    }

    #[test]
    fn development_endpoints_from_one_process_share_one_menu_action() -> tray_icon::menu::Result<()>
    {
        let (mut snapshot, listener_id, _) = windows_snapshot();
        let owner = snapshot.listeners[0].owner.clone().expect("fixture owner");
        let endpoint = ListenerEndpoint::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            43_124,
            vec![owner.identity.pid],
        );
        snapshot.listeners.push(ListenerRecord {
            id: endpoint.listener_id(Some(&owner.identity)),
            endpoint,
            owner: Some(owner.clone()),
            owner_candidates: vec![owner],
        });
        let mut menu = TrayMenu::new()?;

        assert_eq!(menu.render(&snapshot, false, false, &HashMap::new())?, 2);
        assert_eq!(menu.development.items().len(), 1);
        assert_eq!(menu.dynamic_actions.len(), 1);
        assert!(menu.dynamic_actions.values().any(|action| matches!(
            action,
            MenuAction::PreviewStop(candidate) if candidate == &listener_id
        )));
        Ok(())
    }

    #[test]
    fn other_ports_are_hidden_until_explicitly_enabled() -> tray_icon::menu::Result<()> {
        let (mut snapshot, _, _) = windows_snapshot();
        let mut owner = snapshot.listeners[0].owner.clone().expect("fixture owner");
        owner.identity = ProcessIdentity::new(77, Some(66), Platform::Windows);
        owner.display_name = Some("custom-service.exe".to_owned());
        owner.command_line = Some("custom-service --serve".to_owned());
        let endpoint = ListenerEndpoint::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            43_125,
            vec![owner.identity.pid],
        );
        snapshot.listeners.push(ListenerRecord {
            id: endpoint.listener_id(Some(&owner.identity)),
            endpoint,
            owner: Some(owner.clone()),
            owner_candidates: vec![owner],
        });
        let mut menu = TrayMenu::new()?;

        assert_eq!(menu.render(&snapshot, false, false, &HashMap::new())?, 1);
        assert!(!menu.other.is_enabled());
        assert!(menu.other.text().contains("1 hidden"));

        assert_eq!(menu.render(&snapshot, true, false, &HashMap::new())?, 2);
        assert!(menu.other.is_enabled());
        assert_eq!(menu.other.items().len(), 1);
        Ok(())
    }

    #[test]
    fn confirmation_replaces_the_direct_development_action() -> tray_icon::menu::Result<()> {
        let (snapshot, listener_id, platform) = windows_snapshot();
        let platform = Arc::new(platform);
        let service = StopService::new(
            Arc::clone(&platform) as Arc<dyn SocketScanner>,
            Arc::clone(&platform) as Arc<dyn ProcessInspector>,
            platform as Arc<dyn ProcessController>,
            Arc::new(PreviewClock),
        );
        let confirmation = service
            .preview_stop(&snapshot, &listener_id)
            .expect("Windows development server should offer a force-stop review");
        let token = confirmation.token;
        let mut states = HashMap::new();
        states.insert(
            listener_id.clone(),
            ListenerActionState::AwaitingConfirmation(confirmation),
        );
        let mut menu = TrayMenu::new()?;

        menu.render(&snapshot, false, false, &states)?;

        assert_eq!(menu.development.items().len(), 1);
        assert!(menu.dynamic_actions.values().any(|action| matches!(
            action,
            MenuAction::Confirm {
                listener_id: candidate,
                token: candidate_token,
            } if candidate == &listener_id && candidate_token == &token
        )));
        Ok(())
    }
}
