use harry_porter_core::{
    assess_listener, ConfirmationToken, DiscoverySnapshot, ForceStopContext, ListenerAssessment,
    ListenerCategory, ListenerRecord, StopConfirmation,
};
use std::collections::HashMap;
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};

const STATUS_ID: &str = "status";
const NOTICE_ID: &str = "notice";
const PORTS_ID: &str = "ports";
const SHOW_PROTECTED_ID: &str = "show-protected";
const PAUSE_ID: &str = "pause";
const REFRESH_ID: &str = "refresh";
const QUIT_ID: &str = "quit";

#[derive(Clone, Debug)]
pub enum MenuAction {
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
    ports: Submenu,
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
        let ports = Submenu::with_id(PORTS_ID, "Listening ports", true);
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
            &ports,
            &separator_one,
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
            ports,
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
        show_protected: bool,
        action_states: &HashMap<String, ListenerActionState>,
    ) -> tray_icon::menu::Result<usize> {
        while self.ports.remove_at(0).is_some() {}
        self.dynamic_actions.clear();

        let assessed = snapshot
            .listeners
            .iter()
            .map(|listener| (listener, assess_listener(listener)))
            .collect::<Vec<_>>();
        let visible = assessed
            .iter()
            .filter(|(_, assessment)| {
                show_protected || assessment.category != ListenerCategory::Protected
            })
            .map(|(listener, assessment)| (*listener, assessment))
            .collect::<Vec<_>>();
        let development_count = assessed
            .iter()
            .filter(|(_, assessment)| assessment.category == ListenerCategory::Development)
            .count();
        let protected_count = assessed
            .iter()
            .filter(|(_, assessment)| assessment.category == ListenerCategory::Protected)
            .count();
        self.status.set_text(format!(
            "{} active ports · {} development · {} protected · {}",
            snapshot.listeners.len(),
            development_count,
            protected_count,
            scan_label(snapshot.scan_outcome)
        ));
        self.ports
            .set_text(format!("Listening ports ({})", visible.len()));

        if visible.is_empty() {
            let empty = MenuItem::new(
                if snapshot.listeners.is_empty() {
                    "No listening TCP ports found"
                } else {
                    "Only hidden system or protected ports were found"
                },
                false,
                None,
            );
            self.ports.append(&empty)?;
            return Ok(0);
        }

        for category in [
            ListenerCategory::Development,
            ListenerCategory::Unknown,
            ListenerCategory::Protected,
        ] {
            let category_items = visible
                .iter()
                .filter(|(_, assessment)| assessment.category == category)
                .copied()
                .collect::<Vec<_>>();
            if category_items.is_empty() {
                continue;
            }
            let category_menu = Submenu::new(
                format!("{} ({})", category_label(category), category_items.len()),
                true,
            );
            for (listener, assessment) in category_items {
                let listener_menu =
                    self.listener_menu(listener, assessment, action_states.get(&listener.id))?;
                category_menu.append(&listener_menu)?;
            }
            self.ports.append(&category_menu)?;
        }

        Ok(visible.len())
    }

    fn listener_menu(
        &mut self,
        listener: &ListenerRecord,
        assessment: &ListenerAssessment,
        action_state: Option<&ListenerActionState>,
    ) -> tray_icon::menu::Result<Submenu> {
        let exposure = if listener.endpoint.network_exposed {
            "network exposed"
        } else {
            "local"
        };
        let title = safe_menu_text(
            &format!(
                "{} — {} · {}",
                listener.endpoint.port, assessment.label, exposure
            ),
            76,
        );
        let menu = Submenu::new(title, true);
        let address = safe_menu_text(
            &format!(
                "{} · TCP · {}",
                listener.endpoint.bind_address,
                if listener.endpoint.network_exposed {
                    "other devices may connect"
                } else {
                    "this device only"
                }
            ),
            90,
        );
        let details = MenuItem::new(address, false, None);
        let explanation = MenuItem::new(safe_menu_text(&assessment.explanation, 100), false, None);
        menu.append_items(&[&details, &explanation])?;

        match action_state {
            Some(ListenerActionState::AwaitingConfirmation(confirmation)) => {
                let consequence =
                    MenuItem::new(safe_menu_text(&confirmation.consequence, 100), false, None);
                let label = match confirmation.token.kind() {
                    harry_porter_core::TerminationKind::Graceful => {
                        format!("Confirm stop {}", confirmation.server_label)
                    }
                    harry_porter_core::TerminationKind::Force => {
                        format!("Confirm FORCE STOP {}", confirmation.server_label)
                    }
                };
                let action = MenuAction::Confirm {
                    listener_id: listener.id.clone(),
                    token: confirmation.token,
                };
                let confirm = self.action_item(&label, action);
                menu.append_items(&[&consequence, &confirm])?;
            }
            Some(ListenerActionState::ForceAvailable { context, message }) => {
                let information = MenuItem::new(safe_menu_text(message, 100), false, None);
                let review = self.action_item(
                    "Review force stop…",
                    MenuAction::PreviewForce {
                        listener_id: listener.id.clone(),
                        context: *context,
                    },
                );
                menu.append_items(&[&information, &review])?;
            }
            Some(ListenerActionState::Working(message)) => {
                let working = MenuItem::new(safe_menu_text(message, 100), false, None);
                menu.append(&working)?;
            }
            Some(ListenerActionState::Message(message)) => {
                let information = MenuItem::new(safe_menu_text(message, 100), false, None);
                menu.append(&information)?;
                if assessment.stop_eligible {
                    let retry = self.action_item(
                        "Review stop again…",
                        MenuAction::PreviewStop(listener.id.clone()),
                    );
                    menu.append(&retry)?;
                }
            }
            None if assessment.stop_eligible => {
                let stop =
                    self.action_item("Stop server…", MenuAction::PreviewStop(listener.id.clone()));
                menu.append(&stop)?;
            }
            None => {
                let unavailable = MenuItem::new("Stop unavailable for this process", false, None);
                menu.append(&unavailable)?;
            }
        }

        Ok(menu)
    }

    fn action_item(&mut self, text: &str, action: MenuAction) -> MenuItem {
        let id = format!("dynamic-action-{}", self.next_action_id);
        self.next_action_id = self.next_action_id.saturating_add(1);
        self.dynamic_actions.insert(id.clone(), action);
        MenuItem::with_id(id, safe_menu_text(text, 90), true, None)
    }
}

fn category_label(category: ListenerCategory) -> &'static str {
    match category {
        ListenerCategory::Development => "Development",
        ListenerCategory::Unknown => "Other",
        ListenerCategory::Protected => "System / protected",
    }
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
    use super::{safe_menu_text, MenuAction, TrayMenu};
    use harry_porter_core::{
        DiscoverySnapshot, ListenerEndpoint, ListenerRecord, OwnerScope, Platform, ProcessAccess,
        ProcessIdentity, ProcessMetadata, ScanOutcome,
    };
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn menu_text_removes_controls_escapes_mnemonics_and_limits_length() {
        assert_eq!(safe_menu_text("A&B\nC", 20), "A&&BC");
        assert_eq!(safe_menu_text("abcdef", 3), "abc…");
    }

    #[test]
    fn native_menu_renders_a_verified_development_listener() -> tray_icon::menu::Result<()> {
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
        let mut menu = TrayMenu::new()?;

        assert_eq!(menu.render(&snapshot, false, &HashMap::new())?, 1);
        assert!(menu.dynamic_actions.values().any(|action| {
            matches!(
                action,
                MenuAction::PreviewStop(candidate) if candidate == &listener_id
            )
        }));
        Ok(())
    }
}
