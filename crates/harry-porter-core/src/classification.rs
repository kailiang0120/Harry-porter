use crate::{ListenerRecord, OwnerScope, ProcessAccess};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerCategory {
    Development,
    Unknown,
    Protected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationEvidence {
    DevelopmentCommand,
    DevelopmentRuntime,
    InfrastructureProcess,
    OperatingSystemOwner,
    OtherUserOwner,
    PermissionLimited,
    AmbiguousOwner,
    UnknownOwner,
    UnstableIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerAssessment {
    pub category: ListenerCategory,
    pub label: String,
    pub evidence: Vec<ClassificationEvidence>,
    pub stop_eligible: bool,
    pub explanation: String,
}

#[must_use]
pub fn assess_listener(listener: &ListenerRecord) -> ListenerAssessment {
    let Some(owner) = listener.owner.as_ref() else {
        let ambiguous =
            listener.owner_candidates.len() > 1 || listener.endpoint.owning_pids.len() > 1;
        return ListenerAssessment {
            category: ListenerCategory::Unknown,
            label: if ambiguous {
                "Multiple possible owners".to_owned()
            } else {
                "Unknown process".to_owned()
            },
            evidence: vec![if ambiguous {
                ClassificationEvidence::AmbiguousOwner
            } else {
                ClassificationEvidence::UnknownOwner
            }],
            stop_eligible: false,
            explanation: if ambiguous {
                "Harry Porter cannot safely choose between multiple possible owners.".to_owned()
            } else {
                "The operating system did not identify a single owner for this port.".to_owned()
            },
        };
    };

    let label = process_label(owner);
    if owner.access == ProcessAccess::Denied || owner.access == ProcessAccess::Unsupported {
        return protected(
            label,
            ClassificationEvidence::PermissionLimited,
            "Process details are too limited to verify a safe stop target.",
        );
    }

    let owner_evidence = match owner.owner_scope {
        OwnerScope::System => Some((
            ClassificationEvidence::OperatingSystemOwner,
            "This port belongs to an operating-system process.",
        )),
        OwnerScope::OtherUser => Some((
            ClassificationEvidence::OtherUserOwner,
            "This port belongs to another user account.",
        )),
        OwnerScope::CurrentUser | OwnerScope::Unknown => None,
    };
    if let Some((evidence, explanation)) = owner_evidence {
        return protected(label, evidence, explanation);
    }

    let searchable_name = normalized_process_name(owner);
    let searchable_command = owner
        .command_line
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();

    if is_protected_process(&searchable_name, &searchable_command) {
        return protected(
            label,
            ClassificationEvidence::InfrastructureProcess,
            "This looks like a system, database, container, or network-infrastructure service.",
        );
    }

    let command_evidence = contains_development_marker(&searchable_command);
    let runtime_evidence = is_development_runtime(&searchable_name);
    if command_evidence || runtime_evidence {
        let mut evidence = Vec::new();
        if command_evidence {
            evidence.push(ClassificationEvidence::DevelopmentCommand);
        }
        if runtime_evidence {
            evidence.push(ClassificationEvidence::DevelopmentRuntime);
        }
        let stable = owner.identity.is_stable();
        if !stable {
            evidence.push(ClassificationEvidence::UnstableIdentity);
        }
        let current_user = owner.owner_scope == OwnerScope::CurrentUser;
        return ListenerAssessment {
            category: ListenerCategory::Development,
            label,
            evidence,
            stop_eligible: stable && current_user,
            explanation: if !stable {
                "This looks like a development server, but its process identity is not stable."
                    .to_owned()
            } else if !current_user {
                "This looks like a development server, but its user account could not be verified."
                    .to_owned()
            } else {
                "A known development runtime or command is listening on this port.".to_owned()
            },
        };
    }

    ListenerAssessment {
        category: ListenerCategory::Unknown,
        label,
        evidence: if owner.identity.is_stable() {
            Vec::new()
        } else {
            vec![ClassificationEvidence::UnstableIdentity]
        },
        stop_eligible: false,
        explanation:
            "This port is visible, but there is not enough evidence to call it a development server."
                .to_owned(),
    }
}

fn protected(
    label: String,
    evidence: ClassificationEvidence,
    explanation: &str,
) -> ListenerAssessment {
    ListenerAssessment {
        category: ListenerCategory::Protected,
        label,
        evidence: vec![evidence],
        stop_eligible: false,
        explanation: explanation.to_owned(),
    }
}

fn process_label(process: &crate::ProcessMetadata) -> String {
    process
        .display_name
        .clone()
        .or_else(|| {
            process.executable_path.as_deref().and_then(|path| {
                Path::new(path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
        })
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Unnamed process".to_owned())
}

fn normalized_process_name(process: &crate::ProcessMetadata) -> String {
    process_label(process)
        .trim()
        .trim_end_matches(".exe")
        .to_ascii_lowercase()
}

fn is_development_runtime(name: &str) -> bool {
    matches!(
        name,
        "node"
            | "bun"
            | "deno"
            | "python"
            | "python3"
            | "pythonw"
            | "uvicorn"
            | "ruby"
            | "php"
            | "cargo"
            | "rustc"
    )
}

fn contains_development_marker(command: &str) -> bool {
    const MARKERS: &[&str] = &[
        " uvicorn",
        "uvicorn ",
        " vite",
        "vite ",
        " next dev",
        "next dev",
        "webpack-dev-server",
        "react-scripts start",
        " ng serve",
        "astro dev",
        "nuxt dev",
        "npm run dev",
        "npm start",
        "pnpm dev",
        "yarn dev",
        "bun run",
        "cargo run",
        "flask run",
        "manage.py runserver",
        "python -m http.server",
        "python3 -m http.server",
        "fastapi dev",
        "dotnet watch",
        "spring-boot:run",
        "bootrun",
    ];
    MARKERS.iter().any(|marker| command.contains(marker))
}

fn is_protected_process(name: &str, command: &str) -> bool {
    const NAMES: &[&str] = &[
        "system",
        "registry",
        "smss",
        "csrss",
        "wininit",
        "services",
        "lsass",
        "svchost",
        "winlogon",
        "spoolsv",
        "fontdrvhost",
        "dwm",
        "sqlservr",
        "postgres",
        "postmaster",
        "mysqld",
        "mariadbd",
        "mongod",
        "redis-server",
        "docker",
        "dockerd",
        "com.docker.backend",
        "containerd",
        "wslhost",
        "wslservice",
        "vmcompute",
        "kubectl",
        "cloudflared",
        "ngrok",
        "tailscaled",
        "sshd",
    ];
    const COMMAND_MARKERS: &[&str] = &[
        "docker desktop",
        "docker daemon",
        "containerd",
        "kubectl port-forward",
        "cloudflared tunnel",
        "ngrok ",
        "tailscale",
        "postgres",
        "mysqld",
        "mongod",
        "redis-server",
    ];

    NAMES.contains(&name)
        || COMMAND_MARKERS
            .iter()
            .any(|marker| command.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::{assess_listener, ClassificationEvidence, ListenerCategory};
    use crate::{
        ListenerEndpoint, ListenerRecord, OwnerScope, Platform, ProcessAccess, ProcessIdentity,
        ProcessMetadata,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn listener(
        name: &str,
        command: Option<&str>,
        owner_scope: OwnerScope,
        start_time: Option<u64>,
    ) -> ListenerRecord {
        let owner = ProcessMetadata {
            identity: ProcessIdentity::new(42, start_time, Platform::Windows),
            executable_path: None,
            display_name: Some(name.to_owned()),
            command_line: command.map(str::to_owned),
            working_directory: None,
            parent_identity: None,
            owner_scope,
            access: ProcessAccess::Partial,
            unavailable_fields: Vec::new(),
        };
        ListenerRecord {
            id: "listener".to_owned(),
            endpoint: ListenerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123, vec![42]),
            owner: Some(owner.clone()),
            owner_candidates: vec![owner],
        }
    }

    #[test]
    fn recognizes_requested_development_runtimes() {
        for (name, command) in [
            ("node.exe", None),
            ("python.exe", Some("python -m uvicorn api:app")),
            ("dotnet.exe", Some("dotnet watch run")),
        ] {
            let assessment =
                assess_listener(&listener(name, command, OwnerScope::CurrentUser, Some(55)));
            assert_eq!(assessment.category, ListenerCategory::Development);
            assert!(assessment.stop_eligible);
        }
    }

    #[test]
    fn protects_system_and_infrastructure_services_before_runtime_matching() {
        let system = assess_listener(&listener("svchost.exe", None, OwnerScope::System, Some(55)));
        assert_eq!(system.category, ListenerCategory::Protected);
        assert!(!system.stop_eligible);

        let database = assess_listener(&listener(
            "postgres.exe",
            None,
            OwnerScope::CurrentUser,
            Some(55),
        ));
        assert_eq!(database.category, ListenerCategory::Protected);
        assert!(database
            .evidence
            .contains(&ClassificationEvidence::InfrastructureProcess));
    }

    #[test]
    fn keeps_unknown_and_unstable_processes_visible_but_not_stoppable() {
        let unknown = assess_listener(&listener(
            "custom-server.exe",
            None,
            OwnerScope::CurrentUser,
            Some(55),
        ));
        assert_eq!(unknown.category, ListenerCategory::Unknown);
        assert!(!unknown.stop_eligible);

        let unstable = assess_listener(&listener("node.exe", None, OwnerScope::CurrentUser, None));
        assert_eq!(unstable.category, ListenerCategory::Development);
        assert!(!unstable.stop_eligible);
        assert!(unstable
            .evidence
            .contains(&ClassificationEvidence::UnstableIdentity));
    }
}
