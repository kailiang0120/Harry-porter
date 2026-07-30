use std::ffi::OsStr;

const SENSITIVE_NAMES: &[&str] = &[
    "access_token",
    "api_key",
    "apikey",
    "authorization",
    "client_secret",
    "connection_string",
    "credential",
    "database_url",
    "dsn",
    "jwt",
    "password",
    "private_key",
    "refresh_token",
    "secret",
    "token",
];

/// Redacts common credential-shaped arguments before they enter a snapshot.
///
/// If an operating-system argument is not valid Unicode, the complete command
/// line is omitted. Replacing only the invalid bytes could make a secret look
/// partially trustworthy to a user or log reader.
#[must_use]
pub fn redact_command_line<I, S>(arguments: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let arguments = arguments
        .into_iter()
        .map(|argument| argument.as_ref().to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;

    if arguments.is_empty() {
        return None;
    }

    let mut redacted = Vec::with_capacity(arguments.len());
    let mut pending_secret_values = 0usize;
    let mut pending_header_value = false;

    for argument in arguments {
        if pending_header_value {
            let (value, has_following_secret) = redact_header_argument(&argument);
            redacted.push(value);
            pending_header_value = false;
            if has_following_secret {
                pending_secret_values = 1;
            }
            continue;
        }

        if pending_secret_values > 0 {
            if is_auth_scheme_marker(&argument) {
                redacted.push("<redacted-header>".to_owned());
            } else {
                redacted.push("<redacted>".to_owned());
                pending_secret_values -= 1;
            }
            continue;
        }

        if is_header_flag(&argument) {
            redacted.push(argument);
            pending_header_value = true;
            continue;
        }

        if let Some((prefix, value)) = split_header_flag_argument(&argument) {
            let (redacted_value, has_following_secret) = redact_header_argument(value);
            redacted.push(format!("{prefix}{redacted_value}"));
            if has_following_secret {
                pending_secret_values = 1;
            }
            continue;
        }

        if let Some((key, _value)) = argument.split_once('=') {
            if is_assignment_name(key) && is_sensitive_name(key) {
                redacted.push(format!("{key}=<redacted>"));
                continue;
            }
        }

        if let Some((prefix, url)) = split_url_argument(&argument) {
            redacted.push(format!("{prefix}{}", redact_url(url)));
            continue;
        }

        if argument
            .split_once(':')
            .is_some_and(|(name, _)| is_sensitive_header_name(name))
        {
            let (value, has_following_secret) = redact_header_argument(&argument);
            redacted.push(value);
            if has_following_secret {
                pending_secret_values = 1;
            }
            continue;
        }

        let lower = argument.to_ascii_lowercase();
        if lower.starts_with("bearer ")
            || lower.starts_with("basic ")
            || lower.starts_with("proxy-authorization:")
        {
            redacted.push("<redacted-header>".to_owned());
            continue;
        }

        if is_auth_scheme_marker(&argument) {
            redacted.push("<redacted-header>".to_owned());
            continue;
        }

        let normalized = argument.trim_start_matches('-');
        if is_sensitive_name(normalized) {
            redacted.push(argument);
            pending_secret_values = 1;
            continue;
        }

        redacted.push(argument);
    }

    Some(redacted.join(" "))
}

#[must_use]
fn is_sensitive_name(name: &str) -> bool {
    let normalized = name
        .trim_matches(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .replace(['-', '.'], "_")
        .to_ascii_lowercase();
    SENSITIVE_NAMES
        .iter()
        .any(|candidate| normalized == *candidate || normalized.ends_with(&format!("_{candidate}")))
}

#[must_use]
fn is_sensitive_header_name(name: &str) -> bool {
    let normalized = name.trim().replace(['-', '.'], "_").to_ascii_lowercase();
    matches!(normalized.as_str(), "cookie" | "set_cookie")
        || is_sensitive_name(name)
        || normalized.ends_with("_authorization")
}

#[must_use]
fn is_header_flag(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "-h" | "--header")
}

#[must_use]
fn split_header_flag_argument(value: &str) -> Option<(&str, &str)> {
    let lower = value.to_ascii_lowercase();
    ["--header=", "-h="]
        .into_iter()
        .find(|prefix| lower.starts_with(prefix))
        .map(|prefix| (&value[..prefix.len()], &value[prefix.len()..]))
}

#[must_use]
fn redact_header_argument(value: &str) -> (String, bool) {
    let Some((name, header_value)) = value.split_once(':') else {
        // A generic header flag with an argument that is not a header cannot
        // be classified safely. Hide it rather than guessing that it is safe.
        return ("<redacted-header>".to_owned(), false);
    };
    let trimmed_value = header_value.trim();
    if !is_sensitive_header_name(name) {
        return (value.to_owned(), false);
    }
    if trimmed_value.is_empty() || is_auth_scheme_marker(trimmed_value) {
        return (format!("{name}:"), true);
    }
    ("<redacted-header>".to_owned(), false)
}

#[must_use]
fn is_auth_scheme_marker(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "bearer" | "basic"
    )
}

#[must_use]
fn split_url_argument(value: &str) -> Option<(&str, &str)> {
    let scheme_end = value.find("://")?;
    let before_scheme = &value[..scheme_end];
    let Some(equals_index) = before_scheme.rfind('=') else {
        return Some(("", value));
    };

    let assignment_name = &before_scheme[..equals_index];
    if !is_assignment_name(assignment_name) {
        return None;
    }

    let url_start = equals_index + 1;
    Some((&value[..url_start], &value[url_start..]))
}

#[must_use]
fn is_assignment_name(value: &str) -> bool {
    let name = value.trim_start_matches('-');
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
}

#[must_use]
fn redact_url(value: &str) -> String {
    let Some(scheme_end) = value.find("://") else {
        return value.to_owned();
    };
    let authority_start = scheme_end + 3;
    let authority_end = value[authority_start..]
        .find(['/', '?', '#'])
        .map_or(value.len(), |offset| authority_start + offset);
    let authority = &value[authority_start..authority_end];
    let redacted_authority = authority.rfind('@').map_or_else(
        || authority.to_owned(),
        |at| {
            let credentials = &authority[..at];
            let host = &authority[at + 1..];
            credentials.split_once(':').map_or_else(
                || format!("<redacted>@{host}"),
                |(user, _password)| format!("{user}:<redacted>@{host}"),
            )
        },
    );

    let remainder = &value[authority_end..];
    let (before_fragment, fragment) = remainder
        .split_once('#')
        .map_or((remainder, None), |(before, fragment)| {
            (before, Some(fragment))
        });
    let (path, query) = before_fragment
        .split_once('?')
        .map_or((before_fragment, None), |(path, query)| (path, Some(query)));

    let mut redacted = String::with_capacity(value.len());
    redacted.push_str(&value[..authority_start]);
    redacted.push_str(&redacted_authority);
    redacted.push_str(path);
    if let Some(query) = query {
        redacted.push('?');
        redacted.push_str(
            &query
                .split('&')
                .map(|part| {
                    part.split_once('=').map_or_else(
                        || part.to_owned(),
                        |(key, _value)| {
                            if is_sensitive_name(key) {
                                format!("{key}=<redacted>")
                            } else {
                                part.to_owned()
                            }
                        },
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    if let Some(fragment) = fragment {
        redacted.push('#');
        redacted.push_str(&redact_url_fragment(fragment));
    }

    redacted
}

#[must_use]
fn redact_url_fragment(fragment: &str) -> String {
    if fragment.is_empty() {
        return String::new();
    }

    if fragment.contains('=') {
        return fragment
            .split('&')
            .map(|part| {
                part.split_once('=').map_or_else(
                    || {
                        if is_sensitive_fragment_marker(part) {
                            "<redacted>".to_owned()
                        } else {
                            part.to_owned()
                        }
                    },
                    |(key, _value)| {
                        if is_sensitive_name(key) {
                            format!("{key}=<redacted>")
                        } else {
                            part.to_owned()
                        }
                    },
                )
            })
            .collect::<Vec<_>>()
            .join("&");
    }

    if is_sensitive_fragment_marker(fragment) {
        "<redacted-fragment>".to_owned()
    } else {
        fragment.to_owned()
    }
}

#[must_use]
fn is_sensitive_fragment_marker(value: &str) -> bool {
    value
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|part| !part.is_empty())
        .any(is_sensitive_name)
}

#[cfg(test)]
mod tests {
    use super::redact_command_line;
    use std::ffi::OsString;

    #[test]
    fn redacts_common_secret_argument_shapes() {
        let cases = [
            (
                vec![
                    "node",
                    "server.js",
                    "--token=top-secret",
                    "--password",
                    "also-secret",
                ],
                "node server.js --token=<redacted> --password <redacted>",
            ),
            (
                vec![
                    "node",
                    "--api-token",
                    "top-secret",
                    "--dsn",
                    "postgres://user:pass@host/db",
                ],
                "node --api-token <redacted> --dsn <redacted>",
            ),
            (
                vec!["node", "DATABASE_URL=postgres://user:pass@host/db"],
                "node DATABASE_URL=<redacted>",
            ),
            (
                vec![
                    "node",
                    "https://user:pass@example.test/app?access_token=secret&ok=1",
                ],
                "node https://user:<redacted>@example.test/app?access_token=<redacted>&ok=1",
            ),
        ];

        for (arguments, expected) in cases {
            let arguments = arguments
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert_eq!(redact_command_line(arguments), Some(expected.to_owned()));
        }
    }

    #[test]
    fn redacts_authorization_headers_in_common_argument_layouts() {
        let cases = [
            vec!["curl", "-H", "Authorization: Bearer top-secret"],
            vec!["curl", "-H", "Authorization:", "Bearer", "top-secret"],
            vec!["curl", "--authorization", "Bearer", "top-secret"],
        ];

        for arguments in cases {
            let command = redact_command_line(arguments.into_iter().map(OsString::from));
            let value = command.expect("the command has visible arguments");
            assert!(!value.contains("top-secret"));
            assert!(value.contains("<redacted"));
        }
    }

    #[test]
    fn redacts_sensitive_headers_after_generic_header_flags() {
        let cases = [
            vec!["curl", "-H", "X-API-Key: top-secret"],
            vec!["curl", "--header", "X-Internal-Secret: top-secret"],
            vec!["curl", "--header=X-Password: top-secret"],
            vec!["curl", "-H", "Cookie: session=top-secret"],
        ];

        for arguments in cases {
            let command = redact_command_line(arguments.into_iter().map(OsString::from));
            let value = command.expect("the command has visible arguments");
            assert!(!value.contains("top-secret"));
            assert!(value.contains("<redacted-header>"));
        }
    }

    #[test]
    fn preserves_safe_headers_but_fails_closed_for_malformed_header_values() {
        assert_eq!(
            redact_command_line(
                ["curl", "-H", "Accept: application/json"]
                    .into_iter()
                    .map(OsString::from),
            ),
            Some("curl -H Accept: application/json".to_owned())
        );
        let malformed = redact_command_line(
            ["curl", "--header", "header-file.txt"]
                .into_iter()
                .map(OsString::from),
        )
        .expect("the command has visible arguments");
        assert!(!malformed.contains("header-file.txt"));
        assert!(malformed.contains("<redacted-header>"));
    }

    #[test]
    fn redacts_credential_shaped_url_fragments() {
        let command = redact_command_line(
            [
                "node",
                "https://example.test/callback?state=ok#access_token=top-secret&view=home",
            ]
            .into_iter()
            .map(OsString::from),
        )
        .expect("the command has visible arguments");

        assert!(!command.contains("top-secret"));
        assert!(command.contains("#access_token=<redacted>&view=home"));

        let opaque = redact_command_line(
            ["node", "https://example.test/callback#token/top-secret"]
                .into_iter()
                .map(OsString::from),
        )
        .expect("the command has visible arguments");
        assert!(!opaque.contains("top-secret"));
        assert!(opaque.contains("#<redacted-fragment>"));
    }

    #[test]
    fn redacts_urls_after_option_and_environment_assignments() {
        let cases = [
            (
                vec!["node", "https://user:password@example.test/"],
                "https://user:<redacted>@example.test/",
            ),
            (
                vec!["node", "https://example.test/?access_token=query-secret"],
                "https://example.test/?access_token=<redacted>",
            ),
            (
                vec![
                    "node",
                    "https://example.test/#refresh_token=fragment-secret",
                ],
                "https://example.test/#refresh_token=<redacted>",
            ),
            (
                vec!["node", "--callback=https://user:password@example.test/"],
                "--callback=https://user:<redacted>@example.test/",
            ),
            (
                vec![
                    "node",
                    "SERVICE_URL=https://example.test/?access_token=query-secret",
                ],
                "SERVICE_URL=https://example.test/?access_token=<redacted>",
            ),
            (
                vec![
                    "node",
                    "--redirect=https://example.test/#refresh_token=fragment-secret",
                ],
                "--redirect=https://example.test/#refresh_token=<redacted>",
            ),
        ];

        for (arguments, expected_url) in cases {
            let command = redact_command_line(arguments.into_iter().map(OsString::from))
                .expect("the command has visible arguments");
            assert_eq!(command, format!("node {expected_url}"));
            assert!(!command.contains("password"));
            assert!(!command.contains("query-secret"));
            assert!(!command.contains("fragment-secret"));
        }
    }

    #[test]
    fn keeps_non_secret_arguments_and_handles_empty_input() {
        assert_eq!(redact_command_line(Vec::<OsString>::new()), None);
        assert_eq!(
            redact_command_line([
                OsString::from("python"),
                OsString::from("-m"),
                OsString::from("http.server")
            ]),
            Some("python -m http.server".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn omits_non_unicode_arguments_instead_of_guessing() {
        use std::os::unix::ffi::OsStringExt;

        let command =
            redact_command_line([OsString::from("node"), OsString::from_vec(vec![b'k', 0xff])]);

        assert_eq!(command, None);
    }
}
