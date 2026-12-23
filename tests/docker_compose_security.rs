use std::fs;
use std::path::Path;

#[test]
fn postgres_port_is_bound_to_localhost_by_default() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.yml");
    assert!(
        compose.contains(r#""127.0.0.1:${POSTGRES_HOST_PORT:-5433}:5432""#),
        "postgres port mapping must default to localhost binding on port 5433 (issue #588 §4c)"
    );
}

/// The host-side port of every core service is interpolated so two
/// bootroot instances can share a host (issue #731), and `infra install`'s
/// preflight resolves the same `(variable, default)` pairs rather than
/// parsing the YAML. Drift between the two silently reintroduces the
/// collision the preflight is meant to diagnose.
const INTERPOLATED_PORT_MAPPINGS: [&str; 3] = [
    r#""127.0.0.1:${OPENBAO_HOST_PORT:-8200}:8200""#,
    r#""127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000""#,
    r#""127.0.0.1:${HTTP01_ADMIN_HOST_PORT:-8080}:8080""#,
];

#[test]
fn core_service_host_ports_are_interpolated_with_todays_defaults() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.yml");
    for mapping in INTERPOLATED_PORT_MAPPINGS {
        assert!(
            compose.contains(mapping),
            "docker-compose.yml must publish {mapping} verbatim (issue #731)"
        );
    }
}

#[test]
fn deploy_core_service_host_ports_are_interpolated_with_todays_defaults() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    for mapping in INTERPOLATED_PORT_MAPPINGS {
        assert!(
            compose.contains(mapping),
            "docker-compose.deploy.yml must publish {mapping} verbatim (issue #731)"
        );
    }
}

const METRICS_PORT: &str = "9102";

fn line_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The value of `services.<service>.<key>`, classified by the YAML form
/// it is written in. A guard that judges entries has to know when it is
/// looking at all of them: a form it cannot enumerate is not an empty
/// section.
#[derive(Debug, PartialEq)]
enum SectionValue<'a> {
    /// A block sequence — one entry per line nested under the key.
    Block(Vec<&'a str>),
    /// A flow sequence written on the key's own line: `ports: ["9102"]`.
    Flow(Vec<&'a str>),
    /// Anything else on the key's own line: an alias (`ports: *shared`),
    /// a flow mapping, a scalar. The entries live elsewhere in the
    /// document, or nowhere this reader can follow.
    Unreadable(&'a str),
}

impl<'a> SectionValue<'a> {
    /// Returns the section's entries, or `None` when the form does not
    /// carry them.
    fn entries(&self) -> Option<&[&'a str]> {
        match self {
            SectionValue::Block(entries) | SectionValue::Flow(entries) => Some(entries),
            SectionValue::Unreadable(_) => None,
        }
    }
}

/// An anchor declared on a block value (`ports: &stepca_ports`) leaves
/// the entries where they were, on the lines below.
fn is_bare_anchor(rest: &str) -> bool {
    rest.strip_prefix('&')
        .is_some_and(|name| !name.is_empty() && !name.contains(char::is_whitespace))
}

/// Returns the value of `services.<service>.<key>`, or `None` when the
/// service declares no such key. Compose is read structurally rather
/// than by substring so a mapping can be judged by the section it sits
/// in: the same `- "9102"` entry is the wanted exposure under `expose:`
/// and a host publication under `ports:`.
fn service_key_value<'a>(compose: &'a str, service: &str, key: &str) -> Option<SectionValue<'a>> {
    let significant = |line: &&str| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    };
    let mut lines = compose.lines().filter(significant).peekable();
    let mut in_services = false;
    let mut in_service = false;
    while let Some(line) = lines.next() {
        let indent = line_indent(line);
        let trimmed = line.trim();
        match indent {
            0 => {
                in_services = trimmed == "services:";
                in_service = false;
            }
            2 => in_service = in_services && trimmed == format!("{service}:"),
            4 if in_service => {
                let Some(rest) = trimmed
                    .strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(str::trim)
                else {
                    continue;
                };
                if !rest.is_empty() && !is_bare_anchor(rest) {
                    let flow = rest
                        .strip_prefix('[')
                        .and_then(|inner| inner.strip_suffix(']'));
                    return Some(flow.map_or(SectionValue::Unreadable(rest), |inner| {
                        SectionValue::Flow(
                            inner
                                .split(',')
                                .map(str::trim)
                                .filter(|entry| !entry.is_empty())
                                .collect(),
                        )
                    }));
                }
                let mut block = Vec::new();
                while let Some(entry) = lines.peek() {
                    if line_indent(entry) <= 4 {
                        break;
                    }
                    block.push(entry.trim());
                    lines.next();
                }
                return Some(SectionValue::Block(block));
            }
            _ => {}
        }
    }
    None
}

/// Strips the block sequence's `- ` and the quoting either form may
/// carry, leaving the entry's text.
fn entry_text(entry: &str) -> &str {
    entry
        .strip_prefix("- ")
        .unwrap_or(entry)
        .trim()
        .trim_matches(['"', '\''])
}

/// step-ca's Prometheus metrics listener (issue #864). Without an `OpenBao`
/// bind, `bootroot init` writes `metricsAddress: ":9102"` into `ca.json`,
/// which starts an unauthenticated, plaintext endpoint whose only boundary
/// is the Compose network; with one, step-ca listens on loopback inside its
/// container instead. The port is `expose`d — so Prometheus can reach
/// `step-ca:9102` when it listens there — and must never appear under
/// `ports:`, which would put internal telemetry on the host's network.
///
/// Every `ports:` syntax that names the port is rejected by looking for
/// it anywhere in the section: the short `- "9102:9102"` and
/// `- "127.0.0.1:9102:9102"`, the short `- "9102"` that Compose
/// publishes to an ephemeral host port on every interface, the long
/// `- target: 9102` mapping, and the flow `ports: ["9102"]`. A `ports:`
/// whose entries this reader cannot enumerate — an alias, a scalar — is
/// rejected outright rather than read as an absent section, because a
/// guard that cannot see the entries cannot clear them.
fn assert_metrics_port_exposed_never_published(compose: &str, file_name: &str) {
    let exposed = service_key_value(compose, "step-ca", "expose")
        .unwrap_or_else(|| panic!("{file_name} must declare expose: on step-ca"));
    let exposed = exposed.entries().unwrap_or_else(|| {
        panic!(
            "{file_name} writes step-ca's expose: in a form this guard cannot read: {exposed:?}. \
             Write it as a list, or teach the reader the form."
        )
    });
    assert!(
        exposed
            .iter()
            .copied()
            .map(entry_text)
            .any(|entry| entry == METRICS_PORT),
        "{file_name} must expose {METRICS_PORT} on step-ca so Prometheus can scrape it, found: {exposed:?}"
    );
    let Some(published) = service_key_value(compose, "step-ca", "ports") else {
        return;
    };
    let entries = published.entries().unwrap_or_else(|| {
        panic!(
            "{file_name} writes step-ca's ports: in a form this guard cannot read: {published:?}. \
             Write it as a list, or teach the reader the form — an unreadable ports: cannot be \
             cleared of {METRICS_PORT}."
        )
    });
    for entry in entries {
        assert!(
            !entry.contains(METRICS_PORT),
            "{file_name} must not publish step-ca's metrics port to the host, \
             found under step-ca ports: {entry}"
        );
    }
}

/// The guard above judges a mapping by the section it sits in, so a
/// reader that silently found the wrong section — or none — would let
/// every publication pass. Pin it against a document that puts the port
/// under a neighbouring service's `ports:` and under step-ca's `expose:`.
const SECTION_FIXTURE: &str = concat!(
    "services:\n",
    "  openbao:\n",
    "    ports:\n",
    "      # a neighbour publishing 9102 says nothing about step-ca\n",
    "      - \"127.0.0.1:9102:9102\"\n",
    "\n",
    "  step-ca:\n",
    "    ports:\n",
    "      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
    "    expose:\n",
    "      - \"9102\"\n",
    "    volumes:\n",
    "      - ./secrets:/home/step\n",
    "volumes:\n",
    "  openbao-data:\n",
);

#[test]
fn service_key_value_reads_the_named_section_only() {
    assert_eq!(
        service_key_value(SECTION_FIXTURE, "step-ca", "ports"),
        Some(SectionValue::Block(vec![
            "- \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\""
        ]))
    );
    assert_eq!(
        service_key_value(SECTION_FIXTURE, "step-ca", "expose"),
        Some(SectionValue::Block(vec!["- \"9102\""]))
    );
    assert_eq!(
        service_key_value(SECTION_FIXTURE, "step-ca", "healthcheck"),
        None
    );
    assert_metrics_port_exposed_never_published(SECTION_FIXTURE, "fixture");
}

/// A key whose value shares its line is a different YAML form, not a
/// missing key: the flow sequence carries its entries there, and an
/// alias carries them somewhere this reader does not follow. An anchor
/// alone still leaves a block underneath.
#[test]
fn service_key_value_classifies_the_forms_that_share_the_keys_line() {
    let flow = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "    ports: [\"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\", \"9102\"]\n",
    );
    assert_eq!(
        service_key_value(&flow, "step-ca", "ports"),
        Some(SectionValue::Flow(vec![
            "\"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"",
            "\"9102\""
        ]))
    );

    let aliased = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "    ports: *shared_ports\n",
    );
    assert_eq!(
        service_key_value(&aliased, "step-ca", "ports"),
        Some(SectionValue::Unreadable("*shared_ports"))
    );

    let anchored = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127",
        "    ports: &shared_ports\n      - \"127",
    );
    assert_eq!(
        service_key_value(&anchored, "step-ca", "ports"),
        Some(SectionValue::Block(vec![
            "- \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\""
        ]))
    );
}

/// Compose publishes a bare `- "9102"` under `ports:` to an ephemeral
/// host port on every interface — the same entry the exposure needs.
#[test]
#[should_panic(expected = "must not publish step-ca's metrics port")]
fn short_form_publication_of_the_metrics_port_is_rejected() {
    let published = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "    ports:\n      - \"9102\"\n",
    );
    assert_metrics_port_exposed_never_published(&published, "fixture");
}

/// The long syntax names the container port under `target:`, so nothing
/// in the entry looks like a `host:container` mapping.
#[test]
#[should_panic(expected = "must not publish step-ca's metrics port")]
fn long_form_publication_of_the_metrics_port_is_rejected() {
    let published = SECTION_FIXTURE.replace(
        "      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "      - target: 9102\n        published: \"19102\"\n",
    );
    assert_metrics_port_exposed_never_published(&published, "fixture");
}

/// The flow sequence is the same publication written on the key's own
/// line; the section reader has to carry its entries out, not report the
/// key missing.
#[test]
#[should_panic(expected = "must not publish step-ca's metrics port")]
fn flow_sequence_publication_of_the_metrics_port_is_rejected() {
    let published = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "    ports: [\"9102\"]\n",
    );
    assert_metrics_port_exposed_never_published(&published, "fixture");
}

/// An alias puts the entries in an anchor elsewhere in the document. The
/// guard cannot tell whether they name the metrics port, so it fails
/// rather than clearing a section it never read.
#[test]
#[should_panic(expected = "ports: in a form this guard cannot read")]
fn aliased_ports_are_rejected() {
    let published = SECTION_FIXTURE.replace(
        "    ports:\n      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
        "    ports: *shared_ports\n",
    );
    assert_metrics_port_exposed_never_published(&published, "fixture");
}

#[test]
fn stepca_metrics_port_is_exposed_but_never_published() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.yml");
    assert_metrics_port_exposed_never_published(&compose, "docker-compose.yml");
}

#[test]
fn deploy_stepca_metrics_port_is_exposed_but_never_published() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    assert_metrics_port_exposed_never_published(&compose, "docker-compose.deploy.yml");
}

/// The ports of `OpenBao`'s cluster listeners, of the API listener and of
/// the metrics listener. They accept classical key exchange and TLS 1.2 and
/// cannot be configured or turned off (`AGENTS.md`, "TLS key exchange
/// settings"), so nothing outside the container may reach them.
const OPENBAO_CLUSTER_PORTS: [u16; 2] = [8201, 9102];
const OPENBAO_API_PORT: u16 = 8200;

/// Returns the container ports a `ports:` line publishes, as an inclusive
/// range: `target` of the long syntax, the last field of the short one.
/// Returns `Ok(None)` for a long-syntax line that names no container port,
/// and the entry itself when it cannot be read.
fn published_container_ports(entry: &str) -> Result<Option<(u16, u16)>, &str> {
    let text = entry_text(entry);
    let container = if let Some((key, value)) = text.split_once(": ") {
        match key {
            "target" => value.trim(),
            "published" | "host_ip" | "protocol" | "app_protocol" | "mode" | "name" => {
                return Ok(None);
            }
            _ => return Err(entry),
        }
    } else {
        text.rsplit(':').next().unwrap_or(text)
    };
    let container = container
        .split_once('/')
        .map_or(container, |(ports, _)| ports)
        .trim_matches(['"', '\'']);
    let (first, last) = container.split_once('-').unwrap_or((container, container));
    match (first.parse(), last.parse()) {
        (Ok(first), Ok(last)) => Ok(Some((first, last))),
        _ => Err(entry),
    }
}

/// Container ports are compared, not the text: an install may well publish
/// the API on host port 8201, and a range publishes ports it does not
/// spell. An entry or a `ports:` this reader cannot follow is rejected.
fn assert_openbao_cluster_ports_never_published(compose: &str, file_name: &str) {
    let published = service_key_value(compose, "openbao", "ports")
        .unwrap_or_else(|| panic!("{file_name} must declare ports: on openbao"));
    let entries = published.entries().unwrap_or_else(|| {
        panic!(
            "{file_name} writes openbao's ports: in a form this guard cannot read: {published:?}"
        )
    });
    let ranges: Vec<(u16, u16)> = entries
        .iter()
        .filter_map(|entry| {
            published_container_ports(entry).unwrap_or_else(|entry| {
                panic!("{file_name} has an openbao ports: entry this guard cannot read: {entry}")
            })
        })
        .collect();
    let container_port_reachable = |port| {
        ranges
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&port))
    };
    assert!(
        container_port_reachable(OPENBAO_API_PORT),
        "{file_name} must publish openbao's API port, found: {entries:?}"
    );
    for port in OPENBAO_CLUSTER_PORTS {
        assert!(
            !container_port_reachable(port),
            "{file_name} must not publish openbao's cluster port {port}, found: {entries:?}"
        );
    }
}

#[test]
fn openbao_cluster_ports_are_never_published() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file_name in ["docker-compose.yml", "docker-compose.deploy.yml"] {
        let compose = fs::read_to_string(root.join(file_name)).expect("read compose file");
        assert_openbao_cluster_ports_never_published(&compose, file_name);
    }
}

/// An `openbao` service publishing its API and `extra`, beside a step-ca
/// whose own `9102` is no concern of this guard.
fn openbao_ports_fixture(extra: &str) -> String {
    format!(
        "services:\n  openbao:\n    ports:\n      \
         - \"127.0.0.1:${{OPENBAO_HOST_PORT:-8200}}:8200\"\n{extra}  \
         step-ca:\n    ports:\n      - \"9102:9102\"\n    expose:\n      - \"9102\"\n"
    )
}

#[test]
fn cluster_port_guard_accepts_other_ports_and_other_services() {
    for extra in [
        "",
        "      - \"127.0.0.1:8201:8200\"\n",
        "      - \"9101\"\n",
        "      - target: 9101\n        published: \"9102\"\n        protocol: tcp\n",
    ] {
        assert_openbao_cluster_ports_never_published(&openbao_ports_fixture(extra), "fixture");
    }
}

/// Every syntax that publishes a cluster port is refused, and so is an
/// entry whose container port cannot be read.
#[test]
fn cluster_port_guard_rejects_every_publishing_syntax() {
    for (extra, reason) in [
        ("      - \"8201\"\n", "cluster port 8201"),
        ("      - 9102\n", "cluster port 9102"),
        ("      - \"8201:8201\"\n", "cluster port 8201"),
        (
            "      - \"127.0.0.1:19102:9102/tcp\"\n",
            "cluster port 9102",
        ),
        ("      - \"8200-8201:8200-8201\"\n", "cluster port 8201"),
        (
            "      - target: 9102\n        published: \"19102\"\n",
            "cluster port 9102",
        ),
        (
            "      - published: \"18201\"\n        target: \"8201\"\n",
            "cluster port 8201",
        ),
        ("      - \"8300:${PORT:-8201}\"\n", "cannot read"),
        ("      - {target: 8201}\n", "cannot read"),
    ] {
        let compose = openbao_ports_fixture(extra);
        let panic = std::panic::catch_unwind(|| {
            assert_openbao_cluster_ports_never_published(&compose, "fixture");
        })
        .expect_err(extra);
        let message = panic.downcast_ref::<String>().expect("panic message");
        assert!(message.contains(reason), "{extra:?}: {message}");
    }
}

/// The production stack of `docker-compose.deploy.yml`: the services
/// whose output the host journal collects.
const DEPLOY_PRODUCTION_SERVICES: [&str; 4] = ["openbao", "postgres", "step-ca", "bootroot-http01"];

/// Every production service of the deploy compose logs through Docker's
/// journald driver with Docker's defaults, so `mode` stays `blocking` and
/// the driver sets `CONTAINER_NAME` itself. The `local` driver's bounds
/// belong to `docker-compose.yml` and are named nowhere here.
#[test]
fn deploy_production_services_log_through_journald() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    for service in DEPLOY_PRODUCTION_SERVICES {
        assert_eq!(
            service_key_value(&compose, service, "logging"),
            Some(SectionValue::Block(vec!["driver: journald"])),
            "docker-compose.deploy.yml must log {service} through journald and nothing else"
        );
    }
    assert!(
        !compose.contains("OPENBAO_LOG_MAX_"),
        "docker-compose.deploy.yml must not name the local driver's bounds"
    );
}

const RESPONDER_SERVICE: &str = "bootroot-http01";
const STEPCA_PROXY_ENTRY: &str = "HTTP_PROXY=http://bootroot-http01:80";

/// step-ca fetches every HTTP-01 validation through the responder, used
/// as an HTTP proxy, which is what lets a challenge validate for a name
/// that resolves nowhere — an identity the registrar minted never gets
/// the network alias `service add` attaches. The variable is the whole
/// mechanism, so it is pinned exactly:
///
/// - on `step-ca`, as the only `environment:` entry, with the responder
///   service it names declared in the same file;
/// - upper-case `HTTP_PROXY` alone. `HTTPS_PROXY` would send step-ca's
///   TLS traffic to a host that cannot tunnel it, and `NO_PROXY` would
///   put the names it matches back on resolution;
/// - on no other service.
///
/// The last two are one check: outside comments, the entry is the only
/// line of the file that mentions a proxy in either case.
fn assert_stepca_validates_through_the_responder(compose: &str, file_name: &str) {
    let environment = service_key_value(compose, "step-ca", "environment")
        .unwrap_or_else(|| panic!("{file_name} must declare environment: on step-ca"));
    let SectionValue::Block(entries) = &environment else {
        panic!("{file_name} must write step-ca's environment: as a block list: {environment:?}");
    };
    let entries: Vec<&str> = entries.iter().copied().map(entry_text).collect();
    assert_eq!(
        entries,
        [STEPCA_PROXY_ENTRY],
        "{file_name} must set exactly {STEPCA_PROXY_ENTRY} on step-ca"
    );

    assert!(
        compose
            .lines()
            .any(|line| line_indent(line) == 2 && line.trim() == format!("{RESPONDER_SERVICE}:")),
        "{file_name} points step-ca at {RESPONDER_SERVICE} and must declare that service"
    );

    let proxy_lines: Vec<&str> = compose
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && line.to_ascii_lowercase().contains("proxy"))
        .collect();
    assert_eq!(
        proxy_lines,
        [format!("- {STEPCA_PROXY_ENTRY}")],
        "{file_name} must mention a proxy on exactly one line outside comments"
    );
}

#[test]
fn stepca_validates_http01_through_the_responder() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.yml");
    assert_stepca_validates_through_the_responder(&compose, "docker-compose.yml");
}

#[test]
fn deploy_stepca_validates_http01_through_the_responder() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    assert_stepca_validates_through_the_responder(&compose, "docker-compose.deploy.yml");
}

/// The guard has to fail for each way the variable can go wrong, not
/// only for its absence.
const PROXY_FIXTURE: &str = concat!(
    "services:\n",
    "  postgres:\n",
    "    environment:\n",
    "      - POSTGRES_USER=step\n",
    "  step-ca:\n",
    "    depends_on:\n",
    "      - postgres\n",
    "    # HTTP_PROXY in a comment is not a second proxy line\n",
    "    environment:\n",
    "      - HTTP_PROXY=http://bootroot-http01:80\n",
    "    ports:\n",
    "      - \"127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000\"\n",
    "  bootroot-http01:\n",
    "    restart: always\n",
);
const PROXY_FIXTURE_ENTRY: &str = "      - HTTP_PROXY=http://bootroot-http01:80\n";

#[test]
fn proxy_guard_accepts_the_shipped_form() {
    assert_stepca_validates_through_the_responder(PROXY_FIXTURE, "fixture");
}

#[test]
#[should_panic(expected = "must declare environment: on step-ca")]
fn proxy_guard_rejects_a_removed_variable() {
    let removed = PROXY_FIXTURE.replace(
        &format!("    environment:\n{PROXY_FIXTURE_ENTRY}    ports:"),
        "    ports:",
    );
    assert_stepca_validates_through_the_responder(&removed, "fixture");
}

#[test]
#[should_panic(expected = "must set exactly HTTP_PROXY=http://bootroot-http01:80 on step-ca")]
fn proxy_guard_rejects_a_renamed_variable() {
    let renamed = PROXY_FIXTURE.replace("- HTTP_PROXY=", "- http_proxy=");
    assert_stepca_validates_through_the_responder(&renamed, "fixture");
}

#[test]
#[should_panic(expected = "must declare environment: on step-ca")]
fn proxy_guard_rejects_the_variable_on_another_service() {
    let moved = PROXY_FIXTURE
        .replace(
            &format!("    environment:\n{PROXY_FIXTURE_ENTRY}    ports:"),
            "    ports:",
        )
        .replace(
            "      - POSTGRES_USER=step\n",
            &format!("      - POSTGRES_USER=step\n{PROXY_FIXTURE_ENTRY}"),
        );
    assert_stepca_validates_through_the_responder(&moved, "fixture");
}

#[test]
#[should_panic(expected = "must mention a proxy on exactly one line outside comments")]
fn proxy_guard_rejects_a_second_service_carrying_the_variable() {
    let copied = PROXY_FIXTURE.replace(
        "      - POSTGRES_USER=step\n",
        &format!("      - POSTGRES_USER=step\n{PROXY_FIXTURE_ENTRY}"),
    );
    assert_stepca_validates_through_the_responder(&copied, "fixture");
}

#[test]
#[should_panic(expected = "must set exactly HTTP_PROXY=http://bootroot-http01:80 on step-ca")]
fn proxy_guard_rejects_an_added_https_or_no_proxy() {
    let widened = PROXY_FIXTURE.replace(
        PROXY_FIXTURE_ENTRY,
        &format!("{PROXY_FIXTURE_ENTRY}      - NO_PROXY=.trusted.domain\n"),
    );
    assert_stepca_validates_through_the_responder(&widened, "fixture");
}

#[test]
#[should_panic(expected = "must declare that service")]
fn proxy_guard_rejects_a_file_without_the_responder() {
    let orphaned = PROXY_FIXTURE.replace("  bootroot-http01:\n    restart: always\n", "");
    assert_stepca_validates_through_the_responder(&orphaned, "fixture");
}

/// The `openbao` service runs as the uid `BOOTROOT_OPENBAO_USER` records
/// (`infra install --openbao-user`) or, unset, as the image's `openbao`
/// user. Both base compose files reach the value by interpolation, so a
/// caller that passes only the base file gets the same uid; the three keys
/// that carry it must be the same text in both.
const OPENBAO_START_AS_ROOT: &str = r#""0:0""#;
const OPENBAO_USER_ENVIRONMENT: &str = "- BOOTROOT_OPENBAO_USER=${BOOTROOT_OPENBAO_USER:-}";
const OPENBAO_ENTRYPOINT: &str = r#"["sh", "-c", "if [ -z \"$$BOOTROOT_OPENBAO_USER\" ]; then chown openbao:openbao /openbao/raft || exit 1; if [ -e /openbao/audit ]; then chown openbao:openbao /openbao/audit && chmod 700 /openbao/audit || exit 1; fi; exec docker-entrypoint.sh server; fi; case \"$$BOOTROOT_OPENBAO_USER\" in *:*:* | *[!0-9:]*) echo 'BOOTROOT_OPENBAO_USER is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; *[1-9]*:*[1-9]*) ;; *) echo 'BOOTROOT_OPENBAO_USER is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; esac; chown -R -h \"$$BOOTROOT_OPENBAO_USER\" /openbao/raft || exit 1; if [ -e /openbao/audit ]; then chown -h \"$$BOOTROOT_OPENBAO_USER\" /openbao/audit && chmod 700 /openbao/audit || exit 1; if [ -e /openbao/audit/audit.log ] || [ -L /openbao/audit/audit.log ]; then chown -h \"$$BOOTROOT_OPENBAO_USER\" /openbao/audit/audit.log || exit 1; fi; fi; exec su-exec \"$$BOOTROOT_OPENBAO_USER\" docker-entrypoint.sh server"]"#;

#[test]
fn both_compose_files_run_openbao_as_the_recorded_user() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut entrypoints = Vec::new();
    for file_name in ["docker-compose.yml", "docker-compose.deploy.yml"] {
        let compose = fs::read_to_string(root.join(file_name)).expect("read compose file");
        assert_eq!(
            service_key_value(&compose, "openbao", "user"),
            Some(SectionValue::Unreadable(OPENBAO_START_AS_ROOT)),
            "{file_name}: the entrypoint starts as root for its chowns"
        );
        assert_eq!(
            service_key_value(&compose, "openbao", "environment"),
            Some(SectionValue::Block(vec![OPENBAO_USER_ENVIRONMENT])),
            "{file_name}: the uid reaches the entrypoint as an interpolated variable"
        );
        let entrypoint_line = compose
            .lines()
            .find(|line| line.trim_start().starts_with("entrypoint: [\"sh\""))
            .and_then(|line| line.trim_start().strip_prefix("entrypoint: "))
            .expect("openbao entrypoint");
        assert_eq!(entrypoint_line, OPENBAO_ENTRYPOINT, "{file_name}");
        // The script reads the shell variable, escaped from Compose, and
        // never has the value interpolated into its text.
        assert!(!entrypoint_line.contains("${BOOTROOT_OPENBAO_USER"));
        assert!(
            entrypoint_line.contains(
                r#"exec su-exec \"$$BOOTROOT_OPENBAO_USER\" docker-entrypoint.sh server"#
            )
        );
        entrypoints.push(entrypoint_line.to_string());
    }
    assert_eq!(entrypoints.first(), entrypoints.get(1));
}

/// The `postgres` service runs as the uid `BOOTROOT_POSTGRES_USER`
/// records (`infra install --postgres-user`) or, unset, through the
/// image's own entrypoint as its `postgres` user. As for `OpenBao`, both
/// base compose files reach the value by interpolation and carry the same
/// text: the `environment` entry, the wrapper and the `command` the
/// wrapper's `entrypoint` would otherwise discard.
const POSTGRES_USER_ENVIRONMENT: &str = "- BOOTROOT_POSTGRES_USER=${BOOTROOT_POSTGRES_USER:-}";
const POSTGRES_COMMAND: &str = r#"["postgres"]"#;
const POSTGRES_ENTRYPOINT: &str = r#"["sh", "-c", "if [ -z \"$$BOOTROOT_POSTGRES_USER\" ]; then exec docker-entrypoint.sh \"$$@\"; fi; case \"$$BOOTROOT_POSTGRES_USER\" in *:*:* | *[!0-9:]*) echo 'BOOTROOT_POSTGRES_USER is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; *[1-9]*:*[1-9]*) ;; *) echo 'BOOTROOT_POSTGRES_USER is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; esac; uid=\"$${BOOTROOT_POSTGRES_USER%%:*}\"; gid=\"$${BOOTROOT_POSTGRES_USER#*:}\"; find /var/lib/postgresql '(' ! -user \"$$uid\" -o ! -group \"$$gid\" ')' -exec chown -h \"$$uid:$$gid\" {} + || exit 1; exec gosu \"$$uid:$$gid\" docker-entrypoint.sh \"$$@\"", "sh"]"#;

#[test]
fn both_compose_files_run_postgres_as_the_recorded_user() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut entrypoints = Vec::new();
    for file_name in ["docker-compose.yml", "docker-compose.deploy.yml"] {
        let compose = fs::read_to_string(root.join(file_name)).expect("read compose file");
        // No `user:`: the wrapper runs as root, as the image's entrypoint
        // does, to re-own the data volume before it drops.
        assert_eq!(
            service_key_value(&compose, "postgres", "user"),
            None,
            "{file_name}"
        );
        let Some(SectionValue::Block(environment)) =
            service_key_value(&compose, "postgres", "environment")
        else {
            panic!("{file_name}: postgres environment must be a block list");
        };
        assert_eq!(
            environment
                .iter()
                .filter(|entry| entry.contains("BOOTROOT_POSTGRES_USER"))
                .collect::<Vec<_>>(),
            vec![&POSTGRES_USER_ENVIRONMENT],
            "{file_name}: the uid reaches the wrapper as an interpolated variable"
        );
        assert_eq!(
            service_key_value(&compose, "postgres", "command"),
            Some(SectionValue::Flow(vec![r#""postgres""#])),
            "{file_name}: the entrypoint discards the image's CMD, so it is restored"
        );
        // Found by service, not as the file's first `entrypoint: ["sh"`
        // line, which is OpenBao's. The flow reader splits on `,`, which
        // the wrapper therefore must not hold.
        let Some(SectionValue::Flow(entries)) =
            service_key_value(&compose, "postgres", "entrypoint")
        else {
            panic!("{file_name}: postgres entrypoint must be a flow sequence");
        };
        let entrypoint = format!("[{}]", entries.join(", "));
        assert_eq!(entrypoint, POSTGRES_ENTRYPOINT, "{file_name}");
        assert_eq!(entries.len(), 4, "{file_name}: sh, -c, the script, $0");
        // The script reads the shell variable, escaped from Compose as
        // `$$`, and never has the value interpolated into its text.
        assert!(
            !entrypoint.replace("$${", "").contains("${"),
            "{file_name}: no Compose interpolation in the script"
        );
        // The YAML holds no `\(` or `\)`, which are not YAML escapes.
        assert!(!entrypoint.contains(r"\("), "{file_name}");
        let line = compose
            .lines()
            .find(|line| {
                line.trim_start().starts_with(
                    "entrypoint: [\"sh\", \"-c\", \"if [ -z \\\"$$BOOTROOT_POSTGRES_USER",
                )
            })
            .and_then(|line| line.trim_start().strip_prefix("entrypoint: "))
            .expect("postgres entrypoint line");
        assert_eq!(line, POSTGRES_ENTRYPOINT, "{file_name}");
        assert_eq!(
            compose
                .lines()
                .filter(|line| line.trim() == format!("command: {POSTGRES_COMMAND}"))
                .count(),
            1,
            "{file_name}"
        );
        entrypoints.push(entrypoint);
    }
    assert_eq!(entrypoints.first(), entrypoints.get(1));
}

/// Both entrypoints refuse a value that is not two non-zero decimal
/// numbers joined by one `:` before they re-own anything, so a hand-edited
/// `.env` cannot reach `chown` on a direct `docker compose up`.
#[test]
fn both_entrypoints_check_the_value_before_any_chown() {
    for (entrypoint, variable, first_chown) in [
        (OPENBAO_ENTRYPOINT, "BOOTROOT_OPENBAO_USER", "chown -R -h"),
        (POSTGRES_ENTRYPOINT, "BOOTROOT_POSTGRES_USER", "find "),
    ] {
        let check = format!(
            r#"case \"$${variable}\" in *:*:* | *[!0-9:]*) echo '{variable} is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; *[1-9]*:*[1-9]*) ;; *) echo '{variable} is not <uid>:<gid> with two non-zero decimal numbers' >&2; exit 1 ;; esac;"#
        );
        let at = entrypoint.find(&check).expect("the check");
        let empty_branch_end = entrypoint.find("; fi; ").expect("the empty-value branch");
        assert!(empty_branch_end < at, "{variable}: after the empty branch");
        assert!(
            at < entrypoint.find(first_chown).expect("the first chown"),
            "{variable}: before the first chown"
        );
        assert!(!check.contains(','), "{variable}: the check holds no comma");
    }
}

#[test]
fn postgres_volume_uses_postgresql_root_for_postgres_18() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.yml");
    assert!(
        compose.contains("- postgres-data:/var/lib/postgresql"),
        "postgres volume must mount /var/lib/postgresql for PostgreSQL 18"
    );
}

// The deploy compose (issue #704) drops build contexts but must keep the
// same secure/correct runtime config as the stock compose, so a prebuilt /
// air-gapped install is not silently less safe. Guard against drift.
#[test]
fn deploy_postgres_port_is_bound_to_localhost_by_default() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    assert!(
        compose.contains(r#""127.0.0.1:${POSTGRES_HOST_PORT:-5433}:5432""#),
        "deploy postgres port mapping must default to localhost binding on port 5433"
    );
}

#[test]
fn deploy_postgres_volume_uses_postgresql_root_for_postgres_18() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    assert!(
        compose.contains("- postgres-data:/var/lib/postgresql"),
        "deploy postgres volume must mount /var/lib/postgresql for PostgreSQL 18"
    );
}

// The deploy compose exists precisely so a prebuilt payload never rebuilds
// from source; a stray `build:` key would reintroduce the source-tree /
// network dependency the deploy path is meant to remove.
#[test]
fn deploy_compose_has_no_build_contexts() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.deploy.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.deploy.yml");
    for line in compose.lines() {
        assert!(
            !line.trim_start().starts_with("build:"),
            "deploy compose must carry no build: contexts, found: {line}"
        );
    }
}

// The test overlay (issue #746) is layered as a second `-f` over
// docker-compose.yml and adds network aliases only. A `container_name:`
// here would override the base file's `${BOOTROOT_INSTANCE:-bootroot}-*`
// interpolation with a literal, so the E2E stacks that always layer it
// would stop following the install identity — silently, because the
// derivation checks in `src/commands/init/constants.rs` read only the two
// base compose files.
#[test]
fn test_overlay_pins_no_container_name() {
    let compose_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.test.yml");
    let compose = fs::read_to_string(compose_path).expect("read docker-compose.test.yml");
    for line in compose.lines() {
        assert!(
            !line.trim_start().starts_with("container_name:"),
            "the test overlay must declare no container_name:, found: {line}"
        );
    }
}
