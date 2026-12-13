"""Installed policy descriptors and bounded lexical predicates for detection 1.0."""

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256

from .contract import Document, deterministic_bytes, require
from .identity import Observation
from .normal_parsers import FIELD_TYPES, PROJECTED_FIELDS

ENGINE = "linvest.detection.1.1"
REGISTRY = "linvest.rules.1.0"
# Lexical evidence indicators. No filesystem access uses these values.
TEMP_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/")
Predicate = Callable[[Observation, int], tuple[bool | None, tuple[str, ...]]]


def _temporary(value: str) -> bool:
    # Reject ambiguous lexical traversal, quoting, expansion and escapes.
    return (
        value.startswith(TEMP_ROOTS)
        and not any(part in ("", ".", "..") for part in value.split("/")[1:])
        and not any(c in value for c in "\\\"'`$%")
    )


def _command(value: str) -> bool:
    # One narrow literal leading token, independent of the remaining arguments.
    token = value.strip(" \t").replace("\t", " ").partition(" ")[0]
    return _temporary(token) and re.fullmatch(r"[/A-Za-z0-9_.+-]+", token) is not None


def uid_zero(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    return row.component("uid").value == 0 and row.scalar("name") != "root", (
        "uid",
        "name",
    )


def temp_exe(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    path = row.scalar("target") or ""
    return _temporary(path.removesuffix(" (deleted)")), ("target",)


def deleted_exe(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    matched = (row.scalar("target") or "").endswith(" (deleted)")
    return matched, ("target", "deleted_marker") if matched else ("target",)


def tcp_port(row: Observation, port: int) -> tuple[bool | None, tuple[str, ...]]:
    state = row.scalar("state")
    if state == "unknown":
        return None, ("state",)
    if state != "listen":
        return False, ("state",)
    return row.component("local_port").value == port, ("state", "local_port")


def cron_command(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    if row.scalar("environment_name") is not None:
        return False, ("environment_name",)
    return _command(row.scalar("command") or ""), ("command",)


def unit_command(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    if row.scalar("section") is not None:
        return False, ("section",)
    if not (row.scalar("directive") or "").startswith("Exec"):
        return False, ("directive",)
    value = row.scalar("value")
    return _command(value or ""), ("directive", "value")


def sudo_all(row: Observation, port: int) -> tuple[bool | None, tuple[str, ...]]:
    category = row.scalar("declaration")
    if category in ("unresolved", "continued"):
        return None, ("declaration",)
    if category != "rule":
        return False, ("declaration",)
    keys = ("declaration", "users", "hosts", "command")
    modifiers = row.scalar("modifiers")
    if modifiers is None:
        return False, keys
    return (
        re.fullmatch(r"NOPASSWD[ \t]*:", modifiers) is not None
        and row.scalar("command") == "ALL",
        (*keys, "modifiers"),
    )


def ssh_empty(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    if (row.scalar("directive") or "").lower() != "permitemptypasswords":
        return False, ("directive",)
    return (row.scalar("value") or "").lower() == "yes", ("directive", "value")


def key_mode(row: Observation, port: int) -> tuple[bool, tuple[str, ...]]:
    mode = row.component("sampled_mode").value
    return isinstance(mode, int) and bool(mode & 0o022), ("sampled_mode",)


def ssh_root_event(row: Observation, port: int) -> tuple[bool | None, tuple[str, ...]]:
    event = row.scalar("event")
    if event == "unrecognized":
        return None, ("program", "event")
    if event != "authentication_acceptance":
        return False, ("program", "event")
    return (
        row.scalar("program") in ("sshd", "sshd-session", "sshd-auth")
        and row.scalar("user") == "root",
        ("program", "event", "user"),
    )


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    description: str
    scope: str
    observations: tuple[str, ...]
    fields: tuple[str, ...]
    severity: str
    rationale: str
    alternative: str
    verification: str
    additional_evidence: str
    limitation: str
    version: str = "1.0"
    category: str = "security_indicator"
    input: str = "observation"
    context_axes: tuple[str, ...] = ()
    relationships: tuple[str, ...] = ()
    parameter: str | None = None
    contradiction_kinds: tuple[str, ...] = ()

    def descriptor(self) -> Document:
        body = {
            **{
                key: list(value) if isinstance(value, tuple) else value
                for key, value in asdict(self).items()
            },
            "subject": {
                "observation": "exact_normalized_row",
                "contradiction": "exact_correlation_contradiction",
                "relationship": "exact_factored_correlation_candidate",
            }[self.input],
            "coverage_policy": "bounded_positive_complete_negative.1.0",
            "partial_positive": True,
            "identity_requirement": "capture_local_subject_only",
            "namespace_requirement": "no_cross_view_attribution",
            "clock_requirement": "no_temporal_join",
            "contradiction_policy": "retain_relevant_sample_disagreement",
            "parameter_definition": (
                {"type": "integer", "minimum": 1, "maximum": 65535, "default": 31337}
                if self.parameter
                else None
            ),
        }
        return {
            **body,
            "descriptor_sha256": sha256(deterministic_bytes(body)).hexdigest(),
        }


RULES = (
    Rule(
        "account.additional_uid_zero",
        "Additional UID-zero declaration",
        "An acquired passwd row declares numeric UID zero under a name other than root.",
        "accounts",
        ("account.declaration",),
        ("uid", "name"),
        "medium",
        "A local UID-zero mapping warrants review for privileged identity exposure.",
        "An administrator may have deliberately created a secondary account.",
        "Verify the exact name and UID bytes against the rest of the captured passwd source.",
        "Review approved account baselines and the applicable NSS configuration.",
        "The declaration provides no effective NSS identity or evidence of privilege use.",
        context_axes=("effective_resolution",),
    ),
    Rule(
        "account.conflicting_declarations",
        "Conflicting local name declarations",
        "Two declarations in the same acquired source disagree on a numeric ID for the same name bytes.",
        "accounts",
        (),
        (),
        "low",
        "Incompatible local mappings can complicate identity resolution and investigation.",
        "An incomplete account migration or a manual edit can produce the conflict.",
        "Resolve both contrasting value extents and compare the associated name bytes.",
        "Review approved account inventory and source change history.",
        "Shared numeric IDs across different names are outside this predicate. Effective NSS is unresolved.",
        input="contradiction",
        contradiction_kinds=("declaration_conflict",),
    ),
    Rule(
        "process.temporary_executable",
        "Executable link in a temporary location",
        "An acquired executable-link target names a lexical child of /tmp, /var/tmp or /dev/shm.",
        "visible",
        ("process.executable_link",),
        ("target",),
        "low",
        "Execution from temporary locations can warrant provenance review and is also common in development.",
        "A build, installer or test can execute a legitimate temporary file.",
        "Verify the link bytes and sample selector. Compare the other bracket sample if present.",
        "Seek package, build or deployment provenance for the observed path.",
        "The sampled link gives no path resolution, file ownership, writeability, or process continuity.",
        context_axes=("identity_resolution", "namespace"),
    ),
    Rule(
        "process.deleted_executable",
        "Executable link with deletion marker",
        "An acquired executable-link target ends with the exact space-(deleted) marker.",
        "visible",
        ("process.executable_link",),
        ("target", "deleted_marker"),
        "low",
        "An unlinked executable can complicate provenance and preservation.",
        "An in-place package update or a temporary build can leave this marker.",
        "Verify the final marker bytes and compare both captured executable-link samples when available.",
        "Review package updates and other authorized changes around acquisition.",
        "The spelling can also occur in a filename. The sample does not establish when or why unlinking occurred.",
        context_axes=("identity_resolution", "namespace"),
    ),
    Rule(
        "network.review_tcp_port",
        "TCP listening row on selected review port",
        "An acquired TCP table row reports listen state and a local port equal to the effective review port.",
        "tcp",
        ("socket.tcp4", "socket.tcp6"),
        ("state", "local_port"),
        "low",
        "The operator-selected port is a triage indicator for service inventory review.",
        "A legitimate service or test fixture may use the selected port.",
        "Verify the sample address family, state and port in its table namespace.",
        "Consult approved service inventories and separately establish reachability and ownership if required.",
        "A sampled table row provides no reachability or process ownership.",
        context_axes=("namespace",),
        parameter="tcp_review_port",
    ),
    Rule(
        "network.shared_inode_candidate",
        "Descriptor and socket table inode candidate",
        "A verified descriptor endpoint set and a sampled table endpoint set share one nonzero inode token.",
        "visible",
        (),
        (),
        "informational",
        "The complete candidate set identifies a lead and documents the limits on attribution.",
        "Inode reuse, sampling races or overlapping namespace values can explain the association.",
        "Inspect both endpoint sets, namespace evidence, identity assessments and the missing worker-view binding.",
        "Seek independently established numbering, namespace and temporal bindings for any stronger claim.",
        "The factored Cartesian product preserves candidates. Ownership and continuity are unresolved.",
        category="evidence_quality",
        input="relationship",
        relationships=("descriptor_socket_table",),
    ),
    Rule(
        "cron.temporary_command",
        "Cron declaration names a temporary command",
        "An acquired cron or anacron command begins with a literal absolute token under /tmp, /var/tmp or /dev/shm.",
        "cron",
        ("cron.declaration",),
        ("environment_name", "command"),
        "medium",
        "A scheduler declaration naming temporary storage warrants review for replaceable executable targets.",
        "A maintenance or installation job can use a short-lived artifact intentionally.",
        "Verify the command token, complete acquired declaration and associated source location.",
        "Review scheduler state, approved configuration and provenance independently.",
        "This predicate does not evaluate shell syntax, file permissions, schedule validity or activity.",
    ),
    Rule(
        "systemd.temporary_exec",
        "Systemd Exec directive names a temporary path",
        "An acquired supported Exec directive value begins with a literal absolute token under /tmp, /var/tmp or /dev/shm.",
        "units",
        ("systemd.declaration",),
        ("section", "directive", "value"),
        "medium",
        "A service command declared in temporary storage can introduce replaceable execution paths.",
        "A test unit or an approved bootstrap service can reference a temporary file.",
        "Verify the token and captured section. Inspect acquired drop-ins and overrides.",
        "Review merged unit state, approved deployment history and target filesystem permissions.",
        "Unit activation, directive merging, specifier expansion and actual execution remain unresolved.",
        context_axes=("effective_resolution",),
    ),
    Rule(
        "sudo.nopasswd_all",
        "Literal NOPASSWD ALL declaration",
        "A supported sudo rule has a modifier consisting solely of NOPASSWD followed by a colon, and a command field of ALL.",
        "privilege",
        ("sudo.declaration",),
        ("declaration", "users", "hosts", "command", "modifiers"),
        "medium",
        "A broad password-bypass declaration warrants review of its actual applicability.",
        "A restricted automation account can be intentionally configured this way.",
        "Verify the users, hosts, modifiers and command in the acquired declaration and review its ordering.",
        "Review aliases, run-as restrictions, include resolution and the approved access policy.",
        "Effective passwordless authorization and root access remain unresolved.",
        context_axes=("effective_resolution",),
    ),
    Rule(
        "ssh.empty_password_declaration",
        "SSH PermitEmptyPasswords yes declaration",
        "An acquired SSH directive spells PermitEmptyPasswords yes, ignoring ASCII case.",
        "ssh",
        ("ssh.declaration",),
        ("directive", "value"),
        "medium",
        "Allowing empty passwords in applicable SSH policy could expose eligible accounts.",
        "The directive can occur in an overridden or inapplicable Match block.",
        "Verify the line, acquired Match context and source ordering.",
        "Review applicable host, user and address conditions, includes and authentication policy.",
        "Effective SSH policy and the existence of usable empty-password accounts remain unresolved.",
        context_axes=("effective_resolution",),
        relationships=("ssh_conditional_context",),
    ),
    Rule(
        "ssh.authorized_keys_writable",
        "Authorized-keys metadata has group or other write bits",
        "The acquired authorized-keys mode has at least one bit in octal mask 022.",
        "ssh",
        ("ssh.authorized_keys_stat",),
        ("sampled_mode",),
        "medium",
        "Group or other write bits warrant review of who can change the sampled authorization file.",
        "Group-managed administration or a non-effective file can explain the mode.",
        "Verify the sampled mode and its backing metadata in the selected file frame.",
        "Review ownership, directory permissions, ACLs, and effective SSH configuration independently.",
        "The metadata establishes no key material, effective authorization or actual access.",
        context_axes=("effective_resolution",),
    ),
    Rule(
        "authentication.ssh_root_acceptance",
        "Authentication source reports accepted SSH for root",
        "A supported authentication-file record reports SSH acceptance for the exact username root.",
        "auth-files",
        ("authentication.file",),
        ("program", "event", "user"),
        "low",
        "Reported root access warrants comparison with expected administrative activity.",
        "Authorized maintenance or a test account in a controlled environment can explain the record.",
        "Verify the event, account spelling, reported peer and timestamp as captured.",
        "Seek independent session records, remote access policy and clock context.",
        "This is a source-reported event. No live PID, effective account or cross-source clock is inferred.",
        context_axes=("clock", "identity_resolution"),
    ),
    Rule(
        "evidence.process_inconsistency",
        "Incompatible process or worker PID samples",
        "The admitted correlation reports an identity conflict or acquisition inconsistency with two positive endpoints.",
        "visible",
        (),
        (),
        "informational",
        "The disagreement constrains identity attribution and may warrant separate acquisition.",
        "Sampling races, changing process context or a different view can explain the disagreement.",
        "Resolve both comparison extents and examine the selected directory and worker contexts.",
        "Seek independent process and view evidence for attribution.",
        "The inconsistency alone establishes no PID reuse or intentional tampering.",
        category="evidence_quality",
        input="contradiction",
        contradiction_kinds=("identity_conflict", "acquisition_inconsistency"),
    ),
)

PREDICATES: dict[str, Predicate] = {
    "account.additional_uid_zero": uid_zero,
    "process.temporary_executable": temp_exe,
    "process.deleted_executable": deleted_exe,
    "network.review_tcp_port": tcp_port,
    "cron.temporary_command": cron_command,
    "systemd.temporary_exec": unit_command,
    "sudo.nopasswd_all": sudo_all,
    "ssh.empty_password_declaration": ssh_empty,
    "ssh.authorized_keys_writable": key_mode,
    "authentication.ssh_root_acceptance": ssh_root_event,
}

SCOPES = frozenset(
    ("accounts", "visible", "tcp", "cron", "units", "privilege", "ssh", "auth-files")
)
RELATIONSHIPS = frozenset(("descriptor_socket_table", "ssh_conditional_context"))
CONTRADICTIONS = frozenset(
    ("declaration_conflict", "identity_conflict", "acquisition_inconsistency")
)
CONTEXT = frozenset(
    ("clock", "identity_resolution", "namespace", "effective_resolution")
)


def installed_registry(rules: tuple[Rule, ...] = RULES) -> list[Document]:
    require(type(rules) is tuple and 0 < len(rules) <= 32, "detection.registry")
    identifiers = set()
    for rule in rules:
        require(
            type(rule) is Rule and rule.rule_id not in identifiers, "detection.registry"
        )
        require(
            re.fullmatch(r"[a-z][a-z_]*\.[a-z][a-z_0-9]*", rule.rule_id) is not None
            and re.fullmatch(r"[1-9][0-9]*\.(?:0|[1-9][0-9]*)", rule.version)
            is not None
            and rule.scope in SCOPES
            and set(rule.relationships) <= RELATIONSHIPS
            and set(rule.contradiction_kinds) <= CONTRADICTIONS
            and set(rule.context_axes) <= CONTEXT
            and rule.severity in ("informational", "low", "medium")
            and rule.category in ("security_indicator", "evidence_quality")
            and rule.parameter
            == (
                "tcp_review_port" if rule.rule_id == "network.review_tcp_port" else None
            ),
            "detection.registry",
        )
        if rule.input == "observation":
            require(
                rule.rule_id in PREDICATES
                and bool(rule.observations)
                and not rule.contradiction_kinds
                and all(
                    kind in FIELD_TYPES.keys() | PROJECTED_FIELDS.keys()
                    and set(rule.fields)
                    <= (
                        FIELD_TYPES.get(kind, {}).keys()
                        | PROJECTED_FIELDS.get(kind, {}).keys()
                    )
                    for kind in rule.observations
                ),
                "detection.registry_dependency",
            )
        else:
            require(
                not rule.fields
                and not rule.observations
                and rule.rule_id not in PREDICATES
                and (
                    rule.input == "relationship"
                    and rule.relationships == ("descriptor_socket_table",)
                    or rule.input == "contradiction"
                    and bool(rule.contradiction_kinds)
                ),
                "detection.registry_dependency",
            )
        identifiers.add(rule.rule_id)
    return [rule.descriptor() for rule in rules]
