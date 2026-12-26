"""Compact equivalent selector guidance without removing catalog semantics.

One registration-time pass keeps these agent-facing invariants on the advertised surface:

* Every ``host`` parameter names both accepted console forms, the short
  ``reportedState.hostname/name`` and the long ``data[].id``, in a single crisp line.
  The selector deliberately adds no common words such as product names or
  "case-insensitive": a term on every tool erases its weight in ``search_tools`` ranking
  ("case" would stop finding Protect cases).
* Generic ``site``, ``confirm``, and offset-``limit`` parameter descriptions are compacted
  to canonical one-line guidance while preserving tool-specific semantics and paging rules.
* Redundant ``Required arguments:`` lines (already encoded in JSON Schema ``required``)
  and repeated dry-run preview envelope boilerplate (stated once in ``server.INSTRUCTIONS``)
  are trimmed while preserving ``status: "dry_run"`` and tool-specific wrapper fields.
* Tool-surface notes (:func:`surface_notes`): the ``_proxy`` suffix and a one-line
  disambiguation for each overlapping filtering family are stated once here instead of in
  hundreds of docstrings.
* Final description prose is also the callable docstring prose, with its ``Args:``
  section preserved. Paragraphs about parameter identifiers start complete sentences.
"""

from __future__ import annotations

import inspect
import re
from typing import Any

_ORIGINAL_HOST = (
    "Console name or id: the short name from list_hosts (data[].reportedState.hostname or "
    'reportedState.name, case-insensitive, e.g. "my-console") or the long data[].id '
    "(MAC:numericId composite). One console serves both Network and Protect."
)
HOST_DESCRIPTION = "Console name/MAC/id (list_hosts reportedState.hostname/name or data[].id)."
HOST_SELECTOR = "{console} name/MAC/id (list_hosts reportedState.hostname/name or data[].id)."
SITE_DESCRIPTION = "Site name or id from list_local_sites."
CONFIRM_DESCRIPTION = "Accepted and ignored (compatibility)."
LIMIT_ONE_PAGE = (
    "Max records (pages of {max_page}); with offset, one explicit page. "
    "Omit both to drain all. Example: `25`."
)
LIMIT_GATHERED = (
    "Max records (pages of {max_page}). With offset, limit is gathered across pages of at "
    "most {max_page} starting at offset. Example: `25`."
)

# Generic console-selector phrasings (with or without explicit reportedState.hostname prose).
_GENERIC_HOST = re.compile(
    r"(?:Required )?(?P<protect>Protect )?console (?:name or (?:composite )?id|selector)"
    r"(?: from list_hosts| \(list_hosts\))?"
    r"(?:[,;] (?P<lead>e\.g\.|for example) (?P<example>(?P<quote>[\"'])[^\"']*(?P=quote)))?"
    r"[.;]\s*(?P<rest>.*)",
    re.IGNORECASE | re.DOTALL,
)
_VERBOSE_HOST = re.compile(
    r"(?P<opt>Optional\.?\s+)?"
    r"(?P<protect>Protect )?Console "
    r"(?:"
    r"name or (?:composite )?id: the short name from list_hosts "
    r"\(data\[\]\.reportedState\.hostname or reportedState\.name, case-insensitive, "
    r'e\.g\. "my-console"\) or the long data\[\]\.id \(MAC:numericId composite\)\.'
    r"(?: One console serves both Network and Protect\.)?"
    r"|"
    r"name or id from list_hosts \(reportedState\.hostname or name,"
    r"(?: case-insensitive,)? or the long data\[\]\.id\)"
    r'(?:; for example "my-console"|\. Example: "my-console")\.'
    r"|"
    r'reportedState\.hostname or data\[\]\.id from list_hosts, for example "my-console"; '
    r"names match reportedState\.hostname/name case-insensitively\."
    r"|"
    r"short name from list_hosts \(reportedState\.hostname/name, case-insensitive\) or "
    r"data\[\]\.id \(MAC:numericId\); serves Network and Protect\."
    r"|"
    r'name or composite id from list_hosts; for example "my-console" from '
    r"reportedState\.hostname or its data\[\]\.id\. Names are case-insensitive\."
    r")"
    r"\s*(?P<rest>.*)",
    re.IGNORECASE | re.DOTALL,
)
_GENERIC_SITE = re.compile(
    r"(?:"
    r"Network site name or (?:UUID|id|slug); resolved server-side\. "
    r'Get it from list_local_sites \(name or id\)\. Names like "Default" work\.'
    r"|"
    r"(?:Required )?Network site name(?:,? (?:id or slug|or (?:UUID|id)))?"
    r"(?: from list_local_sites)?"
    r"(?:[,;] (?:e\.g\.|for example) [\"']?[Dd]efault[\"']?)?\."
    r")",
    re.DOTALL,
)
_GENERIC_CONFIRM = re.compile(
    r"(?:Accepted and ignored|Ignored)[.;,\s].*",
    re.DOTALL,
)
_LIMIT_ONE_PAGE_RE = re.compile(
    r"Without offset, the (?:record count|number of newest requests) (?:gathered|to gather) "
    r"(?:from the start )?in pages of at most (?P<max>\d+); .*?"
    r"With offset, limit is sent unchanged as one page\. .*?"
    r"Example: `25`\.",
    re.DOTALL,
)
_LIMIT_GATHERED_RE = re.compile(
    r"Without offset, the record count gathered from the start in pages of at most (?P<max>\d+); "
    r".*?With offset, limit is gathered across pages of at most (?P=max) starting at offset\. "
    r"Omit offset and limit to drain all\. Example: `25`\.",
    re.DOTALL,
)

# Standalone redundant "Required arguments: ..." lines (without conditional clauses).
_REDUNDANT_REQUIRED_PARA = re.compile(
    r"(?:^|\n\n)Required\s+arguments:\s*"
    r"[a-z0-9_]+(?:,\s*[a-z0-9_]+)*"
    r"(?:\s*\(see\s+(?:each\s+parameter's\s+description|"
    r"parameter\s+descriptions\s+for\s+identifiers)\))?"
    r"\.(?=\n\n|\Z)",
    re.IGNORECASE,
)
_REDUNDANT_REQUIRED_INLINE = re.compile(
    r"Required\s+arguments:\s*"
    r"[a-z0-9_]+(?:,\s*[a-z0-9_]+)*"
    r"(?:\s*\(see\s+(?:each\s+parameter's\s+description|"
    r"parameter\s+descriptions\s+for\s+identifiers)\))?"
    r"\."
)

DELETE_PREFIXES = ("delete_", "bulk_delete_", "remove_", "revoke_", "unadopt_")
#: The one success wording of every tool that returns ``tools._results.deletion_result``
#: (tests/test_deletion_result_descriptions.py derives that set from the code).
DELETION_RESULT = "Returns {deleted, message, response} (response verbatim)."

#: Appended to every ``*_proxy`` tool: the suffix names the route, not a different feature.
PROXY_NOTE = "_proxy suffix: calls the Network Integration API through the connector proxy."
#: Kept as a constant for compatibility; now stated once in ``server.INSTRUCTIONS``.
DRY_RUN_SETTING = "Set UNIFI_WRITE_POLICY=dry-run."
#: The advertised description limit (tests/test_alpha06_review_findings.py and others).
MAX_DESCRIPTION = 2048
PREVIEW_SHAPE_REPEAT = (
    "The dry-run preview contains method, path, params (query parameters), and body."
)
_PREVIEW_BODY_PARAMS_REPEAT = "Dry-run response previews include body and params."

#: Tools whose explicit nested dry-run brace claims are verified level-by-level by
#: tests/test_dry_run_sentence_shapes.py.
_PINNED_DRY_RUN_SHAPES = frozenset(
    {
        "create_carrier_subscriber",
        "update_carrier_subscriber",
        "attach_carrier_subscriber_host",
        "detach_carrier_subscriber_host",
        "assign_carrier_subscriber_plan",
        "suspend_carrier_subscriber",
        "resume_carrier_subscriber",
        "update_mobility_device_wireless",
        "remove_client_fixed_ip",
        "delete_wireguard_users",
        "wake_client",
        "forget_client",
        "extend_guest",
        "set_client_fixed_ip",
        "execute_port_action",
        "upgrade_device",
        "update_device_tag",
        "forget_device",
        "update_device_radio",
        "update_switch_port_overrides",
        "create_firewall_policy",
        "set_firewall_policy_ordering",
        "create_acl_rule",
        "update_acl_rule",
        "set_acl_rule_ordering",
        "update_innerspace_plan",
        "create_site_to_site_tunnel",
        "update_static_dns_record",
        "query_teleport_invitations",
        "create_vpn_client",
    }
)

_DRY_RUN_PREVIEW_SHORT = 'Under dry-run policy: status: "dry_run" dry-run preview.'
_DRY_RUN_DELETE_SHORT = (
    'Under dry-run policy: {status: "dry_run", deleted: false, message, response}.'
)
_DRY_RUN_CONSEQUENCE_SHORT = (
    'Under dry-run policy: status: "dry_run" dry-run preview (+_consequence).'
)
_DRY_RUN_BEFORE_SHORT = (
    'Under dry-run policy: {status: "dry_run", before, response}; no read-after.'
)


# Verbose dry-run preview envelope sentences that never start with "Returns" (preserving
# test_result_shape_claims.py). Ordered from most specific to most general.
_DRY_RUN_REWRITES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"Honours\s+UNIFI_WRITE_POLICY=deny\s+and\s+family:protect=deny,\s+and\s+returns\s+a\s+"
            r"dry-run\s+preview\s+"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}"
            r"\s+\(nothing\s+sent\)\s+when\s+dry-run\s+policy\s+is\s+set\.",
            re.DOTALL,
        ),
        "Honours UNIFI_WRITE_POLICY=deny and family:protect=deny; "
        'dry-run policy: status: "dry_run" dry-run preview.',
    ),
    (
        re.compile(
            r'Under\s+dry-run\s+policy\s+nothing\s+is\s+sent;\s+returns\s+\{status:\s*"dry_run",\s+'
            r"dryRun:\s*true,\s+sent:\s*false,\s+message,\s+preview:\s*\{[^}]+\},\s+_consequence\}\.",
            re.DOTALL,
        ),
        _DRY_RUN_CONSEQUENCE_SHORT,
    ),
    (
        re.compile(
            r'Under\s+dry-run\s+policy\s+nothing\s+is\s+sent:\s+\{status:\s*"dry_run",\s+before,\s+'
            r"response\s+\(the\s+preview\s+\{[^}]+\}\)\};\s+no\s+read-after\.",
            re.DOTALL,
        ),
        _DRY_RUN_BEFORE_SHORT,
    ),
    (
        re.compile(
            r"(?:Under|With)\s+dry-run\s+policy,?\s+"
            r"(?:nothing\s+is\s+(?:sent|deleted|revoked)(?:\s+and\s+the\s+tool)?[:;,]?\s+"
            r"(?:returns\s+)?|sends\s+nothing\s+and\s+returns\s+|the\s+tool\s+returns\s+|returns\s+)"
            r'\{status:\s*"dry_run",\s+deleted:\s*false,\s+message,\s+response'
            r"(?:\s+\(the\s+(?:dry-run\s+)?preview[^()]*(?:\([^()]*\)[^()]*)?\))?\}"
            r"(?:,?\s+(?:where\s+response\s+is\s+(?:the\s+dry-run\s+preview\s+)?"
            r'(?:\{status(?:\s*:\s*"dry_run")?,\s*dryRun(?::\s*true)?,'
            r"(?:\s*sent:\s*false,)?\s*message,\s*preview:\s*\{[^}]+\}\}"
            r"|\([^)]+\))|and\s+sends\s+no\s+write))?"
            r"(?:;\s+nothing\s+is\s+sent)?\.",
            re.DOTALL,
        ),
        _DRY_RUN_DELETE_SHORT,
    ),
    (
        re.compile(
            r"Under\s+dry-run\s+policy\s+sends\s+no\s+mutation\s+and\s+returns\s+"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}"
            r";\s+no\s+read-back\s+or\s+verification\.",
            re.DOTALL,
        ),
        'Under dry-run policy: status: "dry_run" dry-run preview; no read-back or verification.',
    ),
    (
        re.compile(
            r"Under\s+dry-run\s+policy\s+no\s+write\s+is\s+sent;\s+the\s+dry-run\s+preview\s+carries\s+"
            r'status:\s*"dry_run",\s+dryRun,\s+sent,\s+message\s+and\s+preview\s+'
            r"\(method,\s+path,\s+params,\s+body\)\.",
            re.DOTALL,
        ),
        _DRY_RUN_PREVIEW_SHORT,
    ),
    (
        re.compile(
            r"Under\s+dry-run\s+policy\s+nothing\s+is\s+sent\s+and\s+the\s+tool\s+returns\s+a\s+"
            r'dry-run\s+preview:\s+status\s+"dry_run",\s+dryRun,(?:\s+sent:\s*false,)?\s+message\s+'
            r"and\s+preview\s+\(method,\s+path,\s+params,\s+body\)\.",
            re.DOTALL,
        ),
        _DRY_RUN_PREVIEW_SHORT,
    ),
    (
        re.compile(
            r"(?:Under|With)\s+dry-run\s+policy,?\s+"
            r"(?:nothing\s+is\s+sent(?:\s+and\s+the\s+tool|[:;])?\s+|sends\s+no\s+mutation\s+and\s+)?"
            r"(?:(?:the\s+result\s+is\s+)?(?:the\s+bare\s+)?(?:dry-run\s+preview\s+)?|"
            r"returns\s+(?:a\s+|the\s+)?(?:dry-run\s+preview\s+)?)"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}"
            r"(?:\s+and\s+sends\s+nothing|\s+in\s+place\s+of\s+the\s+upstream\s+body)?\.",
            re.DOTALL,
        ),
        _DRY_RUN_PREVIEW_SHORT,
    ),
    (
        re.compile(
            r"(?:Dry-run\s+\(dry-run\s+policy\)|dry-run\s+policy)\s+returns\s+a\s+dry-run\s+preview\s+"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}"
            r"(?:;\s+nothing\s+is\s+sent)?\.",
            re.DOTALL,
        ),
        _DRY_RUN_PREVIEW_SHORT,
    ),
    (
        re.compile(
            r"Dry-run\s+preview:\s+"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}\.",
            re.DOTALL,
        ),
        _DRY_RUN_PREVIEW_SHORT,
    ),
    (
        re.compile(
            r'Under\s+dry-run\s+policy\s+no\s+upstream\s+write\s+is\s+sent:\s+status\s+is\s+"dry_run"\s+'
            r"and\s+body\s+contains\s+the\s+exact\s+dry-run\s+preview\s+"
            r'\{status:\s*"dry_run",\s*dryRun(?::\s*true)?,\s*sent:\s*false,'
            r"\s*message,\s*preview:\s*\{[^}]+\}\}\.",
            re.DOTALL,
        ),
        'Under dry-run policy: status: "dry_run" with dry-run preview in body.',
    ),
    (
        re.compile(
            r'Under\s+dry-run\s+policy\s+no\s+write\s+is\s+sent;\s+status:\s*"dry_run",\s+'
            r"body:\s*\{dryRun,\s+sent,\s+message,\s+preview:\s*\{[^}]+\}\}\.",
            re.DOTALL,
        ),
        'Under dry-run policy: status: "dry_run" with dry-run preview in body.',
    ),
)

#: One line per overlapping filtering family, keyed by the resource noun in the tool name.
FAMILY_NOTES: dict[str, str] = {
    "firewall_polic": (
        "Filter family: zone-to-zone allow/block rules; not ACL rules, traffic rules or "
        "content filters."
    ),
    "acl_rule": (
        "Filter family: L3/MAC access lists between networks or in a VLAN; zone-to-zone "
        "rules are firewall policies."
    ),
    "traffic_rule": (
        "Filter family: QoS, application and IP-group traffic matching; not firewall "
        "policies or content filters."
    ),
    "content_filter": (
        "Filter family: category-based web-filtering profiles; not firewall policies or "
        "traffic rules."
    ),
}
_FAMILY_TOOL = re.compile(
    r"(?:list|get|create|update|patch|delete|batch_delete)_"
    r"(?P<key>firewall_polic|acl_rule|traffic_rule|content_filter)(?!_categor|y_order|ies_order)"
)


def surface_notes(name: str, description: str, *, read_only: bool = False) -> str:
    """``description`` plus the shared tool-surface notes its tool ``name`` earns."""
    del read_only
    original = description
    notes: list[str] = []
    if name.endswith("_proxy") and PROXY_NOTE not in description:
        notes.append(PROXY_NOTE)
    match = _FAMILY_TOOL.match(name)
    if match and FAMILY_NOTES[match.group("key")] not in description:
        notes.append(FAMILY_NOTES[match.group("key")])
    if not notes and description == original:
        return description
    result = f"{description.rstrip()}\n\n{' '.join(notes)}" if notes else description
    if len(result) > MAX_DESCRIPTION:
        result = result.replace(f"\n{PREVIEW_SHAPE_REPEAT}", "")
    return result


def _is_delete_family(name: str) -> bool:
    """Whether ``name`` has the common canonical deletion-result contract."""
    return name.startswith(DELETE_PREFIXES) and name != "unadopt_protect_device"


def _host_description(text: str) -> str | None:
    """The shared host text for a standard or generic host hint, or ``None`` to keep it."""
    flat = " ".join(text.split())
    if flat == _ORIGINAL_HOST:
        return HOST_DESCRIPTION
    if flat == HOST_DESCRIPTION:
        return None
    verbose = _VERBOSE_HOST.fullmatch(flat)
    if verbose is not None:
        prefix = "Optional. " if verbose.group("opt") else ""
        selector = HOST_SELECTOR.format(
            console="Protect console" if verbose.group("protect") else "Console"
        )
        rest = verbose.group("rest").strip()
        base = f"{prefix}{selector}"
        return f"{base} {rest[:1].upper()}{rest[1:]}" if rest else base
    if "reportedState.hostname" in flat:
        return None
    match = _GENERIC_HOST.fullmatch(flat)
    if match is None:
        return None
    selector = HOST_SELECTOR.format(
        console="Protect console" if match.group("protect") else "Console"
    )
    rest = match.group("rest").strip()
    return f"{selector} {rest[:1].upper()}{rest[1:]}" if rest else selector


def _site_description(text: str) -> str | None:
    """The shared site text for a generic Network site hint, or ``None`` to keep it."""
    flat = " ".join(text.split())
    if flat == SITE_DESCRIPTION:
        return None
    if _GENERIC_SITE.fullmatch(flat) is not None:
        return SITE_DESCRIPTION
    return None


def _confirm_description(text: str) -> str | None:
    """The shared confirm text for compatibility-only confirm hints, or ``None``."""
    flat = " ".join(text.split())
    if flat == CONFIRM_DESCRIPTION:
        return None
    if _GENERIC_CONFIRM.fullmatch(flat) is not None:
        return CONFIRM_DESCRIPTION
    return None


def _limit_description(text: str) -> str | None:
    """Compact repeated offset-pagination limit walls while keeping page-size semantics."""
    flat = " ".join(text.split())
    gathered = _LIMIT_GATHERED_RE.fullmatch(flat)
    if gathered is not None:
        return LIMIT_GATHERED.format(max_page=gathered.group("max"))
    one_page = _LIMIT_ONE_PAGE_RE.fullmatch(flat)
    if one_page is not None:
        return LIMIT_ONE_PAGE.format(max_page=one_page.group("max"))
    return None


def _clean_whitespace(text: str) -> str:
    """Drop trailing horizontal spaces per line and collapse 3+ blank lines without regexes."""
    out = "\n".join(line.rstrip(" \t") for line in text.splitlines())
    while "\n\n\n" in out:
        out = out.replace("\n\n\n", "\n\n")
    return out.strip()


def _strip_phrase(text: str, phrase: str) -> str:
    """Remove ``phrase`` along with any immediately preceding whitespace without regexes."""
    while True:
        idx = text.find(phrase)
        if idx < 0:
            return text
        start = idx
        while start > 0 and text[start - 1].isspace():
            start -= 1
        text = text[:start] + text[idx + len(phrase) :]


def _strip_required_arguments(description: str) -> str:
    """Drop standalone ``Required arguments: ...`` lines already encoded in JSON Schema."""
    if "Required arguments:" not in description:
        return description
    cleaned = _REDUNDANT_REQUIRED_PARA.sub("", description)
    if "Required arguments:" in cleaned:
        while True:
            match = _REDUNDANT_REQUIRED_INLINE.search(cleaned)
            if match is None:
                break
            start = match.start()
            while start > 0 and cleaned[start - 1].isspace():
                start -= 1
            cleaned = cleaned[:start] + cleaned[match.end() :]
    return _clean_whitespace(cleaned)


def _compact_dry_run(name: str, description: str) -> str:
    """Trim repeated dry-run preview envelope prose while preserving status contracts."""
    if "dry-run" not in description.lower() and "dry_run" not in description.lower():
        return description
    text = _strip_phrase(description, DRY_RUN_SETTING)
    text = _strip_phrase(text, PREVIEW_SHAPE_REPEAT)
    text = _strip_phrase(text, _PREVIEW_BODY_PARAMS_REPEAT)
    if name not in _PINNED_DRY_RUN_SHAPES:
        for pattern, replacement in _DRY_RUN_REWRITES:
            text = pattern.sub(replacement, text)
    if text.count(_DRY_RUN_PREVIEW_SHORT) > 1:
        first = text.index(_DRY_RUN_PREVIEW_SHORT) + len(_DRY_RUN_PREVIEW_SHORT)
        text = text[:first] + text[first:].replace(_DRY_RUN_PREVIEW_SHORT, "")
    if _DRY_RUN_DELETE_SHORT in text and _DRY_RUN_PREVIEW_SHORT in text:
        text = text.replace(_DRY_RUN_PREVIEW_SHORT, "")
    return _clean_whitespace(text)


def install_compact_selector_descriptions(mcp: Any) -> int:
    """Finalize shared selector and description prose; return the change count."""
    changed = 0
    from .local_components import tool_components

    for component in tool_components(mcp):
        parameters = getattr(component, "parameters", None)
        if not isinstance(parameters, dict):
            continue
        props = parameters.get("properties", {})
        for param_name, normalizer in (
            ("host", _host_description),
            ("site", _site_description),
            ("confirm", _confirm_description),
            ("limit", _limit_description),
        ):
            spec = props.get(param_name)
            if isinstance(spec, dict) and isinstance(spec.get("description"), str):
                replacement = normalizer(spec["description"])
                if replacement is not None and replacement != spec["description"]:
                    spec["description"] = replacement
                    changed += 1
        name = str(getattr(component, "name", ""))
        description = getattr(component, "description", None) or ""
        # A paragraph about a parameter starts a sentence, retaining its identifier.
        paragraphs = re.split(r"(\n\s*\n)", description)
        for index in range(0, len(paragraphs), 2):
            first = paragraphs[index].split(maxsplit=1)
            if first and first[0] in props and first[0][:1].islower():
                paragraphs[index] = "The " + paragraphs[index]
        description = "".join(paragraphs)
        description = _strip_required_arguments(description)
        description = _compact_dry_run(name, description)
        if _is_delete_family(name) and DELETION_RESULT not in " ".join(description.split()):
            description = (
                f"{description.rstrip()}\n\n{DELETION_RESULT}" if description else DELETION_RESULT
            )
        annotations = getattr(component, "annotations", None)
        description = surface_notes(
            name,
            description,
            read_only=getattr(annotations, "read_only_hint", None) is True,
        )
        if description != (getattr(component, "description", None) or ""):
            component.description = description
            changed += 1
        fn = getattr(component, "fn", None)
        if fn is not None:
            fn = inspect.unwrap(fn)
            doc = inspect.getdoc(fn) or ""
            prose, marker, args = doc.partition("\n\nArgs:\n")
            # FastMCP already parsed Args into the schema; preserve that section
            # while publishing the same final prose on both documentation surfaces.
            if description != prose.strip():
                fn.__doc__ = f"{description}{marker}{args}"
    return changed
