"""pySigma processing pipeline: the Sigma Linux taxonomy -> VYREX agent telemetry (item 49).

With it, unmodified SigmaHQ rules (rules/sigmahq/, pinned release) run against our telemetry, so detection is measured with rules VYREX did not write. Three Linux log sources map onto
what the endpoint agent collects (audit_event is the kernel audit source, DECISIONS D-073):

    process_creation   -> kind:process_event                   Image, CommandLine, ParentImage, ...
    file_event         -> kind:fim_event|audit_event, created or modified     TargetFilename
    network_connection -> kind:network_flow|audit_event        DestinationIp/Port, Initiated
    service: auditd    -> rewritten by sigma_auditd.py, then compiled like a VYREX rule

Only audit_event says which program wrote a file or opened a connection, so a file or network
rule that names the program (Image) runs on audit_event alone: on the other kind its exceptions
could not be checked and it would fire on all of them.

A rule that needs anything else fails to compile with a reason and is reported as unsupported:
another log source (syslog), or a field the agent does not collect. It is
never silently turned into a condition that cannot match.
Rules with `product: vyrex` are VYREX's own and already use telemetry field names.
"""
from __future__ import annotations

from dataclasses import dataclass

from sigma.processing.conditions import (ExcludeFieldCondition, IncludeFieldCondition,
                                         LogsourceCondition, RuleProcessingCondition)
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (AddConditionTransformation,
                                              DetectionItemFailureTransformation,
                                              FieldMappingTransformation,
                                              ReplaceStringTransformation,
                                              RuleFailureTransformation)


PROCESS = {"Image": "payload.exe", "CommandLine": "payload.cmdline",
           "ParentImage": "payload.parent_exe", "ParentCommandLine": "payload.parent_cmdline",
           "CurrentDirectory": "payload.cwd", "User": "payload.user",
           "ProcessId": "payload.pid", "ParentProcessId": "payload.ppid"}
_ACTOR = {"Image": "payload.exe", "CommandLine": "payload.cmdline", "User": "payload.user",
          "ProcessId": "payload.pid"}
FILE = {"TargetFilename": "payload.path", **_ACTOR}
NETWORK = {**_ACTOR, "DestinationIp": "payload.remote_ip", "DestinationPort": "payload.remote_port",
           "SourceIp": "payload.local_ip", "SourcePort": "payload.local_port",
           "Initiated": "payload.direction"}

# category -> (field mapping, conditions every query gets, finding domain, subject field)
CATEGORIES = {
    "process_creation": (PROCESS, {"kind": "process_event"}, "endpoint", "payload.cmdline"),
    "file_event": (FILE, {"kind": ["fim_event", "audit_event"], "payload.change": ["created", "modified"]},
                   "endpoint", "payload.path"),
    "network_connection": (NETWORK, {"kind": ["network_flow", "audit_event"], "payload.direction": ["inbound", "outbound"]},
                           "network", "payload.remote_ip"),
}

@dataclass
class _NamesActor(RuleProcessingCondition):
    """The rule names the program behind a file or network event."""

    def match(self, rule) -> bool:
        return bool(_fields(rule.to_dict().get("detection") or {}) & set(_ACTOR))


def _fields(detection: dict) -> set[str]:
    out: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                out.add(str(k).split("|", 1)[0])
                walk(v)
        elif isinstance(node, list):
            for x in node:
                walk(x)

    for name, sel in detection.items():
        if name not in ("condition", "timeframe"):
            walk(sel)
    return out


def pipeline() -> ProcessingPipeline:
    # pySigma binds each condition object to one processing item, so build fresh ones each time.
    def only(cat: str) -> list:
        return [LogsourceCondition(product="linux", category=cat)]

    supported = [LogsourceCondition(product="linux", category=c) for c in CATEGORIES]
    items = [ProcessingItem(
        identifier="vyrex_unsupported_logsource",
        transformation=RuleFailureTransformation(
            "log source not collected by the VYREX agent (supported: linux process_creation, "
            "file_event, network_connection; product vyrex)"),
        rule_conditions=supported + [LogsourceCondition(product="vyrex")],
        rule_condition_linking=any, rule_condition_negation=True)]
    for cat, (mapping, conds, _domain, _subject) in CATEGORIES.items():
        if cat != "process_creation":
            # Must come before the mapping's own kind condition is compiled in: see the docstring.
            items += [ProcessingItem(
                identifier=f"vyrex_{cat}_actor", transformation=AddConditionTransformation({"kind": "audit_event"}),
                rule_conditions=[LogsourceCondition(product="linux", category=cat), _NamesActor()])]
        items += [
            ProcessingItem(identifier=f"vyrex_{cat}_fields",
                           transformation=FieldMappingTransformation(mapping), rule_conditions=only(cat)),
            ProcessingItem(identifier=f"vyrex_{cat}_unsupported_field",
                           transformation=DetectionItemFailureTransformation(
                               f"field not collected by the VYREX agent for {cat}"),
                           rule_conditions=only(cat),
                           field_name_conditions=[ExcludeFieldCondition(
                               fields=[*mapping.values(), "kind"])]),
            ProcessingItem(identifier=f"vyrex_{cat}_kind",
                           transformation=AddConditionTransformation(conds), rule_conditions=only(cat)),
        ]
    # Sigma's Initiated: 'true' is an outbound connection in network_flow.
    for value, direction in (("true", "outbound"), ("false", "inbound")):
        items.append(ProcessingItem(
            identifier=f"vyrex_initiated_{value}",
            transformation=ReplaceStringTransformation(f"^{value}$", direction),
            rule_conditions=only("network_connection"),
            field_name_conditions=[IncludeFieldCondition(fields=["payload.direction"])]))
    return ProcessingPipeline(name="VYREX agent telemetry", priority=20, items=items)


def category_of(meta: dict) -> str:
    ls = meta.get("logsource") or {}
    return ls.get("category") or ""


def domain_and_subject(meta: dict) -> tuple[str, str]:
    """Finding domain and the telemetry field one finding is kept per (command line, path, peer)."""
    cat = category_of(meta)
    if cat in CATEGORIES:
        _m, _c, domain, subject = CATEGORIES[cat]
    elif cat == "file_change":  # VYREX's own file-integrity rules
        domain, subject = "endpoint", "payload.path"
    else:
        domain, subject = "endpoint", "payload.cmdline"
    domain = meta.get("x_domain") or domain
    subject = meta.get("x_subject") or subject
    return domain, subject


def unsupported_fields(meta: dict) -> list[str]:
    """Sigma fields in a linux rule's detection that the agent does not collect (for reports)."""
    cat = category_of(meta)
    if (meta.get("logsource") or {}).get("product") != "linux" or cat not in CATEGORIES:
        return []
    mapping = CATEGORIES[cat][0]
    return sorted(f for f in _fields(meta.get("detection") or {}) if f not in mapping)
