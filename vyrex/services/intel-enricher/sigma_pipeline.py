"""pySigma processing pipeline: the Sigma Linux taxonomy -> VYREX agent telemetry (item 49).

With it, unmodified SigmaHQ rules (rules/sigmahq/, pinned release) run against the telemetry
index, so detection is measured with rules VYREX did not write. Three Linux log sources map onto
what the endpoint agent collects:

    process_creation   -> kind:process_event (procmon)   Image, CommandLine, ParentImage, ...
    file_event         -> kind:fim_event created|modified TargetFilename
    network_connection -> kind:network_flow              DestinationIp/Port, Initiated

A rule that needs anything else fails to compile with a reason and is reported as unsupported:
another log source (auditd, syslog), or a field the agent does not collect (for example, the
process that wrote a file). It is never silently turned into a query that cannot match.
Rules with `product: vyrex` are VYREX's own and already use telemetry field names.
"""
from __future__ import annotations

from sigma.processing.conditions import (ExcludeFieldCondition, IncludeFieldCondition,
                                         LogsourceCondition)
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
FILE = {"TargetFilename": "payload.path"}
NETWORK = {"DestinationIp": "payload.remote_ip", "DestinationPort": "payload.remote_port",
           "SourceIp": "payload.local_ip", "SourcePort": "payload.local_port",
           "Initiated": "payload.direction"}

# category -> (field mapping, conditions every query gets, finding domain, subject field)
CATEGORIES = {
    "process_creation": (PROCESS, {"kind": "process_event"}, "endpoint", "payload.cmdline"),
    "file_event": (FILE, {"kind": "fim_event", "payload.change": ["created", "modified"]},
                   "endpoint", "payload.path"),
    "network_connection": (NETWORK, {"kind": "network_flow"}, "network", "payload.remote_ip"),
}

# Telemetry fields stored as exact keywords in the index (services/workers/storage.py), so
# Sigma's contains/startswith/endswith wildcards match whole values, case-sensitively.
KEYWORD_FIELDS = ("cmdline", "exe", "cwd", "name", "parent_name", "parent_exe",
                  "parent_cmdline", "user", "path", "change", "mode")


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
        items += [
            ProcessingItem(identifier=f"vyrex_{cat}_fields",
                           transformation=FieldMappingTransformation(mapping), rule_conditions=only(cat)),
            ProcessingItem(identifier=f"vyrex_{cat}_unsupported_field",
                           transformation=DetectionItemFailureTransformation(
                               f"field not collected by the VYREX agent for {cat}"),
                           rule_conditions=only(cat),
                           field_name_conditions=[ExcludeFieldCondition(
                               fields=list(mapping.values()))]),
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
    out: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                out.add(str(k).split("|", 1)[0])
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(node, list):
            for x in node:
                if isinstance(x, dict):
                    walk(x)

    for name, sel in (meta.get("detection") or {}).items():
        if name not in ("condition", "timeframe"):
            walk(sel)
    return sorted(f for f in out if f not in mapping)
