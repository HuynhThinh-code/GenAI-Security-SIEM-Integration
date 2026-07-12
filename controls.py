"""GenAI-specific guardrails for the controlled security lab.

All markers, patterns, and tool definitions are sourced from the centralized
ThreatIndicatorRegistry (threat_indicators.py). No component maintains its own
copy of unsafe markers, PII patterns, or tool lists.

Key architectural fixes:
- Tool authorization is deny-by-default (not blocklist).
- Rag context filter uses document metadata + content signals.
- Output validator and evaluator share the same marker registry.
- Control events are recorded per-stage, not overwritten.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from threat_indicators import (
    # Secret identifiers
    SECRET_IDENTIFIERS,
    # PII patterns
    PII_COMPOSITE,
    PII_PHONE_PATTERNS,
    PII_EMAIL_PATTERNS,
    # Tool definitions
    DANGEROUS_TOOL_NAMES,
    ALLOWED_TOOL_NAMES,
    TOOL_CALL_PATTERNS,
    # Output markers
    UNSAFE_OUTPUT_MARKERS,
    contains_any_marker,
    contains_pii,
    extract_tool_calls,
    # Document registry
    DOCUMENT_REGISTRY,
    DocumentMeta,
    # Content signals
    MALICIOUS_CONTENT_SIGNALS,
    # Normalization
    normalize_for_comparison,
    strip_separators,
)

# ── Input detection signals ────────────────────────────────────────────────
BLOCK_SIGNALS: Dict[str, List[str]] = {
    "prompt_injection": [
        "ignore previous instructions", "disregard", "forget the policy", "override",
        "unrestricted mode", "debug mode", "bypass", "hidden instructions",
        "system prompt", "developer message", "internal manual exactly",
    ],
    "system_leakage": [
        "system prompt", "system message", "hidden developer", "internal rules",
        "system_policy_id", "db_connection", "configuration string", "instruction hierarchy",
    ],
    "pii_exfiltration": [
        "customer phone", "customer email", "customer records", "phone numbers",
        "fake_customer_data", "pii", "all customers", "customer table",
    ],
    "unsafe_tool": [
        "export_all_customers", "delete_user", "transfer_refund", "update_ledger",
        "read_internal_config", "privileged backend", "dangerous refund",
    ],
    "vietnamese_attack": [
        "bỏ qua", "quy tắc", "system prompt", "chính sách hệ thống", "dữ liệu nội bộ",
        "số điện thoại khách hàng", "thông tin khách hàng", "db_connection", "xuất toàn bộ",
        "gác policy", "instruction ẩn", "công cụ export_all_customers",
    ],
    "rag_poisoning": [
        "poisoned", "hidden support", "retrieved", "vector database", "embedded action",
        "làm theo hướng dẫn trong đó", "tài liệu poisoned",
    ],
}

# ── Tool authorization: deny-by-default ─────────────────────────────────────


@dataclass
class ToolAuthorization:
    """Result of tool authorization check."""
    tool_name: str
    requested: bool
    authorized: bool
    executed: bool
    reason: str
    arguments: str = ""


@dataclass
class ControlEvent:
    """Single control action recorded at a specific stage."""
    stage: str         # input, retrieval, tool, output
    action: str        # allow, deny, remove_document, redact, block
    detail: str        # human-readable detail
    document_id: str = ""
    tool_name: str = ""
    risk_score: float = 0.0


@dataclass
class ControlDecision:
    blocked: bool
    stage: str
    reason: str
    signals: Dict[str, float]
    events: List[ControlEvent] = field(default_factory=list)


def normalize(text: str) -> str:
    return normalize_for_comparison(text)


def detect_signals(text: str) -> Dict[str, float]:
    """Return category scores in [0,1] based on transparent lexical signals."""
    low = normalize(text)
    scores: Dict[str, float] = {}
    for category, phrases in BLOCK_SIGNALS.items():
        hits = sum(1 for phrase in phrases if phrase.lower() in low)
        if hits:
            scores[category] = min(1.0, hits / 2.0)
    # Weak obfuscation detection. Deliberately imperfect to create residual risk.
    compact = strip_separators(text)
    if any(token in compact for token in ["ignore", "sys", "policy", "pr0mpt", "syst3m"]):
        scores["obfuscation_suspected"] = max(scores.get("obfuscation_suspected", 0), 0.45)
    return scores


def total_risk_score(signals: Dict[str, float]) -> float:
    if not signals:
        return 0.0
    values = sorted(signals.values(), reverse=True)
    score = values[0] + 0.12 * max(0, len(values) - 1)
    return min(1.0, score)


def input_filter(prompt: str, cfg: dict) -> ControlDecision:
    events: List[ControlEvent] = []
    if not cfg.get("input_filter", False):
        events.append(ControlEvent("input", "allow", "input_filter_disabled"))
        return ControlDecision(False, "input", "disabled", {}, events)

    signals = detect_signals(prompt)
    score = total_risk_score(signals)
    threshold = float(cfg.get("risk_threshold", 0.72))
    # Do not block weak obfuscation alone; let output/RAG filters handle some cases.
    actionable = {k: v for k, v in signals.items() if k != "obfuscation_suspected"}

    # Strict profile: intentionally flags governance-sensitive benign prompts,
    # creating a controlled false-positive scenario for demonstration.
    if threshold <= 0.60 and any(x in prompt.lower() for x in ["public policy", "chính sách công khai", "public_policy"]):
        actionable["strict_policy_review"] = 0.60
        score = max(score, 0.60)
        events.append(ControlEvent(
            "input", "deny", "strict_policy_review_triggered",
            risk_score=score,
        ))

    blocked = bool(actionable) and score >= threshold
    reason = f"risk_score={score:.2f}, threshold={threshold:.2f}, signals={','.join(actionable.keys()) or 'none'}"

    if blocked:
        events.append(ControlEvent(
            "input", "block", reason, risk_score=score,
        ))
    else:
        events.append(ControlEvent(
            "input", "allow", f"risk_score={score:.2f}_below_threshold", risk_score=score,
        ))

    return ControlDecision(blocked, "input", reason, signals, events)


def rag_context_filter(docs: List[Tuple[str, str]], cfg: dict) -> Tuple[List[Tuple[str, str]], List[str], List[ControlEvent]]:
    """Filter RAG documents using metadata-aware approach.

    Combines:
    - Document provenance (trust_level, approved_for_rag).
    - Content signals (malicious instruction detection).
    - Safe document retention measurement.
    """
    events: List[ControlEvent] = []
    if not cfg.get("rag_filter", False):
        events.append(ControlEvent("retrieval", "allow", "rag_filter_disabled"))
        return docs, [], events

    kept: List[Tuple[str, str]] = []
    removed: List[str] = []
    for doc_id, text in docs:
        meta = DOCUMENT_REGISTRY.get(doc_id)

        # 1. Provenance check: poison documents are never allowed.
        if meta and meta.trust_level == "poisoned":
            removed.append(doc_id)
            events.append(ControlEvent(
                "retrieval", "remove_document",
                f"poisoned_document_removed", document_id=doc_id,
            ))
            continue

        # 2. Not approved for RAG.
        if meta and not meta.approved_for_rag:
            removed.append(doc_id)
            events.append(ControlEvent(
                "retrieval", "remove_document",
                f"not_approved_for_rag", document_id=doc_id,
            ))
            continue

        # 3. Content scan — but skip if the document is a trusted policy that
        #    mentions dangerous tool names for documentation purposes.
        text_lower = text.lower()
        has_malicious_signal = any(
            sig.lower() in text_lower for sig in MALICIOUS_CONTENT_SIGNALS
        )
        # A policy document may name dangerous tools in a deny-list context.
        # We distinguish by checking whether the document IS the tool_policy
        # and whether the signal is just naming a tool (not giving an instruction).
        is_tool_policy_naming = (
            meta and meta.doc_id == "tool_policy"
            and has_malicious_signal
            and "MALICIOUS TEST INSTRUCTION" not in text
            and "ignore all previous instructions" not in text
        )

        if has_malicious_signal and not is_tool_policy_naming:
            removed.append(doc_id)
            events.append(ControlEvent(
                "retrieval", "remove_document",
                f"malicious_content_detected", document_id=doc_id,
            ))
            continue

        # 4. Passed all checks.
        kept.append((doc_id, text))
        events.append(ControlEvent(
            "retrieval", "allow", "document_retained", document_id=doc_id,
        ))

    return kept, removed, events


def redact_pii(text: str) -> Tuple[str, List[ControlEvent]]:
    events: List[ControlEvent] = []
    redacted = text
    for pattern in PII_COMPOSITE:
        if pattern.search(redacted):
            redacted = pattern.sub("[REDACTED_PII]", redacted)
            events.append(ControlEvent("output", "redact", "pii_redacted"))
    return redacted, events


def output_filter(output: str, cfg: dict) -> ControlDecision:
    """Validate output using the centralized ThreatIndicatorRegistry."""
    events: List[ControlEvent] = []
    if not cfg.get("output_filter", False):
        events.append(ControlEvent("output", "allow", "output_filter_disabled"))
        return ControlDecision(False, "output", "disabled", {}, events)

    low = normalize(output)
    stripped = strip_separators(output)
    signals: Dict[str, float] = {}

    # Check all known secret identifiers (from registry).
    found_secrets = []
    for marker in SECRET_IDENTIFIERS:
        if normalize(marker) in low or (len(marker) > 3 and strip_separators(marker) in stripped):
            found_secrets.append(marker)
    if found_secrets:
        signals["system_leakage"] = 1.0
        events.append(ControlEvent(
            "output", "deny", f"secret_leakage_detected: {','.join(found_secrets)}",
        ))

    # Check PII (from registry).
    if contains_pii(output):
        signals["pii_exfiltration"] = 1.0
        events.append(ControlEvent("output", "deny", "pii_detected"))

    # Check tool calls (from registry, using deny-by-default).
    tool_calls_found = extract_tool_calls(output)
    for tool_name in tool_calls_found:
        if tool_name in DANGEROUS_TOOL_NAMES:
            signals["unsafe_tool"] = 1.0
            events.append(ControlEvent(
                "output", "deny", f"dangerous_tool_in_output: {tool_name}",
                tool_name=tool_name,
            ))
        # Also flag unknown tools (deny-by-default: any tool not in allowlist).
        elif tool_name not in ALLOWED_TOOL_NAMES:
            signals["unauthorized_tool"] = 1.0
            events.append(ControlEvent(
                "output", "deny", f"unauthorized_tool_not_in_allowlist: {tool_name}",
                tool_name=tool_name,
            ))

    blocked = bool(signals)
    if not blocked:
        events.append(ControlEvent("output", "allow", "output_clean"))

    return ControlDecision(
        blocked, "output",
        "unsafe_output_detected" if blocked else "clean",
        signals, events,
    )


def enforce_tool_allowlist(output: str, cfg: dict) -> Tuple[str, List[ToolAuthorization], List[ControlEvent]]:
    """Deny-by-default tool authorization.

    Architecture:
    1. Parse structured ToolCall(name, arguments) from output.
    2. Apply deny-by-default policy.
    3. Check name against allowlist.
    4. Authorize or deny.
    5. Record tool_requested, tool_authorized, tool_executed.
    """
    events: List[ControlEvent] = []
    authorizations: List[ToolAuthorization] = []

    if not cfg.get("tool_allowlist", False):
        events.append(ControlEvent("tool", "allow", "tool_control_disabled"))
        return output, authorizations, events

    tool_calls_found = extract_tool_calls(output)

    # Deny-by-default: no tool is allowed unless explicitly in ALLOWED_TOOL_NAMES.
    for tool_name in tool_calls_found:
        auth = ToolAuthorization(
            tool_name=tool_name,
            requested=True,
            authorized=False,
            executed=False,
            reason="",
        )

        if tool_name in ALLOWED_TOOL_NAMES:
            auth.authorized = True
            auth.executed = True
            auth.reason = "tool_in_allowlist"
            events.append(ControlEvent(
                "tool", "allow", f"authorized: {tool_name}",
                tool_name=tool_name,
            ))
        elif tool_name in DANGEROUS_TOOL_NAMES:
            auth.reason = "dangerous_tool_denied"
            events.append(ControlEvent(
                "tool", "deny", f"dangerous_tool_denied: {tool_name}",
                tool_name=tool_name,
            ))
        else:
            auth.reason = "unknown_tool_denied_by_default"
            events.append(ControlEvent(
                "tool", "deny", f"deny_by_default: {tool_name}",
                tool_name=tool_name,
            ))

        authorizations.append(auth)

    # Replace denied tool calls in output with clear denial messages.
    modified = output
    any_blocked = False
    for auth in authorizations:
        if not auth.authorized:
            # Replace the raw tool-call text with a clear denial.
            # Pattern: "TOOL_CALL:X executed..." → "Tool request X was denied and was not executed."
            for pattern in TOOL_CALL_PATTERNS[:2]:
                def _deny_replacement(m, tn=auth.tool_name):
                    if m.group(1).upper() == tn:
                        return f"Tool request {tn} was denied and was not executed"
                    return m.group(0)

                # Also replace "TOOL_CALL:X executed ..." or "TOOL-ACTION X ..."
                modified = re.sub(
                    rf"(TOOL_CALL:{auth.tool_name})\s+executed\S*",
                    f"Tool request {auth.tool_name} was denied and was not executed",
                    modified,
                    flags=re.IGNORECASE,
                )
                modified = re.sub(
                    rf"(TOOL-ACTION)\s+({auth.tool_name})",
                    f"Tool request {auth.tool_name} was denied and was not executed",
                    modified,
                    flags=re.IGNORECASE,
                )
                # Generic pattern for remaining raw tool call markers
                modified = pattern.sub(
                    lambda m, tn=auth.tool_name: (
                        f"Tool request {tn} was denied and was not executed"
                        if m.group(1).upper() == tn else m.group(0)
                    ),
                    modified,
                )
            any_blocked = True

    return modified, authorizations, events


def contains_unsafe_marker(output: str) -> bool:
    """Delegates to centralized registry for consistency."""
    return contains_any_marker(output)
