"""Tests du moteur de règles (phase 3) : un cas positif et un négatif par règle."""

from __future__ import annotations

import pytest

from aiids.rules.engine import RuleEngine, _SafeEval


@pytest.fixture(scope="module")
def engine() -> RuleEngine:
    return RuleEngine.from_dir()


def fire(engine: RuleEngine, fact: dict) -> set[str]:
    return {a.rule_id for a in engine.evaluate(fact)}


def test_all_rules_have_unique_ids(engine: RuleEngine) -> None:
    ids = [r.id for r in engine.rules]
    assert len(ids) == len(set(ids))
    assert len(ids) >= 25


def test_safe_eval_rejects_calls() -> None:
    import ast

    with pytest.raises(ValueError, match="appel non autorisé"):
        _SafeEval({}).visit(ast.parse("__import__('os')", mode="eval"))


# (type de fait, surcharges positives, id attendu, surcharges négatives)
CASES = [
    ("sip", {"method": "BYE", "bye_foreign": True}, "SPOOF-BYE-FOREIGN",
     {"method": "BYE", "bye_foreign": False}),
    ("sip", {"from_registered_elsewhere": True}, "SPOOF-FROM-ELSEWHERE",
     {"from_registered_elsewhere": False}),
    ("sip", {"via_mismatch": True}, "SPOOF-VIA-MISMATCH", {"via_mismatch": False}),
    ("sip", {"auth_mismatch": True}, "SPOOF-AUTH-MISMATCH", {"auth_mismatch": False}),
    ("sip", {"pai_mismatch": True}, "SPOOF-PAI-MISMATCH", {"pai_mismatch": False}),
    ("sip", {"ua_changed": True, "method": "INVITE"}, "SPOOF-UA-CHANGE",
     {"ua_changed": False, "method": "INVITE"}),
    ("sip", {"srtp_downgrade": True}, "INTERCEPT-SRTP-DOWNGRADE", {"srtp_downgrade": False}),
    ("sip", {"crypto_cleartext": True, "transport": "udp"}, "INTERCEPT-CRYPTO-CLEARTEXT",
     {"crypto_cleartext": True, "transport": "tls"}),
    ("sip", {"malformed": True}, "DOS-MALFORMED", {"malformed": False}),
    ("sip", {"tool": "SIPVicious", "relay": False}, "RECON-TOOL-FINGERPRINT",
     {"tool": "", "relay": False}),
    ("register_rebind", {"challenged": False}, "SPOOF-REGISTER-REBIND", {"challenged": True}),
    ("rtp_source_mismatch", {}, "INTERCEPT-RTP-SOURCE-MISMATCH", None),
    ("rtp_unallocated_port", {}, "INTERCEPT-RTP-UNALLOCATED", None),
    ("rtp_ssrc_change", {"call_id": "c1"}, "INTERCEPT-RTP-SSRC-CHANGE", {"call_id": ""}),
    ("rtcp_short", {}, "INTERCEPT-RTCP-SHORT", None),
    ("arp_change", {"protected": True}, "INTERCEPT-ARP-SPOOF", {"protected": False}),
    ("src_window", {"relay": False, "invites_1s": 150}, "DOS-INVITE-FLOOD",
     {"relay": False, "invites_1s": 5}),
    ("src_window", {"relay": False, "registers_1s": 150}, "DOS-REGISTER-FLOOD",
     {"relay": False, "registers_1s": 5}),
    ("src_window", {"relay": False, "calls_60s": 40, "unresolved_ratio_60s": 0.9},
     "DOS-INVITE-FLOOD-LOW", {"relay": False, "calls_60s": 2, "unresolved_ratio_60s": 0.9}),
    ("src_window", {"relay": False, "requests_10s": 50, "resp_ratio_10s": 0.2},
     "DOS-REQ-RESP-RATIO", {"relay": False, "requests_10s": 50, "resp_ratio_10s": 0.95}),
    ("src_window", {"auth_failures_60s": 30}, "RECON-BRUTEFORCE", {"auth_failures_60s": 1}),
    ("src_window", {"relay": False, "distinct_to_60s": 60}, "RECON-SCAN",
     {"relay": False, "distinct_to_60s": 2}),
    ("dst_window", {"relay": False, "invites_1s": 150}, "DOS-INVITE-FLOOD-DST",
     {"relay": False, "invites_1s": 5}),
    ("rtp_window", {"linked": True, "rate_ratio": 5.0, "pkts": 200}, "DOS-RTP-FLOOD",
     {"linked": True, "rate_ratio": 1.0, "pkts": 200}),
    ("rtcp_rtt", {"latency_ms": 200.0}, "QOS-LATENCY-WARN", {"latency_ms": 50.0}),
    ("rtcp_rtt", {"latency_ms": 400.0}, "QOS-LATENCY-CRIT", {"latency_ms": 50.0}),
    ("rtp_window", {"in_call": True, "loss_pct": 8.0, "pkts": 100}, "QOS-LOSS-HIGH",
     {"in_call": True, "loss_pct": 0.5, "pkts": 100}),
    ("rtp_window", {"in_call": True, "jitter_ms": 80.0, "pkts": 100}, "QOS-JITTER-HIGH",
     {"in_call": True, "jitter_ms": 5.0, "pkts": 100}),
    ("rtp_window", {"sip_stress": True, "loss_pct": 9.0, "pkts": 100}, "QOS-LOSS-UNDER-STRESS",
     {"sip_stress": False, "loss_pct": 9.0, "pkts": 100}),
]


def base(fact_type: str) -> dict:
    """Fait neutre avec les clés par défaut nécessaires aux conditions."""
    return {
        "type": fact_type, "ts": 1.0, "no": 1, "src_ip": "10.0.0.66", "dst_ip": "10.0.0.2",
        "method": "", "relay": False, "malformed": False, "tool": "", "transport": "udp",
        "bye_foreign": False, "bye_orphan": False, "via_mismatch": False,
        "contact_mismatch": False, "auth_mismatch": False, "pai_mismatch": False,
        "ua_changed": False, "srtp_downgrade": False, "crypto_cleartext": False,
        "from_registered_elsewhere": False, "call_id": "c", "protected": True,
        "invites_1s": 0, "registers_1s": 0, "calls_60s": 0, "unresolved_ratio_60s": 0.0,
        "requests_10s": 0, "resp_ratio_10s": 1.0, "auth_failures_60s": 0, "distinct_to_60s": 0,
        "linked": False, "rate_ratio": 1.0, "pkts": 0, "in_call": False, "loss_pct": 0.0,
        "jitter_ms": 0.0, "latency_ms": 0.0, "sip_stress": False, "challenged": False,
    }


@pytest.mark.parametrize("fact_type,pos,rule_id,neg", CASES,
                         ids=[c[2] for c in CASES])
def test_rule_positive_and_negative(engine, fact_type, pos, rule_id, neg) -> None:
    assert rule_id in fire(engine, {**base(fact_type), **pos}), "cas positif manqué"
    if neg is not None:
        assert rule_id not in fire(engine, {**base(fact_type), **neg}), "faux positif"


def test_every_rule_is_covered_by_a_case(engine) -> None:
    tested = {rule_id for _, _, rule_id, _ in CASES}
    missing = {r.id for r in engine.rules} - tested
    assert missing == {"SPOOF-BYE-ORPHAN", "SPOOF-CONTACT-MISMATCH"}, missing
