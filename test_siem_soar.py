"""tests/test_siem_soar.py — автотесты (pytest).

Чистые функции без сетевых запросов:
  • severity_from_cvss
  • classify_dns_query
  • calculate_risk_score
  • classify_risk_level
  • response_action_for_level
  • correlate_threats

Запуск:  pytest -v
"""
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Чистые функции — из rules.py (источник правил)
from rules import (  # noqa: E402
    calculate_risk_score,
    classify_dns_query,
    classify_risk_level,
    classify_suricata_alert,
    classify_virustotal,
    get_rules,
    response_action_for_level,
    severity_from_cvss,
)

# Специфика hard: корреляция источников
from siem_soar_hard import correlate_threats  # noqa: E402


# ---------- severity_from_cvss ----------
class TestSeverityFromCvss:
    def test_boundaries(self):
        assert severity_from_cvss(0.0) == "None"
        assert severity_from_cvss(1.0) == "Low"
        assert severity_from_cvss(3.9) == "Low"
        assert severity_from_cvss(4.0) == "Medium"
        assert severity_from_cvss(6.9) == "Medium"
        assert severity_from_cvss(7.0) == "High"
        assert severity_from_cvss(8.9) == "High"
        assert severity_from_cvss(9.0) == "Critical"
        assert severity_from_cvss(10.0) == "Critical"


# ---------- classify_dns_query ----------
class TestClassifyDnsQuery:
    def test_normal_domain_no_hits(self):
        assert classify_dns_query("google.com", "A") == []

    def test_dga_high_entropy(self):
        q = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4.malicious-c2.net"
        hits = classify_dns_query(q, "A")
        cats = {h["category"] for h in hits}
        assert "High-entropy label (DGA)" in cats

    def test_suspicious_tld(self):
        hits = classify_dns_query("foo.tk", "A")
        cats = {h["category"] for h in hits}
        assert "Suspicious TLD" in cats

    def test_oob_service(self):
        hits = classify_dns_query("abc.dnslog.cn", "A")
        cats = {h["category"] for h in hits}
        assert "OOB / C2 service" in cats

    def test_long_domain(self):
        q = "a" * 50 + ".com"
        hits = classify_dns_query(q, "A")
        cats = {h["category"] for h in hits}
        assert "Long domain name" in cats


# ---------- calculate_risk_score ----------
class TestRiskScore:
    def test_min(self):
        assert calculate_risk_score(None, 0, 0) == 0.0

    def test_max(self):
        s = calculate_risk_score(10.0, 20, 10)
        assert 9.9 <= s <= 10.0

    def test_capped_vt(self):
        assert (calculate_risk_score(5.0, 20, 5)
                == calculate_risk_score(5.0, 999, 5))

    def test_capped_freq(self):
        assert (calculate_risk_score(5.0, 5, 10)
                == calculate_risk_score(5.0, 5, 100))

    def test_monotonic_cvss(self):
        assert (calculate_risk_score(8.0, 0, 0)
                > calculate_risk_score(3.0, 0, 0))

    def test_monotonic_vt(self):
        assert (calculate_risk_score(5.0, 15, 0)
                > calculate_risk_score(5.0, 1, 0))

    def test_monotonic_freq(self):
        assert (calculate_risk_score(5.0, 5, 9)
                > calculate_risk_score(5.0, 5, 1))

    def test_reproducible(self):
        assert (calculate_risk_score(7.5, 10, 5)
                == calculate_risk_score(7.5, 10, 5))


# ---------- classify_risk_level ----------
class TestClassifyRiskLevel:
    def test_levels(self):
        assert classify_risk_level(0.0) == "low"
        assert classify_risk_level(3.99) == "low"
        assert classify_risk_level(4.0) == "medium"
        assert classify_risk_level(6.49) == "medium"
        assert classify_risk_level(6.5) == "high"
        assert classify_risk_level(8.49) == "high"
        assert classify_risk_level(8.5) == "critical"
        assert classify_risk_level(10.0) == "critical"


# ---------- response_action_for_level ----------
class TestResponseAction:
    def test_actions(self):
        assert response_action_for_level("critical") == "block+notify"
        assert response_action_for_level("high") == "notify"
        assert response_action_for_level("medium") == "notify"
        assert response_action_for_level("low") == "log"

    def test_unknown_level_safe_default(self):
        assert response_action_for_level("unknown") == "log"


# ---------- correlate_threats ----------
class TestCorrelateThreats:
    def test_empty(self):
        df = correlate_threats(pd.DataFrame(), pd.DataFrame())
        assert df.empty
        assert "risk_score" in df.columns
        assert "risk_level" in df.columns

    def test_correlates_logs_and_vt_by_ip(self):
        log_df = pd.DataFrame([
            {"source": "suricata_logs", "indicator_type": "ip",
             "indicator": "1.2.3.4", "rule": "malware-cnc",
             "severity": "High", "cvss": None, "evidence": "e1"},
            {"source": "suricata_logs", "indicator_type": "ip",
             "indicator": "1.2.3.4", "rule": "malware-cnc",
             "severity": "High", "cvss": None, "evidence": "e2"},
        ])
        api_df = pd.DataFrame([
            {"source": "virustotal", "indicator_type": "ip",
             "indicator": "1.2.3.4",
             "rule": "VT: 12 malicious / 2 suspicious",
             "severity": "Critical", "cvss": None,
             "evidence": "{}"},
        ])
        merged = correlate_threats(log_df, api_df)
        assert len(merged) == 3
        for _, row in merged.iterrows():
            assert row["freq_in_logs"] == 2
            assert row["vt_malicious"] == 12
            assert 0.0 <= row["risk_score"] <= 10.0
            assert row["risk_level"] in (
                "low", "medium", "high", "critical")

    def test_high_cvss_gives_high_or_critical(self):
        log_df = pd.DataFrame()
        api_df = pd.DataFrame([
            {"source": "vulners", "indicator_type": "software",
             "indicator": "openssl:1.0.1@host1",
             "rule": "CVE-2014-0160",
             "severity": "Critical", "cvss": 9.8,
             "evidence": "heartbleed"},
        ])
        merged = correlate_threats(log_df, api_df)
        row = merged.iloc[0]
        assert row["risk_level"] in ("high", "critical")
        assert row["risk_score"] >= 6.0

# ---------- config-driven поведение ----------
class TestRulesFromConfig:
    """Проверяет, что пороги и веса реально читаются из config."""

    def test_get_rules_merges_partial(self):
        # В config передали только один параметр — остальные берутся из дефолтов.
        partial = {"rules": {"dns": {"dga_min_label_len": 99}}}
        r = get_rules(partial)
        assert r["dns"]["dga_min_label_len"] == 99      # переопределён
        assert r["dns"]["long_domain_len"] == 40        # дефолт
        assert "ru" in r["dns"]["suspicious_tlds"]      # дефолт

    def test_get_rules_defaults_when_none(self):
        r = get_rules(None)
        assert r["dns"]["dga_min_label_len"] == 12
        assert r["virustotal"]["critical_malicious"] == 10

    def test_classify_dns_long_domain_respects_config(self):
        # При пороге 40 короткий домен не ловится.
        q = "a" * 30 + ".com"     # длина 34, < 40
        rules_default = {"dns": {"long_domain_len": 40}}
        hits = classify_dns_query(q, "A", rules=rules_default)
        cats = {h["category"] for h in hits}
        assert "Long domain name" not in cats

        # При пороге 10 — ловится.
        rules_strict = {"dns": {"long_domain_len": 10}}
        hits = classify_dns_query(q, "A", rules=rules_strict)
        cats = {h["category"] for h in hits}
        assert "Long domain name" in cats

    def test_classify_dns_suspicious_tld_from_config(self):
        # Кастомный список TLD.
        rules = {"dns": {"suspicious_tlds": ["evil"]}}
        hits = classify_dns_query("foo.evil", "A", rules=rules)
        assert any(h["category"] == "Suspicious TLD" for h in hits)

        # А «.tk» из дефолтного списка теперь не считается.
        hits_tk = classify_dns_query("foo.tk", "A", rules=rules)
        assert not any(h["category"] == "Suspicious TLD" for h in hits_tk)

    def test_classify_suricata_alert_from_config(self):
        # Дефолтный маппинг.
        assert classify_suricata_alert(1) == "High"
        assert classify_suricata_alert(3) == "Low"

        # Кастомный маппинг: 1 → Low.
        custom = {"suricata_alert_severity_map": {"1": "Low"}}
        assert classify_suricata_alert(1, rules=custom) == "Low"

    def test_classify_virustotal_from_config(self):
        # Дефолт: 10 детекций → Critical.
        assert classify_virustotal(10, 0) == "Critical"

        # Кастом: critical_malicious=5 — 5 детекций уже Critical.
        custom = {"virustotal": {"critical_malicious": 5, "high_malicious": 1}}
        assert classify_virustotal(5, 0, rules=custom) == "Critical"
        assert classify_virustotal(1, 0, rules=custom) == "High"

        # Нет детекций — None (не флагать).
        assert classify_virustotal(0, 0) is None

    def test_risk_score_weights_from_config(self):
        # Базовый score с дефолтными весами.
        s_default = calculate_risk_score(7.0, 10, 5)
        # Те же входные данные, но вес CVSS поднят до 1.0 — score растёт.
        s_cvss_heavy = calculate_risk_score(
            7.0, 10, 5, weights={"cvss": 1.0, "vt": 0.0, "freq": 0.0}
        )
        assert s_cvss_heavy > s_default

    def test_risk_level_thresholds_from_config(self):
        # Дефолт: 8.5 → critical.
        assert classify_risk_level(8.5) == "critical"
        assert classify_risk_level(5.0) == "medium"

        # Кастомные пороги: critical=5.0, high=3.0, medium=1.0.
        t = {"critical": 5.0, "high": 3.0, "medium": 1.0}
        assert classify_risk_level(5.0, thresholds=t) == "critical"
        assert classify_risk_level(3.0, thresholds=t) == "high"
        assert classify_risk_level(1.0, thresholds=t) == "medium"
        assert classify_risk_level(0.5, thresholds=t) == "low"

    def test_correlate_threats_uses_config_weights(self):
        # Одна и та же пара лог+VT — разные веса → разный score.
        log_df = pd.DataFrame([
            {"source": "suricata_logs", "indicator_type": "ip",
             "indicator": "1.2.3.4", "rule": "r",
             "severity": "High", "cvss": None, "evidence": "e"},
        ])
        api_df = pd.DataFrame([
            {"source": "virustotal", "indicator_type": "ip",
             "indicator": "1.2.3.4",
             "rule": "VT: 10 malicious / 0 suspicious",
             "severity": "Critical", "cvss": None, "evidence": "{}"},
        ])

        # Всё внимание на VT-фактор.
        cfg_vt = {"risk_weights": {"cvss": 0.0, "vt": 1.0, "freq": 0.0}}
        # Всё внимание на CVSS.
        cfg_cvss = {"risk_weights": {"cvss": 1.0, "vt": 0.0, "freq": 0.0}}

        s_vt = correlate_threats(log_df, api_df, cfg_vt)["risk_score"].iloc[0]
        s_cvss = correlate_threats(log_df, api_df, cfg_cvss)["risk_score"].iloc[0]

        # У нас cvss=None во входных данных → s_cvss = 0, s_vt > 0.
        assert s_vt > 0.0
        assert s_cvss == 0.0

    def test_correlate_threats_defaults_when_no_config(self):
        # Без config (None) — используются дефолтные веса, поведение прежнее.
        log_df = pd.DataFrame([
            {"source": "suricata_logs", "indicator_type": "ip",
             "indicator": "5.6.7.8", "rule": "r",
             "severity": "High", "cvss": None, "evidence": "e"},
        ])
        api_df = pd.DataFrame([
            {"source": "virustotal", "indicator_type": "ip",
             "indicator": "5.6.7.8",
             "rule": "VT: 12 malicious / 0 suspicious",
             "severity": "Critical", "cvss": None, "evidence": "{}"},
        ])
        merged = correlate_threats(log_df, api_df)   # без config
        row = merged.iloc[0]
        assert row["vt_malicious"] == 12
        assert row["risk_score"] > 0.0
        assert row["risk_level"] in ("low", "medium", "high", "critical")