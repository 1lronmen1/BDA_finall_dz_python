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

from siem_soar_hard import (
    calculate_risk_score,
    classify_dns_query,
    classify_risk_level,
    correlate_threats,
    response_action_for_level,
    severity_from_cvss,
)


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