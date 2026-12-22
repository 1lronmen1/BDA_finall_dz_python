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


# ---------- реакции (mock / real / backends) ----------
class TestReactions:
    """Проверка reactions.dispatch_block: режимы, backend'ы, fallback."""

    def _cfg(self, tmp_path, mode="mock", backend="none", **extra):
        cfg = {
            "reaction": {
                "mode": mode,
                "backend": backend,
                "blocklist_path": str(tmp_path / "blocklist.csv"),
                "api_url": extra.get("api_url", ""),
                "iptables_chain": extra.get("iptables_chain", "INPUT"),
            }
        }
        return cfg

    def test_mock_writes_csv_only(self, tmp_path):
        import reactions
        cfg = self._cfg(tmp_path, mode="mock")
        res = reactions.dispatch_block(
            "192.168.1.42", "rule-x", "High", cfg
        )
        assert res["blocked"] is True
        assert res["backend"] == "mock"
        assert (tmp_path / "blocklist.csv").exists()
        # В CSV есть запись.
        import pandas as pd
        df = pd.read_csv(tmp_path / "blocklist.csv")
        assert "192.168.1.42" in df["ip"].astype(str).tolist()

    def test_mock_dedup_on_second_call(self, tmp_path):
        import reactions
        cfg = self._cfg(tmp_path, mode="mock")
        r1 = reactions.dispatch_block("10.0.0.5", "r", "High", cfg)
        r2 = reactions.dispatch_block("10.0.0.5", "r", "High", cfg)
        assert r1["blocked"] is True
        assert r2["blocked"] is False
        assert "уже" in r2["note"]

    def test_real_backend_none_does_nothing(self, tmp_path):
        import reactions
        cfg = self._cfg(tmp_path, mode="real", backend="none")
        res = reactions.dispatch_block("10.0.0.9", "r", "Critical", cfg)
        assert res["blocked"] is False
        assert res["backend"] == "none"
        # CSV не создан — никаких действий не делали.
        assert not (tmp_path / "blocklist.csv").exists()

    def test_real_backend_api_ok(self, tmp_path, monkeypatch):
        import reactions

        class FakeResp:
            status_code = 200
            text = "ok"

        called = {}

        def fake_post(url, json=None, timeout=None):  # noqa: A002
            called["url"] = url
            called["json"] = json
            return FakeResp()

        monkeypatch.setattr(reactions.requests, "post", fake_post)

        cfg = self._cfg(
            tmp_path, mode="real", backend="api",
            api_url="http://firewall.local/api/block",
        )
        res = reactions.dispatch_block(
            "10.0.0.10", "rule-api", "High", cfg
        )
        assert res["blocked"] is True
        assert res["backend"] == "api"
        assert called["url"] == "http://firewall.local/api/block"
        assert called["json"]["ip"] == "10.0.0.10"
        # CSV тоже пополнен.
        import pandas as pd
        df = pd.read_csv(tmp_path / "blocklist.csv")
        assert "10.0.0.10" in df["ip"].astype(str).tolist()

    def test_real_backend_api_error_falls_back(self, tmp_path, monkeypatch):
        import reactions
        from requests import RequestException

        def fake_post(url, json=None, timeout=None):  # noqa: A002
            raise RequestException("connection refused")

        monkeypatch.setattr(reactions.requests, "post", fake_post)

        cfg = self._cfg(
            tmp_path, mode="real", backend="api",
            api_url="http://firewall.local/api/block",
        )
        res = reactions.dispatch_block(
            "10.0.0.11", "rule-api", "High", cfg
        )
        # Fallback: blocked=True, но backend помечен "api->fallback".
        assert res["blocked"] is True
        assert res["backend"] == "api->fallback"
        # CSV всё равно создан — чтобы сигнал не потерялся.
        import pandas as pd
        df = pd.read_csv(tmp_path / "blocklist.csv")
        assert "10.0.0.11" in df["ip"].astype(str).tolist()

    def test_real_backend_netsh_ok(self, tmp_path, monkeypatch):
        import reactions

        class FakeProc:
            returncode = 0
            stdout = "Ok."
            stderr = ""

        invoked = {}

        def fake_run(cmd, **kwargs):
            invoked["cmd"] = cmd
            return FakeProc()

        monkeypatch.setattr(reactions.subprocess, "run", fake_run)

        cfg = self._cfg(tmp_path, mode="real", backend="netsh")
        res = reactions.dispatch_block(
            "10.0.0.20", "rule-netsh", "High", cfg
        )
        assert res["blocked"] is True
        assert res["backend"] == "netsh"
        # Проверяем, что в команде есть ключевые слова netsh.
        joined = " ".join(invoked["cmd"])
        assert "advfirewall" in joined
        assert "remoteip=10.0.0.20" in joined

    def test_real_backend_iptables_ok(self, tmp_path, monkeypatch):
        import reactions

        class FakeProc:
            returncode = 0
            stdout = ""
            stderr = ""

        invoked = {}

        def fake_run(cmd, **kwargs):
            invoked["cmd"] = cmd
            return FakeProc()

        monkeypatch.setattr(reactions.subprocess, "run", fake_run)

        cfg = self._cfg(
            tmp_path, mode="real", backend="iptables",
            iptables_chain="FORWARD",
        )
        res = reactions.dispatch_block(
            "10.0.0.30", "rule-ipt", "Critical", cfg
        )
        assert res["blocked"] is True
        assert res["backend"] == "iptables"
        assert invoked["cmd"][:4] == ["iptables", "-A", "FORWARD", "-s"]
        assert "10.0.0.30" in invoked["cmd"]

# ---------- уведомления (email / telegram / both / none) ----------
class TestTelegramSummary:
    """Проверка компактной сводки для Telegram."""

    def test_empty_actions(self):
        from notifier import build_telegram_summary
        s = build_telegram_summary([])
        assert "угроз нет" in s.lower()

    def test_counts_by_level(self):
        from notifier import build_telegram_summary
        actions = [
            {"risk_level": "critical", "indicator": "1.2.3.4",
             "rule": "r1", "risk_score": 9.5},
            {"risk_level": "critical", "indicator": "5.6.7.8",
             "rule": "r2", "risk_score": 8.8},
            {"risk_level": "high", "indicator": "9.9.9.9",
             "rule": "r3", "risk_score": 7.0},
            {"risk_level": "low", "indicator": "a.b.c",
             "rule": "r4", "risk_score": 2.1},
        ]
        s = build_telegram_summary(actions)
        assert "4 угроз" in s
        assert "Критичных: 2" in s
        assert "Высоких: 1" in s
        assert "Низких: 1" in s
        # Топ-3 по risk_score: 9.5, 8.8, 7.0.
        assert "1.2.3.4" in s
        assert "5.6.7.8" in s
        assert "9.9.9.9" in s
        # Самый низкий — не в топе.
        assert "a.b.c" not in s

    def test_falls_back_to_severity(self):
        """Если нет risk_level (lite-скрипт), берётся severity."""
        from notifier import build_telegram_summary
        actions = [
            {"severity": "High", "indicator": "1.1.1.1", "rule": "r"},
            {"severity": "Critical", "indicator": "2.2.2.2", "rule": "r"},
        ]
        s = build_telegram_summary(actions)
        assert "Критичных: 1" in s
        assert "Высоких: 1" in s


class TestSendTelegramMessage:
    """Проверка низкоуровневого send_telegram_message."""

    def test_no_token_returns_false(self):
        from notifier import send_telegram_message
        ok, note = send_telegram_message("", "12345", "hi")
        assert ok is False
        assert "TELEGRAM_BOT_TOKEN" in note

    def test_ok_response(self, monkeypatch):
        import notifier
        from notifier import send_telegram_message

        captured = {}

        class FakeResp:
            status_code = 200
            text = '{"ok": true, "result": {...}}'

            @staticmethod
            def json():
                return {"ok": True, "result": {"message_id": 1}}

        def fake_post(url, json=None, timeout=None):  # noqa: A002
            assert json is not None
            captured["url"] = url
            captured["json"] = json
            return FakeResp()
    
        monkeypatch.setattr(notifier.requests, "post", fake_post)

        ok, note = send_telegram_message(
            "TOKEN123", "999", "test text"
        )
        assert ok is True
        assert note == "ok"
        assert captured["url"] == (
            "https://api.telegram.org/botTOKEN123/sendMessage"
        )
        assert captured["json"]["chat_id"] == "999"
        assert captured["json"]["text"] == "test text"

    def test_http_error_returns_false(self, monkeypatch):
        import notifier
        from notifier import send_telegram_message

        class FakeResp:
            status_code = 401
            text = '{"ok": false, "description": "Unauthorized"}'

            @staticmethod
            def json():
                return {"ok": False, "description": "Unauthorized"}

        monkeypatch.setattr(
            notifier.requests, "post",
            lambda *a, **kw: FakeResp(),
        )
        ok, note = send_telegram_message("BAD", "1", "hi")
        assert ok is False
        assert "401" in note

    def test_network_error_returns_false(self, monkeypatch):
        import notifier
        from notifier import send_telegram_message
        from requests import RequestException

        def boom(*a, **kw):
            raise RequestException("no route to host")

        monkeypatch.setattr(notifier.requests, "post", boom)
        ok, note = send_telegram_message("T", "1", "hi")
        assert ok is False
        assert "сетевая ошибка" in note.lower() or "RequestException" in note

    def test_long_message_truncated(self, monkeypatch):
        import notifier
        from notifier import send_telegram_message

        captured = {}

        class FakeResp:
            status_code = 200
            text = ""

            @staticmethod
            def json():
                return {"ok": True}

        def fake_post(url, json=None, timeout=None):  # noqa: A002
            assert json is not None  # send_telegram_message всегда передаёт dict
            captured["len"] = len(json["text"])
            return FakeResp()
    
        monkeypatch.setattr(notifier.requests, "post", fake_post)

        long_text = "x" * 10_000
        ok, _ = send_telegram_message("T", "1", long_text)
        assert ok is True
        # Текст усечён до <= TELEGRAM_MAX_LEN (4096).
        assert captured["len"] <= 4096


class TestNotifierChannels:
    """Проверка Notifier: выбор канала и fallback при ошибках."""

    def _cfg(self, channel: str) -> dict:
        return {
            "notifications": {"channel": channel},
            "smtp": {"enabled": False},
        }

    def test_channel_none_does_nothing(self, monkeypatch):
        """При channel=none каналы не вызываются вообще."""
        from notifier import Notifier

        called = {"email": 0, "telegram": 0}

        def fake_email(self, actions):
            called["email"] += 1

        def fake_tg(self, actions):
            called["telegram"] += 1

        monkeypatch.setattr(Notifier, "_email", fake_email)
        monkeypatch.setattr(Notifier, "_telegram", fake_tg)

        n = Notifier(self._cfg("none"), env={})
        n.notify([{"severity": "High", "indicator": "1.2.3.4",
                   "indicator_type": "ip", "rule": "r",
                   "action": "notified"}])
        assert called["email"] == 0
        assert called["telegram"] == 0

    def test_channel_telegram_only(self, monkeypatch):
        from notifier import Notifier

        called = {"email": 0, "telegram": 0}
        monkeypatch.setattr(
            Notifier, "_email",
            lambda self, a: called.__setitem__("email", called["email"] + 1),
        )
        monkeypatch.setattr(
            Notifier, "_telegram",
            lambda self, a: called.__setitem__(
                "telegram", called["telegram"] + 1),
        )

        n = Notifier(self._cfg("telegram"), env={})
        n.notify([{"severity": "High", "indicator": "1.2.3.4",
                   "indicator_type": "ip", "rule": "r",
                   "action": "notified"}])
        assert called["email"] == 0
        assert called["telegram"] == 1

    def test_channel_both(self, monkeypatch):
        from notifier import Notifier

        called = {"email": 0, "telegram": 0}
        monkeypatch.setattr(
            Notifier, "_email",
            lambda self, a: called.__setitem__("email", called["email"] + 1),
        )
        monkeypatch.setattr(
            Notifier, "_telegram",
            lambda self, a: called.__setitem__(
                "telegram", called["telegram"] + 1),
        )

        n = Notifier(self._cfg("both"), env={})
        n.notify([{"severity": "High", "indicator": "1.2.3.4",
                   "indicator_type": "ip", "rule": "r",
                   "action": "notified"}])
        assert called["email"] == 1
        assert called["telegram"] == 1

    def test_telegram_no_settings_does_not_crash(self, monkeypatch):
        """Нет токена/chat_id → warning, но не падение."""
        from notifier import Notifier

        n = Notifier(self._cfg("telegram"), env={})
        # Просто не должно бросать исключение:
        n._telegram([{"severity": "High", "indicator": "1.2.3.4",
                      "indicator_type": "ip", "rule": "r",
                      "action": "notified"}])

# ---------- load_events: JSON-массив и JSON Lines ----------
class TestLoadEvents:
    """Проверка load_events: оба формата + пропуск битых строк."""

    def test_json_array(self, tmp_path):
        from siem_soar_lite import load_events
        p = tmp_path / "arr.json"
        p.write_text(
            '[{"event_type":"dns","src_ip":"1.1.1.1"},'
            ' {"event_type":"alert","src_ip":"2.2.2.2"}]',
            encoding="utf-8",
        )
        df = load_events(p)
        assert len(df) == 2
        assert set(df["event_type"]) == {"dns", "alert"}

    def test_json_lines_suricata_eve(self, tmp_path):
        """Стандартный формат Suricata eve.json (JSON Lines)."""
        from siem_soar_lite import load_events
        p = tmp_path / "eve.json"
        p.write_text(
            '{"event_type":"dns","dns":{"rrname":"a.test"}}\n'
            '{"event_type":"alert","alert":{"signature":"X"}}\n'
            '{"event_type":"flow"}\n',
            encoding="utf-8",
        )
        df = load_events(p)
        assert len(df) == 3
        assert "dns.rrname" in df.columns
        assert df.loc[df["event_type"] == "dns",
                      "dns.rrname"].iloc[0] == "a.test"

    def test_jsonl_skips_broken_line(self, tmp_path):
        """Одна битая строка не роняет разбор всего файла."""
        from siem_soar_lite import load_events
        p = tmp_path / "mixed.jsonl"
        p.write_text(
            '{"event_type":"dns"}\n'
            '{not-json-at-all\n'
            '{"event_type":"alert"}\n',
            encoding="utf-8",
        )
        df = load_events(p)
        # 2 валидные строки, 1 пропущена.
        assert len(df) == 2

    def test_empty_file(self, tmp_path):
        from siem_soar_lite import load_events
        p = tmp_path / "empty.json"
        p.write_text("", encoding="utf-8")
        df = load_events(p)
        assert df.empty