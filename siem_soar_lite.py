"""siem_soar_lite.py - автоматизированный мониторинг и реагирование на угрозы.

Возможности:
  • Интерактивное меню (запуск, настройки, API-ключи, почта, отчёты)
  • Источники: синтетические Suricata EVE-логи + VirusTotal + Vulners
  • Реагирование: имитация блокировки IP + уведомления (console/email)
  • Отчёты: report.json + report.csv + cvss_distribution.png / top5_indicators.png

Python 3.8+, зависимости: requests, pandas, matplotlib, seaborn, vulners.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import random
import re
import smtplib
import string
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
import seaborn as sns

try:
    from vulners import Vulners
except ImportError:
    Vulners = None

sns.set_theme(style="whitegrid")
plt.rcParams["font.sans-serif"] = ["Segoe UI", "Arial", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
OUT = BASE / "output"
LOGS = DATA / "logs"
INV = DATA / "inventory"
MOCK = DATA / "api_mock"

THREAT_COLUMNS = [
    "source", "indicator_type", "indicator",
    "rule", "severity", "cvss", "evidence",
]


# ==========================================================
# ANSI-ЦВЕТА
# ==========================================================
class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    CYN = "\033[96m"
    MAG = "\033[95m"


def colored_severity(sev: str) -> str:
    """Возвращает severity, окрашенный ANSI-цветом."""
    palette = {
        "Critical": C.MAG, "High": C.RED, "Medium": C.YEL,
        "Low": C.GRN, "None": C.DIM,
    }
    c = palette.get(sev, C.RESET)
    return f"{C.BOLD}{c}{sev}{C.RESET}"


# ==========================================================
# УТИЛИТЫ
# ==========================================================
def _configure_windows_console() -> None:
    """Включает UTF-8 и ANSI-коды в консоли Windows."""
    if os.name != "nt":
        return
    os.system("")
    os.system("chcp 65001 > nul")
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass


def utc_now_iso() -> str:
    """Возвращает текущее UTC-время в ISO-формате."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_dirs() -> None:
    """Создаёт рабочие директории, если они отсутствуют."""
    for p in (DATA, OUT, LOGS, INV, MOCK):
        p.mkdir(parents=True, exist_ok=True)


def load_config(path: Path = BASE / "config.json") -> dict:
    """Загружает config.json; создаёт со значениями по умолчанию."""
    if not path.exists():
        cfg = {
            "cvss_threshold": 1.0,
            "high_severity_blocks": True,
            "api": {
                "mode": "auto",
                "virustotal_enabled": True,
                "vulners_enabled": True,
                "timeout": 15,
                "max_lookups": 10,
            },
            "smtp": {"enabled": False},
        }
        path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        return cfg
    return json.loads(path.read_text(encoding="utf-8"))


def save_config(config: dict, path: Path = BASE / "config.json") -> None:
    """Сохраняет config.json."""
    path.write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def load_env(path: Path = BASE / ".env") -> dict:
    """Загружает пары KEY=VALUE из .env."""
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def save_env(env: dict, path: Path = BASE / ".env") -> None:
    """Сохраняет env, аккуратно обновляя существующие ключи."""
    lines: list[str] = []
    seen: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k = line.split("=", 1)[0].strip()
                if k in env:
                    lines.append(f"{k}={env[k]}")
                    seen.add(k)
                else:
                    lines.append(line)
            else:
                lines.append(line)
    for k, v in env.items():
        if k not in seen:
            lines.append(f"{k}={v}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _mask_secret(s: str) -> str:
    """Возвращает замаскированный секрет или «не задан»."""
    if not s:
        return "не задан"
    if len(s) > 10:
        return f"{s[:6]}...{s[-4:]}"
    return s


def severity_from_cvss(cvss: float) -> str:
    """Переводит CVSS-балл в словесную критичность."""
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0.0:
        return "Low"
    return "None"


def is_private_ip(s: str) -> bool:
    """True, если строка — приватный/loopback/link-local IP."""
    try:
        ip = ipaddress.ip_address(s)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


_IS_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def is_ip_literal(s: str) -> bool:
    """True, если строка — IPv4-литерал."""
    return _IS_IP_RE.match(s) is not None


# ==========================================================
# РЕКОМЕНДАЦИИ
# ==========================================================
def get_recommendation(rule: str, severity: str,
                       cvss: float | None) -> str:
    """Возвращает рекомендацию по устранению/реагированию."""
    r = rule.lower()
    if "dga" in r or "high-entropy" in r:
        return ("Проверить хост-источник на заражение; "
                "внести домен в DNS-фильтр")
    if "frequent" in r and "rare" in r:
        return ("Изолировать хост; проверить процессы на C2-активность "
                "(beaconing)")
    if "oob" in r or "c2" in r:
        return "Немедленно изолировать хост; запустить IR-процедуру"
    if "malware" in r or "trojan" in r:
        return ("Заблокировать исходящее соединение; "
                "запустить антивирусное сканирование")
    if "exploit" in r:
        return "Обновить уязвимое ПО; проверить систему на компрометацию"
    if rule.lower().startswith("vt:"):
        return ("Внести индикатор в blacklist; "
                "проверить логи по этому индикатору")
    if (rule.startswith("CVE-") or ":" in rule
            and cvss is not None and cvss >= 7):
        return "Установить патч / обновить ПО до актуальной версии"
    if cvss is not None and cvss >= 4:
        return "Запланировать обновление; проверить вектор эксплуатации"
    return ("Проверить индикатор по базе репутации; "
            "при подтверждении — блокировать")


# ==========================================================
# ЭТАП 1. ГЕНЕРАЦИЯ СИНТЕТИКИ
# ==========================================================
def generate_synthetic_eve(
    path: Path, n_dns: int = 150, n_alert: int = 30,
) -> None:
    """Генерирует синтетический EVE-подобный JSON (dns + alert)."""
    ensure_dirs()
    events: list[dict] = []
    benign = ["google.com", "microsoft.com", "github.com",
              "office365.com", "windowsupdate.com"]
    suspicious: list[str] = []
    for _ in range(15):
        label = "".join(random.choices(
            string.ascii_lowercase + string.digits,
            k=random.randint(30, 60),
        ))
        suspicious.append(f"{label}.malicious-c2.net")
    suspicious.extend(
        f"d{random.randint(1000, 9999)}.data.exfil.ru" for _ in range(5)
    )

    for _ in range(n_dns):
        q = random.choice(benign + suspicious)
        qtype = "TXT" if q.endswith("exfil.ru") else "A"
        events.append({
            "timestamp": utc_now_iso(), "event_type": "dns",
            "src_ip": f"192.168.1.{random.randint(10, 50)}",
            "dest_ip": "8.8.8.8", "proto": "UDP",
            "dns": {"type": "query", "rrname": q, "rrtype": qtype},
        })

    for _ in range(12):
        events.append({
            "timestamp": utc_now_iso(), "event_type": "dns",
            "src_ip": "192.168.1.42", "dest_ip": "8.8.8.8", "proto": "UDP",
            "dns": {"type": "query", "rrname": "beacon.evil-domain.com",
                    "rrtype": "A"},
        })

    alert_pool = [
        ("MALWARE-CNC Win.Trojan.Jadtre outbound connection", 1),
        ("EXPLOIT Remote Windows Win32k elevation attempt", 1),
        ("INDICATOR-COMPROMISE Suspicious inbound to MySQL", 2),
        ("NETBIOS DCERPC NCACN-IP-TCP interfaces BO", 2),
        ("ET POLICY Suspicious User-Agent", 3),
    ]
    for _ in range(n_alert):
        sig, sev = random.choice(alert_pool)
        events.append({
            "timestamp": utc_now_iso(), "event_type": "alert",
            "src_ip": f"192.168.1.{random.randint(10, 50)}",
            "dest_ip": (f"{random.randint(1, 223)}."
                        f"{random.randint(0, 255)}."
                        f"{random.randint(0, 255)}."
                        f"{random.randint(1, 254)}"),
            "proto": "TCP",
            "alert": {"signature": sig, "severity": sev,
                      "category": "Potentially Bad Traffic"},
        })

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(events, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"{C.GRN}[i]{C.RESET} Сгенерировано "
          f"{len(events)} EVE-событий -> {path}")


def generate_software_inventory(path: Path) -> None:
    """Создаёт синтетический инвентарь ПО для запросов в Vulners."""
    ensure_dirs()
    items = [
        {"software": "openssl", "version": "1.0.1",
         "host": "WIN-SRV-01"},
        {"software": "apache_http_server", "version": "2.4.49",
         "host": "WIN-SRV-02"},
        {"software": "openssh", "version": "7.2",
         "host": "WIN-SRV-03"},
        {"software": "bash", "version": "4.2",
         "host": "LIN-SRV-04"},
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(items, indent=2), encoding="utf-8")
    print(f"{C.GRN}[i]{C.RESET} Инвентарь ПО -> {path}")


# ==========================================================
# ЭТАП 2. ЗАГРУЗКА И АНАЛИЗ ЛОГОВ
# ==========================================================
def load_events(path: Path) -> pd.DataFrame:
    """Загружает JSON-лог и разворачивает его в DataFrame."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    records = [item.get("result", item) for item in raw]
    return pd.json_normalize(records)


SUSPICIOUS_TLDS = {
    "ru", "cn", "tk", "top", "xyz", "zip", "work", "click",
    "download", "review", "country", "gq", "ml", "cf",
}
OOB_RE = re.compile(
    r"(?i)(dnslog|burpcollab|ngrok|interactsh|canarytokens|ceye)")


def shannon(s: str) -> float:
    """Вычисляет энтропию Шеннона строки (бит/символ)."""
    if not s:
        return 0.0
    c, n = Counter(s), len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def classify_dns_query(q: str, qtype: str) -> list[dict]:
    """Применяет DNS-эвристики к одному запросу (query, qtype)."""
    if not q:
        return []
    hits: list[dict] = []
    labels = [x for x in q.split(".") if x]
    if len(q) > 40:
        hits.append({"category": "Long domain name",
                     "severity": "Medium"})
    if q.count(".") >= 5:
        hits.append({"category": "Deep subdomain", "severity": "Medium"})
    if labels and len(labels[0]) > 12 and shannon(labels[0]) > 3.5:
        hits.append({"category": "High-entropy label (DGA)",
                     "severity": "High"})
    if q.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        hits.append({"category": "Suspicious TLD", "severity": "Medium"})
    if OOB_RE.search(q):
        hits.append({"category": "OOB / C2 service", "severity": "High"})
    if qtype.upper() == "TXT" and len(q) > 25:
        hits.append({"category": "Unusual TXT query",
                     "severity": "Medium"})
    return hits


def analyze_logs(df: pd.DataFrame) -> pd.DataFrame:
    """Применяет правила детекции к загруженным EVE-логам."""
    if df.empty or "event_type" not in df.columns:
        return pd.DataFrame(columns=THREAT_COLUMNS)
    threats: list[dict] = []

    dns = df[df["event_type"] == "dns"].copy()
    if not dns.empty and "dns.rrname" in dns.columns:
        for _, row in dns.iterrows():
            q = str(row.get("dns.rrname", "")).lower().strip(".")
            qtype = str(row.get("dns.rrtype", ""))
            for h in classify_dns_query(q, qtype):
                threats.append({
                    "source": "suricata_logs",
                    "indicator_type": "domain",
                    "indicator": q,
                    "rule": h["category"],
                    "severity": h["severity"],
                    "cvss": None,
                    "evidence": f"{row.get('src_ip')} -> {q} ({qtype})",
                })

    if not dns.empty and {"dns.rrname", "src_ip"}.issubset(dns.columns):
        dns["query"] = (dns["dns.rrname"].astype(str)
                        .str.lower().str.strip("."))
        dns["src"] = dns["src_ip"].astype(str)
        per_pair = (dns.groupby(["src", "query"]).size()
                    .reset_index(name="count"))
        per_q = (dns.groupby("query")["src"].nunique()
                 .reset_index(name="nuniq"))
        merged = per_pair.merge(per_q, on="query", how="left")
        flagged = merged[(merged["count"] >= 5)
                         & (merged["nuniq"] <= 3)]
        for _, f in flagged.iterrows():
            threats.append({
                "source": "suricata_logs",
                "indicator_type": "domain",
                "indicator": f["query"],
                "rule": "Frequent queries to rare domain",
                "severity": "High",
                "cvss": None,
                "evidence": f"src={f['src']}, count={f['count']}, "
                            f"unique_src={f['nuniq']}",
            })

    alerts = df[df["event_type"] == "alert"].copy()
    sev_map = {1: "High", 2: "Medium", 3: "Low"}
    if not alerts.empty and "alert.signature" in alerts.columns:
        for _, row in alerts.iterrows():
            sev_raw = row.get("alert.severity", 3)
            try:
                sev_int = int(sev_raw) if pd.notna(sev_raw) else 3
            except (TypeError, ValueError):
                sev_int = 3
            threats.append({
                "source": "suricata_logs",
                "indicator_type": "ip",
                "indicator": str(row.get("src_ip", "")),
                "rule": str(row.get("alert.signature", "")),
                "severity": sev_map.get(sev_int, "Low"),
                "cvss": None,
                "evidence": f"alert: {row.get('alert.signature')}",
            })

    return pd.DataFrame(threats, columns=THREAT_COLUMNS)


# ==========================================================
# ЭТАП 2. АНАЛИЗ ЧЕРЕЗ API
# ==========================================================
_VT_CACHE: dict[str, dict | None] = {}
_VULNERS_CLIENT: Any = None
_VL_CACHE: dict[str, list[dict]] = {}


def _load_mock(name: str) -> dict:
    """Загружает mock-фикстуру из data/api_mock/<name>."""
    p = MOCK / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def virustotal_lookup(ioc: str, mode: str, api_key: str,
                      timeout: int = 5) -> dict | None:
    """Запрашивает VirusTotal API; при ошибке — mock (в auto)."""
    if ioc in _VT_CACHE:
        return _VT_CACHE[ioc]
    if is_ip_literal(ioc) and is_private_ip(ioc):
        return None

    mock = _load_mock("vt_responses.json")

    def _mock(reason: str) -> dict | None:
        print(f"      {C.DIM}-> mock: {reason}{C.RESET}")
        return mock.get(ioc)

    if mode == "mock":
        return _VT_CACHE.setdefault(ioc, _mock("forced mock"))
    if not api_key:
        return _VT_CACHE.setdefault(ioc, _mock("нет ключа"))

    endpoint = "ip_addresses" if is_ip_literal(ioc) else "domains"
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/{endpoint}/{ioc}",
            headers={"x-apikey": api_key},
            timeout=timeout,
        )
        if r.status_code == 200:
            _VT_CACHE[ioc] = r.json()
        elif r.status_code == 404:
            _VT_CACHE[ioc] = None
        else:
            _VT_CACHE[ioc] = (
                _mock(f"HTTP {r.status_code}")
                if mode == "auto" else None
            )
    except requests.RequestException:
        _VT_CACHE[ioc] = _mock("ReadTimeout") if mode == "auto" else None
    return _VT_CACHE[ioc]


def _parse_vulners_vulns(vulns: list[dict]) -> list[dict]:
    """Нормализует список уязвимостей из ответа Vulners."""
    parsed = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cvss_val = 0.0

        cve_metrics = v.get("cvelistMetrics")
        if isinstance(cve_metrics, dict):
            for _, m in cve_metrics.items():
                if not isinstance(m, dict):
                    continue
                if "cvss3" in m and isinstance(m["cvss3"], dict):
                    try:
                        cvss_val = max(
                            cvss_val,
                            float(m["cvss3"].get("baseScore", 0.0) or 0.0),
                        )
                    except (ValueError, TypeError):
                        pass
                elif "cvss2" in m and isinstance(m["cvss2"], dict):
                    try:
                        cvss_val = max(
                            cvss_val,
                            float(m["cvss2"].get("baseScore", 0.0) or 0.0),
                        )
                    except (ValueError, TypeError):
                        pass

        if cvss_val == 0.0:
            for key in ("cvss", "cvss3", "cvss2"):
                raw = v.get(key)
                if isinstance(raw, (int, float)):
                    cvss_val = max(cvss_val, float(raw))
                elif isinstance(raw, str):
                    try:
                        cvss_val = max(cvss_val, float(raw))
                    except ValueError:
                        pass
                elif isinstance(raw, dict):
                    if "score" in raw:
                        try:
                            cvss_val = max(
                                cvss_val, float(raw["score"]))
                        except (ValueError, TypeError):
                            pass
                    elif "baseScore" in raw:
                        try:
                            cvss_val = max(
                                cvss_val, float(raw["baseScore"]))
                        except (ValueError, TypeError):
                            pass

        parsed.append({
            "id": v.get("id", ""),
            "cvss": cvss_val,
            "title": (v.get("title") or v.get("description")
                      or v.get("id") or "")[:200],
        })
    return parsed


def vulners_search(
    software: str, version: str, mode: str,
    api_key: str, timeout: int = 15,
) -> list[dict]:
    """Ищет уязвимости через SDK Vulners (audit.software)."""
    key = f"{software}:{version}"
    if key in _VL_CACHE:
        return _VL_CACHE[key]
    mock = _load_mock("vulners_responses.json")

    def _mock(reason: str) -> list[dict]:
        print(f"      {C.DIM}-> Vulners mock: {reason}{C.RESET}")
        return mock.get(key, [])

    if mode == "mock":
        return _VL_CACHE.setdefault(key, _mock("forced mock"))
    if not api_key or Vulners is None:
        return _VL_CACHE.setdefault(key, _mock("нет ключа/SDK"))

    global _VULNERS_CLIENT
    if _VULNERS_CLIENT is None:
        _VULNERS_CLIENT = Vulners(api_key=api_key)

    try:
        results = _VULNERS_CLIENT.audit.software(
            [{"product": software, "version": version}],
            cvelist_metrics=True,
        )
        parsed: list[dict] = []
        for entry in results:
            parsed.extend(
                _parse_vulners_vulns(entry.get("vulnerabilities", []))
            )
        print(f"      {C.DIM}-> Vulners SDK OK "
              f"({software}:{version}, {len(parsed)} записей){C.RESET}")
        _VL_CACHE[key] = parsed
        return parsed
    except Exception as e:
        err = type(e).__name__
        print(
            f"      {C.YEL}-> Vulners SDK error: "
            f"{err}{C.RESET}"
        )
        return _mock("Rate Limit / SDK error") if mode == "auto" else []


def analyze_api(
    base_threats: pd.DataFrame, inventory: list[dict],
    config: dict, env: dict,
) -> pd.DataFrame:
    """Анализирует угрозы через VirusTotal и Vulners."""
    api_cfg = config.get("api", {})
    mode = api_cfg.get("mode", "auto")
    vt_key = env.get("VIRUSTOTAL_API_KEY", "")
    vl_key = env.get("VULNERS_API_KEY", "")
    timeout = api_cfg.get("timeout", 15)
    threshold = float(config.get("cvss_threshold", 1.0))
    max_lookups = int(api_cfg.get("max_lookups", 10))

    api_threats: list[dict] = []

    if api_cfg.get("virustotal_enabled", True) and not base_threats.empty:
        mask = base_threats["indicator_type"].isin(["domain", "ip"])
        raw_iocs = (base_threats.loc[mask, "indicator"]
                    .dropna().astype(str).unique().tolist())
        iocs = [x for x in raw_iocs
                if not (is_ip_literal(x) and is_private_ip(x))]
        domains = [x for x in iocs if not is_ip_literal(x)]
        public_ips = [x for x in iocs if is_ip_literal(x)]
        iocs = (domains + public_ips)[:max_lookups]

        print(f"  {C.CYN}[VT]{C.RESET} к проверке: "
              f"{len(iocs)} индикаторов (лимит {max_lookups})")
        for i, ioc in enumerate(iocs, 1):
            print(f"    [{i}/{len(iocs)}] VT -> {ioc}")
            res = virustotal_lookup(ioc, mode, vt_key, timeout)
            if not res:
                continue
            stats = (res.get("data", {}).get("attributes", {})
                     .get("last_analysis_stats", {}))
            mal = int(stats.get("malicious", 0))
            sus = int(stats.get("suspicious", 0))
            if mal + sus == 0:
                continue
            if mal >= 10:
                sev = "Critical"
            elif mal >= 3:
                sev = "High"
            else:
                sev = "Medium"
            api_threats.append({
                "source": "virustotal",
                "indicator_type": ("ip" if is_ip_literal(ioc)
                                   else "domain"),
                "indicator": ioc,
                "rule": f"VT: {mal} malicious / {sus} suspicious",
                "severity": sev,
                "cvss": None,
                "evidence": json.dumps(stats, ensure_ascii=False)[:200],
            })

    if api_cfg.get("vulners_enabled", True) and inventory:
        for item in inventory:
            sw = str(item.get("software", "")).strip()
            ver = str(item.get("version", "")).strip()
            if not sw or not ver:
                continue
            time.sleep(6)  # безопасная пауза для бесплатного тарифа
            vulns = vulners_search(sw, ver, mode, vl_key, timeout)
            for v in vulns:
                raw_cvss = v.get("cvss")
                cvss = float(raw_cvss) if raw_cvss is not None else 0.0
                if cvss < threshold:
                    continue
                api_threats.append({
                    "source": "vulners",
                    "indicator_type": "software",
                    "indicator": f"{sw}:{ver}@{item.get('host', '')}",
                    "rule": v.get("id", "unknown"),
                    "severity": severity_from_cvss(cvss),
                    "cvss": cvss,
                    "evidence": (v.get("title") or "")[:200],
                })

    return pd.DataFrame(api_threats, columns=THREAT_COLUMNS)


# ==========================================================
# ЭТАП 3. РЕАГИРОВАНИЕ
# ==========================================================
def print_block_banner(
    ip: str, rule: str, severity: str, cvss: float | None,
) -> None:
    """Печатает красочный баннер о блокировке IP."""
    bar = "█" * 68
    rec = get_recommendation(rule, severity, cvss)

    print(f"\n{C.RED}{C.BOLD}{bar}{C.RESET}")
    print(f"{C.RED}{C.BOLD}  [!]  БЛОКИРОВКА IP-АДРЕСА  [!]{C.RESET}")
    print(f"{C.RED}{bar}{C.RESET}")
    print(f"  {C.CYN}IP-адрес:{C.RESET}     "
          f"{C.BOLD}{C.RED}{ip}{C.RESET}")
    print(f"  {C.CYN}Правило:{C.RESET}      {rule}")
    print(f"  {C.CYN}Важность:{C.RESET}     "
          f"{colored_severity(severity)}")
    if cvss is not None:
        print(f"  {C.CYN}CVSS:{C.RESET}         {cvss:.1f}")
    print(f"  {C.CYN}Действие:{C.RESET}     {C.GRN}"
          f"Добавлен в blocklist.csv{C.RESET}")
    print(f"  {C.CYN}Рекомендация:{C.RESET} {rec}")
    print(f"{C.RED}{bar}{C.RESET}\n")


def respond(threats: pd.DataFrame, config: dict) -> list[dict]:
    """Имитирует реагирование: блокировка IP/доменов + уведомления."""
    threshold = float(config.get("cvss_threshold", 1.0))
    high_blocks = bool(config.get("high_severity_blocks", True))
    blocklist_path = OUT / "blocklist.csv"

    existing_ips: set[str] = set()
    existing_rows: list[dict] = []
    if blocklist_path.exists():
        try:
            old = pd.read_csv(blocklist_path)
            if "ip" in old.columns:
                existing_rows = old.to_dict(orient="records")
                existing_ips = set(old["ip"].astype(str))
        except Exception:
            pass

    actions: list[dict] = []
    new_blocks: list[dict] = []
    just_blocked: set[str] = set()

    if threats.empty:
        print(f"{C.YEL}[i]{C.RESET} Реагирование: угроз нет")
        return actions

    for _, row in threats.iterrows():
        sev = str(row.get("severity", "Low"))
        raw_cvss = row.get("cvss")
        cvss_val = (float(raw_cvss)
                    if (raw_cvss is not None and pd.notna(raw_cvss))
                    else None)

        trigger = False
        if cvss_val is not None and cvss_val >= threshold:
            trigger = True
        if high_blocks and sev in {"High", "Critical"}:
            trigger = True
        if not trigger:
            continue

        rule = str(row["rule"])
        rec = get_recommendation(rule, sev, cvss_val)
        action = {
            "indicator": row["indicator"],
            "indicator_type": row["indicator_type"],
            "rule": rule,
            "severity": sev,
            "cvss": cvss_val,
            "action": "notification",
            "recommendation": rec,
        }

        # Имитация блокировки: IP -> баннер + CSV, домен -> только CSV
        ind = str(row["indicator"])
        is_new = (ind not in existing_ips and ind not in just_blocked)
        if is_new:
            if row["indicator_type"] == "ip":
                print_block_banner(ind, rule, sev, cvss_val)
                new_blocks.append({
                    "ip": ind, "reason": rule,
                    "severity": sev, "timestamp": utc_now_iso(),
                })
                just_blocked.add(ind)
                action["action"] = "blocked"
            elif row["indicator_type"] == "domain":
                new_blocks.append({
                    "ip": ind, "reason": rule,
                    "severity": sev, "timestamp": utc_now_iso(),
                })
                just_blocked.add(ind)
                action["action"] = "blocked(domain)"

        actions.append(action)

    if new_blocks:
        pd.DataFrame(existing_rows + new_blocks).to_csv(
            blocklist_path, index=False, encoding="utf-8-sig",
        )
        print(f"\n{C.RED}{C.BOLD}{'─' * 68}{C.RESET}")
        print(f"{C.RED}{C.BOLD}  ЗАБЛОКИРОВАНО НОВЫХ "
              f"IP/DNS-имен: {len(new_blocks)}{C.RESET}")
        print(f"{C.RED}{C.BOLD}{'─' * 68}{C.RESET}")
        for b in new_blocks:
            print(f"  {C.RED}•{C.RESET} {C.BOLD}{b['ip']}{C.RESET} "
                  f"({b['severity']}) — {b['reason']}")
        print(f"{C.DIM}  → сохранено в {blocklist_path}{C.RESET}\n")

    return actions


class Notifier:
    """Отправляет уведомления о найденных угрозах."""

    def __init__(self, config: dict, env: dict):
        smtp = config.get("smtp", {})
        self.smtp = {
            "enabled": bool(
                smtp.get("enabled", False) or env.get("SMTP_HOST")),
            "host": env.get("SMTP_HOST") or smtp.get("host", ""),
            "port": int(env.get("SMTP_PORT") or smtp.get("port", 465)),
            "use_tls": bool(smtp.get("use_tls", True)),
            "from": env.get("SMTP_FROM") or smtp.get("from", ""),
            "to": env.get("SMTP_TO") or smtp.get("to", ""),
            "user": env.get("SMTP_USER") or smtp.get("user", ""),
            "password": env.get("SMTP_PASSWORD")
                        or smtp.get("password", ""),
        }

    def notify(self, actions: list[dict]) -> None:
        """Отправляет уведомления в консоль и (если настроено) на email."""
        if not actions:
            print(f"{C.YEL}[NOTIFY]{C.RESET} "
                  f"Событий для уведомления нет")
            return
        self._console(actions)
        if self.smtp["enabled"] and self.smtp["host"]:
            self._email(actions)

    @staticmethod
    def _console(actions: list[dict]) -> None:
        """Выводит список действий в консоль."""
        print(f"\n{C.BOLD}{C.CYN}[NOTIFY]{C.RESET} "
              f"Событий для реагирования: "
              f"{C.BOLD}{len(actions)}{C.RESET}")
        for a in actions[:30]:
            cvss = (f" {C.DIM}CVSS={a['cvss']:.1f}{C.RESET}"
                    if a.get("cvss") is not None else "")
            act_color = (C.RED if a["action"] == "blocked"
                         else C.YEL)
            print(f"  [{colored_severity(a['severity'])}] "
                  f"{C.CYN}{a['indicator_type']}{C.RESET}"
                  f"={a['indicator']}")
            print(f"      {C.DIM}правило:{C.RESET} {a['rule']} "
                  f"{C.DIM}действие:{C.RESET} "
                  f"{act_color}{a['action']}{C.RESET}{cvss}")
            if a.get("recommendation"):
                print(f"      {C.GRN}→ рекомендация:{C.RESET} "
                      f"{a['recommendation']}")
        if len(actions) > 30:
            print(f"  {C.DIM}... и ещё "
                  f"{len(actions) - 30}{C.RESET}")

    def _email(self, actions: list[dict]) -> None:
        """Отправляет письмо со списком угроз через SMTP."""
        s = self.smtp
        try:
            msg = MIMEMultipart()
            msg["From"], msg["To"] = s["from"], s["to"]
            msg["Subject"] = f"[Threat Monitor] {len(actions)} событий"
            lines = []
            for a in actions:
                line = (f"[{a['severity']}] "
                        f"{a['indicator_type']}={a['indicator']} "
                        f"| {a['rule']} | action={a['action']}")
                if a.get("recommendation"):
                    line += f"\n    → {a['recommendation']}"
                lines.append(line)
            msg.attach(MIMEText("\n".join(lines), "plain", "utf-8"))
            if s["port"] == 465:
                with smtplib.SMTP_SSL(
                    s["host"], s["port"], timeout=15,
                ) as srv:
                    if s["user"] and s["password"]:
                        srv.login(s["user"], s["password"])
                    srv.send_message(msg)
            else:
                with smtplib.SMTP(
                    s["host"], s["port"], timeout=15,
                ) as srv:
                    if s["use_tls"]:
                        srv.starttls()
                    if s["user"] and s["password"]:
                        srv.login(s["user"], s["password"])
                    srv.send_message(msg)
            print(f"{C.GRN}[EMAIL]{C.RESET} "
                  f"Отправлено на {s['to']}")
        except Exception as e:
            print(f"{C.RED}[EMAIL]{C.RESET} Ошибка "
                  f"({type(e).__name__}: {e}) — "
                  f"уведомления выведены в консоль")


# ==========================================================
# ЭТАП 4. ОТЧЁТЫ И ВИЗУАЛИЗАЦИЯ
# ==========================================================
def export_reports(
    threats: pd.DataFrame, actions: list[dict], config: dict,
) -> None:
    """Сохраняет report.json и report.csv в output/."""
    summary = {
        "generated_at": utc_now_iso(),
        "total_threats": int(len(threats)),
        "by_source": (threats.groupby("source").size().to_dict()
                      if not threats.empty else {}),
        "by_severity": (threats.groupby("severity").size().to_dict()
                        if not threats.empty else {}),
        "response_actions": len(actions),
        "cvss_threshold": config.get("cvss_threshold", 1.0),
    }
    report = {
        "summary": summary,
        "threats": (threats.to_dict(orient="records")
                    if not threats.empty else []),
        "actions": actions,
    }
    (OUT / "report.json").write_text(
        json.dumps(report, ensure_ascii=False,
                   indent=2, default=str),
        encoding="utf-8",
    )
    threats.to_csv(OUT / "report.csv",
                   index=False, encoding="utf-8-sig")
    print(f"{C.GRN}[i]{C.RESET} Отчёты сохранены в {OUT}")


def plot_cvss_distribution(threats: pd.DataFrame) -> None:
    """Строит гистограмму CVSS или топ-5 индикаторов (fallback)."""
    fig, ax = plt.subplots(figsize=(10, 6))
    cvss = (threats["cvss"].dropna().astype(float)
            if not threats.empty and "cvss" in threats.columns
            else pd.Series(dtype=float))

    if not cvss.empty:
        out_path = OUT / "cvss_distribution.png"
        bins = [i * 1.0 for i in range(11)]
        ax.hist(cvss, bins=bins, edgecolor="black",
                color="steelblue", alpha=0.85)
        ax.axvline(7.0, color="orange",
                   linestyle="--", label="High (7.0)")
        ax.axvline(9.0, color="red",
                   linestyle="--", label="Critical (9.0)")
        ax.set_xlabel("CVSS Score")
        ax.set_ylabel("Количество уязвимостей")
        ax.set_title(f"Распределение CVSS-баллов (n={len(cvss)})")
        ax.legend()
        ax.grid(alpha=0.3)
        ax.set_xticks(range(0, 11))
    else:
        out_path = OUT / "top5_indicators.png"
        if not threats.empty and "indicator" in threats.columns:
            ip_threats = threats[threats["indicator_type"] == "ip"]
            source_df = (ip_threats if not ip_threats.empty
                         else threats)
            top = source_df["indicator"].value_counts().head(5)
            if not top.empty:
                sns.barplot(x=top.values, y=top.index, ax=ax,
                            hue=top.index, palette="Reds_r",
                            legend=False)
                ax.set_title("Топ-5 индикаторов по числу "
                             "срабатываний\n(CVSS-данных нет)")
                ax.set_xlabel("Количество срабатываний")
                ax.set_ylabel("IP / Домен")
                for i, v in enumerate(top.values):
                    ax.text(v, i, f" {v}",
                            va="center", fontweight="bold")
            else:
                ax.text(0.5, 0.5, "Нет данных",
                        ha="center", va="center", fontsize=13)
                ax.set_axis_off()
        else:
            ax.text(0.5, 0.5, "Нет данных",
                    ha="center", va="center", fontsize=13)
            ax.set_axis_off()

    fig.tight_layout()
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"{C.GRN}[i]{C.RESET} График сохранён: {out_path}")


# ==========================================================
# КОНВЕЙЕР (Этапы 1–4)
# ==========================================================
def run_pipeline(
    config: dict, env: dict,
    source_choice: str, mode_choice: str,
) -> None:
    """Единый конвейер: логи -> API -> реагирование -> отчёты."""
    if source_choice == "1":
        log_path = LOGS / "suricata_synthetic.json"
        inv_path = INV / "software.json"
        generate_synthetic_eve(log_path)
        generate_software_inventory(inv_path)
    else:
        raw = input("Путь к JSON-файлу логов: ").strip()
        log_path = Path(raw)
        inv_path = INV / "software.json"

    if not log_path.exists():
        print(f"{C.RED}[!] Файл не найден: {log_path}{C.RESET}")
        return

    config["api"]["mode"] = {
        "1": "auto", "2": "mock", "3": "real",
    }[mode_choice]
    print(f"{C.CYN}[i]{C.RESET} "
          f"Режим API: {config['api']['mode']}")

    print(f"\n{C.BOLD}[1/5]{C.RESET} Загрузка логов...")
    df = load_events(log_path)

    print(f"{C.BOLD}[2/5]{C.RESET} Анализ логов...")
    log_threats = analyze_logs(df)
    print(f"  Угроз по логам: "
          f"{C.BOLD}{len(log_threats)}{C.RESET}")

    print(f"{C.BOLD}[3/5]{C.RESET} Анализ через API...")
    inventory = (json.loads(inv_path.read_text(encoding="utf-8"))
                 if inv_path.exists() else [])
    api_threats = analyze_api(log_threats, inventory, config, env)
    print(f"  Угроз по API: {C.BOLD}{len(api_threats)}{C.RESET}")

    threats = (pd.concat([log_threats, api_threats],
                         ignore_index=True)
               if not (log_threats.empty and api_threats.empty)
               else pd.DataFrame(columns=THREAT_COLUMNS))
    print(f"  Всего угроз: "
          f"{C.BOLD}{C.YEL}{len(threats)}{C.RESET}")

    print(f"{C.BOLD}[4/5]{C.RESET} Реагирование...")
    actions = respond(threats, config)
    Notifier(config, env).notify(actions)

    print(f"{C.BOLD}[5/5]{C.RESET} Отчёты и график...")
    export_reports(threats, actions, config)
    plot_cvss_distribution(threats)
    print(f"\n{C.GRN}{C.BOLD}[OK]{C.RESET} "
          f"Готово. Артефакты в: {OUT}")


# ==========================================================
# ИНТЕРАКТИВНОЕ МЕНЮ
# ==========================================================
def _ask(prompt: str, options: set[str]) -> str:
    """Запрашивает ввод, пока он не попадёт в options."""
    while True:
        ans = input(prompt).strip()
        if ans in options:
            return ans
        print(f"{C.YEL}Некорректный ввод. Допустимо: "
              f"{', '.join(sorted(options))}{C.RESET}")


def _print_header(title: str) -> None:
    """Печатает заголовок раздела меню."""
    bar = "═" * 68
    print(f"\n{C.CYN}{bar}{C.RESET}")
    print(f"{C.CYN}{C.BOLD}  {title}{C.RESET}")
    print(f"{C.CYN}{bar}{C.RESET}")


def menu_settings(config: dict) -> None:
    """Интерактивное меню настройки config.json."""
    while True:
        api = config.setdefault("api", {})
        _print_header("Настройки анализа (config.json)")
        rows = [
            ("1", "cvss_threshold",
             config.get("cvss_threshold", 1.0)),
            ("2", "high_severity_blocks",
             config.get("high_severity_blocks", True)),
            ("3", "api.mode", api.get("mode", "auto")),
            ("4", "api.max_lookups", api.get("max_lookups", 10)),
            ("5", "api.timeout", api.get("timeout", 15)),
            ("6", "api.virustotal_enabled",
             api.get("virustotal_enabled", True)),
            ("7", "api.vulners_enabled",
             api.get("vulners_enabled", True)),
        ]
        for num, name, val in rows:
            print(f"  [{num}] {name:<24} = "
                  f"{C.YEL}{val}{C.RESET}")
        print("  [0] Назад")

        c = _ask("\nВыбор: ",
                 {"0", "1", "2", "3", "4", "5", "6", "7"})
        if c == "0":
            save_config(config)
            print(f"{C.GRN}[i]{C.RESET} "
                  f"Сохранено в config.json")
            return
        try:
            if c == "1":
                v = float(
                    input("  cvss_threshold (0-10): ").strip())
                config["cvss_threshold"] = v
            elif c == "2":
                v = input(
                    "  high_severity_blocks (true/false): "
                ).strip().lower()
                config["high_severity_blocks"] = (v == "true")
            elif c == "3":
                v = input(
                    "  api.mode (auto/mock/real): ").strip().lower()
                if v in {"auto", "mock", "real"}:
                    api["mode"] = v
                else:
                    print(f"{C.YEL}[!] Ожидается "
                          f"auto/mock/real{C.RESET}")
            elif c == "4":
                api["max_lookups"] = int(
                    input("  max_lookups (1-50): ").strip())
            elif c == "5":
                api["timeout"] = int(
                    input("  timeout сек (5-60): ").strip())
            elif c == "6":
                v = input(
                    "  virustotal_enabled (true/false): "
                ).strip().lower()
                api["virustotal_enabled"] = (v == "true")
            elif c == "7":
                v = input(
                    "  vulners_enabled (true/false): "
                ).strip().lower()
                api["vulners_enabled"] = (v == "true")
        except ValueError:
            print(f"{C.RED}[!] Неверное значение{C.RESET}")


def menu_api_keys(env: dict) -> None:
    """Интерактивное меню управления API-ключами."""
    while True:
        _print_header("API-ключи (.env)")
        vt = _mask_secret(env.get("VIRUSTOTAL_API_KEY", ""))
        vl = _mask_secret(env.get("VULNERS_API_KEY", ""))
        print(f"  [1] VIRUSTOTAL_API_KEY = {C.YEL}{vt}{C.RESET}")
        print(f"  [2] VULNERS_API_KEY    = {C.YEL}{vl}{C.RESET}")
        print("  [3] Очистить оба ключа")
        print("  [0] Назад")

        c = _ask("\nВыбор: ", {"0", "1", "2", "3"})
        if c == "0":
            save_env(env)
            print(f"{C.GRN}[i]{C.RESET} Сохранено в .env")
            return
        if c == "1":
            env["VIRUSTOTAL_API_KEY"] = input(
                "  VIRUSTOTAL_API_KEY: ").strip()
        elif c == "2":
            env["VULNERS_API_KEY"] = input(
                "  VULNERS_API_KEY: ").strip()
        elif c == "3":
            env["VIRUSTOTAL_API_KEY"] = ""
            env["VULNERS_API_KEY"] = ""


def menu_email(env: dict, config: dict) -> None:
    """Интерактивное меню настройки SMTP."""
    while True:
        _print_header("Настройки почты (.env)")
        keys = ["SMTP_HOST", "SMTP_PORT", "SMTP_USER",
                "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TO"]
        for key in keys:
            val = env.get(key, "")
            if key == "SMTP_PASSWORD" and val:
                val = "*" * len(val)
            print(f"  [{key}] = "
                  f"{C.YEL}{val or 'не задан'}{C.RESET}")
        print("  [7] Отправить тестовое письмо")
        print("  [0] Назад")

        c = _ask(
            "\nВыбор ключа или действие: ",
            {"0", "7", "SMTP_HOST", "SMTP_PORT", "SMTP_USER",
             "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TO"},
        )
        if c == "0":
            save_env(env)
            print(f"{C.GRN}[i]{C.RESET} Сохранено в .env")
            return
        if c == "7":
            _test_email(env)
            continue
        new_val = input(f"  {c}: ").strip()
        env[c] = new_val


def _test_email(env: dict) -> None:
    """Отправляет тестовое письмо для проверки SMTP-настроек."""
    host = env.get("SMTP_HOST", "")
    port = int(env.get("SMTP_PORT") or 465)
    user = env.get("SMTP_USER", "")
    password = env.get("SMTP_PASSWORD", "")
    sender = env.get("SMTP_FROM", "")
    to = env.get("SMTP_TO", "")
    if not all([host, user, password, sender, to]):
        print(f"{C.RED}[!] Заполните все SMTP-поля{C.RESET}")
        return
    try:
        msg = MIMEMultipart()
        msg["From"], msg["To"] = sender, to
        msg["Subject"] = "[Threat Monitor] Тестовое письмо"
        body = "Проверка SMTP-настроек. Всё работает!"
        msg.attach(MIMEText(body, "plain", "utf-8"))
        if port == 465:
            with smtplib.SMTP_SSL(
                host, port, timeout=15,
            ) as srv:
                srv.login(user, password)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as srv:
                srv.starttls()
                srv.login(user, password)
                srv.send_message(msg)
        print(f"{C.GRN}[OK]{C.RESET} "
              f"Тестовое письмо отправлено на {to}")
    except Exception as e:
        print(f"{C.RED}[!] Ошибка: "
              f"{type(e).__name__}: {e}{C.RESET}")


def main_menu() -> None:
    """Главное меню приложения."""
    while True:
        config = load_config()
        env = load_env()

        _print_header("Threat Monitor — Главное меню")
        menu_items = [
            (C.GRN, "1", "▶  Запустить мониторинг (полный конвейер)"),
            (C.CYN, "2", "⚙  Настройки анализа (config.json)"),
            (C.CYN, "3", "[K] API-ключи (.env)"),
            (C.CYN, "4", "✉  Настройки почты (.env)"),
            (C.CYN, "5", "[D] Открыть папку с отчётами"),
            (C.DIM, "0", "Выход"),
        ]
        for color, num, label in menu_items:
            print(f"  {color}[{num}]{C.RESET}  {label}")
        print(f"{C.CYN}{'─' * 68}{C.RESET}")

        c = _ask("Выбор: ", {"0", "1", "2", "3", "4", "5"})

        if c == "0":
            print(f"{C.GRN}До встречи!{C.RESET}")
            return

        if c == "1":
            print("\nИсточник логов:")
            print("  1 - сгенерировать синтетику (Suricata EVE)")
            print("  2 - загрузить свой JSON (EVE-подобный)")
            src = _ask("Введите 1 или 2: ", {"1", "2"})

            print("\nРежим API:")
            print("  1 - auto (real -> mock при ошибке)")
            print("  2 - mock (только фикстуры)")
            print("  3 - real (только реальные вызовы)")
            mode = _ask("Введите 1, 2 или 3: ", {"1", "2", "3"})

            run_pipeline(config, env, src, mode)

        elif c == "2":
            menu_settings(config)
        elif c == "3":
            menu_api_keys(env)
        elif c == "4":
            menu_email(env, config)
        elif c == "5":
            ensure_dirs()
            try:
                if os.name == "nt":
                    os.startfile(OUT)  # type: ignore[attr-defined]
                else:
                    print(f"Откройте вручную: {OUT}")
            except Exception:
                print(f"Откройте вручную: {OUT}")

        input(f"\n{C.DIM}Нажмите Enter, "
              f"чтобы вернуться в меню...{C.RESET}")


if __name__ == "__main__":
    _configure_windows_console()
    try:
        ensure_dirs()
        main_menu()
    except KeyboardInterrupt:
        print(f"\n{C.YEL}Прервано пользователем.{C.RESET}")
        sys.exit(0)