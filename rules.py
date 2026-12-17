"""rules.py — настраиваемые правила детекции и оценки риска.

Все пороги, паттерны и веса берутся из config.json (секции ``rules``,
``risk_weights``, ``risk_level_thresholds``). Если config.json
отсутствует или неполный — используются значения по умолчанию
(``RULES_DEFAULTS``, ``RISK_WEIGHTS_DEFAULT``,
``RISK_LEVEL_THRESHOLDS_DEFAULT``).

Модуль содержит только чистые функции без побочных эффектов — их легко
тестировать и переиспользовать в базовом и усиленном скриптах.
"""
from __future__ import annotations

import math
import re
from collections import Counter

# ==========================================================
# ДЕФОЛТНЫЕ ЗНАЧЕНИЯ (совпадают с прежними хардкодами)
# ==========================================================
RULES_DEFAULTS: dict = {
    "dns": {
        "dga_min_label_len": 12,
        "dga_min_entropy": 3.5,
        "long_domain_len": 40,
        "deep_subdomain_dots": 5,
        "freq_min_count": 5,
        "freq_max_unique_src": 3,
        "suspicious_tlds": [
            "ru", "cn", "tk", "top", "xyz", "zip", "work", "click",
            "download", "review", "country", "gq", "ml", "cf",
        ],
        "oob_pattern": (
            "(?i)(dnslog|burpcollab|ngrok|interactsh|"
            "canarytokens|ceye)"
        ),
    },
    "suricata_alert_severity_map": {
        "1": "High", "2": "Medium", "3": "Low",
    },
    "virustotal": {
        "high_malicious": 3,
        "critical_malicious": 10,
    },
}

RISK_WEIGHTS_DEFAULT: dict = {
    "cvss": 0.70,
    "vt": 0.20,
    "freq": 0.10,
}

RISK_LEVEL_THRESHOLDS_DEFAULT: dict = {
    "critical": 8.5,
    "high": 6.5,
    "medium": 4.0,
}


# ==========================================================
# УТИЛИТЫ
# ==========================================================
def _merge(base: dict, over: dict | None) -> dict:
    """Рекурсивный merge: значения из over перекрывают base."""
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def get_rules(config: dict | None) -> dict:
    """Вернуть полный словарь правил (с дефолтами).

    Args:
        config: содержимое config.json (или None).

    Returns:
        Словарь с секциями ``dns``, ``suricata_alert_severity_map``,
        ``virustotal``.
    """
    if not config:
        return _merge(RULES_DEFAULTS, {})
    return _merge(RULES_DEFAULTS, config.get("rules"))


def get_risk_weights(config: dict | None) -> dict:
    """Веса для risk_score (с дефолтами)."""
    if not config:
        return dict(RISK_WEIGHTS_DEFAULT)
    return _merge(RISK_WEIGHTS_DEFAULT, config.get("risk_weights"))


def get_risk_thresholds(config: dict | None) -> dict:
    """Пороги уровней риска (с дефолтами)."""
    if not config:
        return dict(RISK_LEVEL_THRESHOLDS_DEFAULT)
    return _merge(RISK_LEVEL_THRESHOLDS_DEFAULT,
                  config.get("risk_level_thresholds"))


# ==========================================================
# DNS-ЭВРИСТИКИ
# ==========================================================
def shannon(s: str) -> float:
    """Энтропия Шеннона строки (бит/символ)."""
    if not s:
        return 0.0
    c, n = Counter(s), len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def classify_dns_query(
    q: str, qtype: str, rules: dict | None = None,
) -> list[dict]:
    """Применяет DNS-эвристики к одному запросу.

    Args:
        q: домен (в нижнем регистре, без завершающей точки).
        qtype: тип запроса (``A``, ``TXT``, …).
        rules: секция ``rules`` из config (или полный результат
            ``get_rules``). Если None — используются дефолты.

    Returns:
        Список сработавших правил: ``{"category": str, "severity": str}``.
    """
    r = _merge(RULES_DEFAULTS, rules) if rules else RULES_DEFAULTS
    dns_rules = r["dns"]

    dga_len = dns_rules["dga_min_label_len"]
    dga_ent = dns_rules["dga_min_entropy"]
    long_len = dns_rules["long_domain_len"]
    deep_dots = dns_rules["deep_subdomain_dots"]
    tlds = set(dns_rules["suspicious_tlds"])
    oob_re = re.compile(dns_rules["oob_pattern"])

    if not q:
        return []

    hits: list[dict] = []
    labels = [x for x in q.split(".") if x]

    if len(q) > long_len:
        hits.append({"category": "Long domain name",
                     "severity": "Medium"})
    if q.count(".") >= deep_dots:
        hits.append({"category": "Deep subdomain", "severity": "Medium"})
    if labels and len(labels[0]) > dga_len and shannon(labels[0]) > dga_ent:
        hits.append({"category": "High-entropy label (DGA)",
                     "severity": "High"})
    if q.rsplit(".", 1)[-1] in tlds:
        hits.append({"category": "Suspicious TLD", "severity": "Medium"})
    if oob_re.search(q):
        hits.append({"category": "OOB / C2 service", "severity": "High"})
    if qtype.upper() == "TXT" and len(q) > 25:
        hits.append({"category": "Unusual TXT query",
                     "severity": "Medium"})
    return hits


def add_dns_frequency_rule(
    dns_df, rules: dict | None = None,
) -> list[dict]:
    """Находит частые обращения к редким доменам (beaconing).

    Args:
        dns_df: DataFrame с колонками ``dns.rrname`` и ``src_ip``.
        rules: секция ``rules`` (или результат ``get_rules``).

    Returns:
        Список срабатываний: ``{"category", "severity", "indicator",
        "evidence"}``. Для совместимости с ``analyze_logs`` формат
        совпадает с другими эвристиками.
    """
    r = _merge(RULES_DEFAULTS, rules) if rules else RULES_DEFAULTS
    dns_rules = r["dns"]
    min_count = dns_rules["freq_min_count"]
    max_unique_src = dns_rules["freq_max_unique_src"]

    if dns_df.empty or not {"dns.rrname", "src_ip"}.issubset(
            dns_df.columns):
        return []

    dns = dns_df.copy()
    dns["query"] = (dns["dns.rrname"].astype(str)
                    .str.lower().str.strip("."))
    dns["src"] = dns["src_ip"].astype(str)

    per_pair = (dns.groupby(["src", "query"]).size()
                .reset_index(name="count"))
    per_q = (dns.groupby("query")["src"].nunique()
             .reset_index(name="nuniq"))
    merged = per_pair.merge(per_q, on="query", how="left")
    flagged = merged[(merged["count"] >= min_count)
                     & (merged["nuniq"] <= max_unique_src)]

    hits: list[dict] = []
    for _, f in flagged.iterrows():
        hits.append({
            "category": "Frequent queries to rare domain",
            "severity": "High",
            "indicator": f["query"],
            "evidence": (f"src={f['src']}, count={f['count']}, "
                         f"unique_src={f['nuniq']}"),
        })
    return hits


# ==========================================================
# SURICATA ALERT
# ==========================================================
def classify_suricata_alert(
    sev_raw, rules: dict | None = None,
) -> str:
    """Возвращает severity для alert-события Suricata.

    Args:
        sev_raw: числовое значение из лога (обычно 1/2/3) или None.
        rules: секция ``rules``.

    Returns:
        ``High`` / ``Medium`` / ``Low`` (fallback — ``Low``).
    """
    r = _merge(RULES_DEFAULTS, rules) if rules else RULES_DEFAULTS
    mapping = r["suricata_alert_severity_map"]
    try:
        sev_int = int(sev_raw) if sev_raw is not None else 3
    except (TypeError, ValueError):
        sev_int = 3
    return mapping.get(str(sev_int), "Low")


# ==========================================================
# VIRUSTOTAL
# ==========================================================
def classify_virustotal(
    malicious: int, suspicious: int, rules: dict | None = None,
) -> str | None:
    """Определяет severity по статистике VirusTotal.

    Returns:
        ``Critical`` / ``High`` / ``Medium`` / ``None`` (если
        детекций нет — не флагать).
    """
    r = _merge(RULES_DEFAULTS, rules) if rules else RULES_DEFAULTS
    vt = r["virustotal"]
    mal = int(malicious or 0)
    sus = int(suspicious or 0)
    if mal + sus == 0:
        return None
    if mal >= vt["critical_malicious"]:
        return "Critical"
    if mal >= vt["high_malicious"]:
        return "High"
    return "Medium"


# ==========================================================
# CVSS → SEVERITY
# ==========================================================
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


# ==========================================================
# RISK SCORE
# ==========================================================
def calculate_risk_score(
    cvss, vt_malicious, freq, weights: dict | None = None,
) -> float:
    """risk_score ∈ [0, 10]:

        score = w_cvss · cvss
              + w_vt   · (min(vt, 20) / 20) · 10
              + w_freq · (min(freq, 10) / 10) · 10
    """
    w = weights if weights else RISK_WEIGHTS_DEFAULT

    if cvss is None:
        cv = 0.0
    else:
        try:
            cv = float(cvss)
            if math.isnan(cv):
                cv = 0.0
        except (TypeError, ValueError):
            cv = 0.0
    cv = max(0.0, min(cv, 10.0))

    vt = max(0, int(vt_malicious or 0))
    vt_scaled = min(vt, 20) / 20.0 * 10.0

    fq = max(0, int(freq or 0))
    fq_scaled = min(fq, 10) / 10.0 * 10.0

    score = (
        w.get("cvss", 0.70) * cv
        + w.get("vt", 0.20) * vt_scaled
        + w.get("freq", 0.10) * fq_scaled
    )
    return round(max(0.0, min(score, 10.0)), 2)


def classify_risk_level(
    score: float, thresholds: dict | None = None,
) -> str:
    """score → уровень: ``low`` / ``medium`` / ``high`` / ``critical``."""
    t = thresholds if thresholds else RISK_LEVEL_THRESHOLDS_DEFAULT
    if score >= t.get("critical", 8.5):
        return "critical"
    if score >= t.get("high", 6.5):
        return "high"
    if score >= t.get("medium", 4.0):
        return "medium"
    return "low"


def response_action_for_level(level: str) -> str:
    """Действие по уровню риска.

    ``critical`` → блокировка + уведомление;
    ``high`` / ``medium`` → уведомление;
    ``low`` → только журнал.
    """
    return {
        "critical": "block+notify",
        "high": "notify",
        "medium": "notify",
        "low": "log",
    }.get(level, "log")