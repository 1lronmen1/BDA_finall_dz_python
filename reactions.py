"""reactions.py — реагирование на угрозы: два режима и несколько backend'ов.

Режимы (``config["reaction"]["mode"]``):
    * ``mock``  — имитация: только запись в blocklist.csv и лог;
    * ``real``  — реальная блокировка через выбранный backend.

Backend'ы (``config["reaction"]["backend"]``, используется только при
``mode == "real"``):
    * ``netsh``    — Windows Firewall: ``netsh advfirewall firewall add rule``;
    * ``iptables`` — Linux: ``iptables -A <chain> -s <ip> -j DROP``;
    * ``api``      — HTTP POST на ``reaction.api_url`` (имитация вызова
                     API фаервола);
    * ``none``     — блокировка отключена.

При любой ошибке backend'а (нет прав, timeout, недоступен API) — сообщение
в лог, fallback в mock (CSV всё равно пишется), скрипт не падает.

Публичная функция для вызова:
    dispatch_block(ip, rule, severity, config) -> dict
Возвращает:
    {"blocked": bool, "backend": str, "note": str}
"""
from __future__ import annotations

import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import requests


_BASE = Path(__file__).resolve().parent
OUT = _BASE / "output"


def utc_now_iso() -> str:
    """Текущее UTC-время в ISO-формате (как в siem_soar_lite)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


logger = logging.getLogger("reactions")

# Таймаут одного вызова backend'а (секунды).
BACKEND_TIMEOUT = 15


# ==========================================================
# ВСПОМОГАТЕЛЬНОЕ
# ==========================================================
def _blocklist_path(config: dict | None) -> Path:
    """Путь к blocklist.csv.

    По умолчанию — ``output/blocklist.csv``. Можно переопределить через
    ``config["reaction"]["blocklist_path"]`` (используется в тестах,
    чтобы не трогать рабочий файл).
    """
    if config:
        override = (config.get("reaction") or {}).get("blocklist_path")
        if override:
            return Path(override)
    return OUT / "blocklist.csv"


def _append_blocklist(
    indicator: str, rule: str, severity: str, config: dict | None,
) -> bool:
    """Добавить indicator в blocklist.csv (с дедупликацией).

    Returns:
        True — запись добавлена; False — уже была.
    """
    path = _blocklist_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows: list[dict] = []
    seen: set[str] = set()
    if path.exists():
        try:
            old = pd.read_csv(path)
            if "ip" in old.columns:
                rows = old.to_dict(orient="records")
                seen = set(old["ip"].astype(str))
        except Exception as e:  # noqa: BLE001
            logger.warning("Не удалось прочитать %s: %s", path, e)

    if indicator in seen:
        return False

    rows.append({
        "ip": indicator,
        "reason": rule,
        "severity": severity,
        "timestamp": utc_now_iso(),
    })
    pd.DataFrame(rows).to_csv(path, index=False, encoding="utf-8-sig")
    return True


# ==========================================================
# BACKEND'Ы
# ==========================================================
def _run_subprocess(cmd: list[str]) -> tuple[bool, str]:
    """Запустить внешнюю команду. Возвращает (ok, note)."""
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=BACKEND_TIMEOUT, check=False,
        )
    except FileNotFoundError:
        return False, f"команда не найдена: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return False, f"таймаут {BACKEND_TIMEOUT} сек"
    except OSError as e:
        return False, f"ошибка ОС: {e}"

    if res.returncode == 0:
        return True, "ok"
    err = (res.stderr or res.stdout or "").strip()[:200]
    return False, f"rc={res.returncode}: {err}"


def _backend_netsh(ip: str) -> tuple[bool, str]:
    """Windows Firewall: правило блокировки входящего трафика с IP."""
    rule_name = f"threat-monitor-block-{ip}"
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        "dir=in", "action=block", f"remoteip={ip}",
    ]
    return _run_subprocess(cmd)


def _backend_iptables(ip: str, chain: str) -> tuple[bool, str]:
    """Linux iptables: DROP пакетов от IP."""
    cmd = ["iptables", "-A", chain, "-s", ip, "-j", "DROP"]
    return _run_subprocess(cmd)


def _backend_api(ip: str, rule: str, severity: str,
                 api_url: str) -> tuple[bool, str]:
    """HTTP POST на API фаервола (имитация)."""
    if not api_url:
        return False, "api_url не задан в config"
    try:
        r = requests.post(
            api_url,
            json={"ip": ip, "reason": rule, "severity": severity},
            timeout=BACKEND_TIMEOUT,
        )
    except requests.RequestException as e:
        return False, f"сетевая ошибка: {type(e).__name__}: {e}"

    if 200 <= r.status_code < 300:
        return True, f"HTTP {r.status_code}"
    return False, f"HTTP {r.status_code}: {r.text[:200]}"


# ==========================================================
# ПУБЛИЧНАЯ ФУНКЦИЯ
# ==========================================================
def dispatch_block(
    indicator: str, rule: str, severity: str,
    config: dict | None = None,
) -> dict:
    """Заблокировать indicator с учётом ``config["reaction"]``.

    Логика:
      • ``mode=mock`` — только запись в blocklist.csv;
      • ``mode=real`` — вызов выбранного backend'а; при успехе —
        запись в CSV; при ошибке — warning в лог, CSV всё равно
        пишется (fallback в mock);
      • ``backend=none`` в real-режиме — блокировка отключена,
        возвращается ``blocked=False``.

    Returns:
        ``{"blocked": bool, "backend": str, "note": str}``.
    """
    reaction = (config or {}).get("reaction") or {}
    mode = str(reaction.get("mode", "mock")).lower()
    backend = str(reaction.get("backend", "none")).lower()

    if mode == "mock":
        added = _append_blocklist(indicator, rule, severity, config)
        return {
            "blocked": added,
            "backend": "mock",
            "note": "запись в blocklist.csv"
                    if added else "уже в blocklist.csv",
        }

    if mode != "real":
        return {"blocked": False, "backend": "none",
                "note": f"неизвестный mode={mode!r}"}

    # --- real ---
    if backend == "none":
        return {"blocked": False, "backend": "none",
                "note": "блокировка отключена (backend=none)"}

    ok = False
    note = ""
    if backend == "netsh":
        ok, note = _backend_netsh(indicator)
    elif backend == "iptables":
        chain = str(reaction.get("iptables_chain", "INPUT"))
        ok, note = _backend_iptables(indicator, chain)
    elif backend == "api":
        api_url = str(reaction.get("api_url", ""))
        ok, note = _backend_api(indicator, rule, severity, api_url)
    else:
        note = f"неизвестный backend={backend!r}"

    if ok:
        _append_blocklist(indicator, rule, severity, config)
        logger.warning("[REAL/%s] %s заблокирован (%s)",
                       backend, indicator, note)
        return {"blocked": True, "backend": backend, "note": note}

    # Fallback: backend не сработал → пишем в CSV, чтобы сигнал не потерялся.
    _append_blocklist(indicator, rule, severity, config)
    logger.warning("[REAL/%s] %s: %s — fallback в blocklist.csv",
                   backend, indicator, note)
    return {
        "blocked": True,
        "backend": f"{backend}->fallback",
        "note": note,
    }