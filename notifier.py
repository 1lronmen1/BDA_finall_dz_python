"""notifier.py — уведомления о найденных угрозах.

Каналы (``config["notifications"]["channel"]``):
    * ``email``     — только SMTP;
    * ``telegram``  — только Telegram Bot API;
    * ``both``      — оба канала;
    * ``none``      — каналы отключены (уведомления только в консоль).

Настройки:
    SMTP     — ``config["smtp"]`` и/или ``.env`` (SMTP_HOST, SMTP_PORT,
               SMTP_USER, SMTP_PASSWORD, SMTP_FROM, SMTP_TO);
    Telegram — ``.env`` (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID).

При любой ошибке отправки — WARNING в лог + fallback в консоль.
Скрипт не падает.

Модуль не зависит от siem_soar_lite/siem_soar_hard — это исключает
циклический импорт.
"""
from __future__ import annotations

import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import requests

logger = logging.getLogger("notifier")

TELEGRAM_API = "https://api.telegram.org/bot{token}/sendMessage"
TELEGRAM_TIMEOUT = 15
TELEGRAM_MAX_LEN = 4096

# ANSI-цвета — локальная копия, чтобы не зависеть от siem_soar_lite.
class _C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    CYN = "\033[96m"


def _colored_severity(sev: str) -> str:
    """Severity в цвете (для консольного вывода)."""
    palette = {
        "Critical": _C.RED, "High": _C.RED, "Medium": _C.YEL,
        "Low": _C.GRN, "None": _C.DIM,
    }
    c = palette.get(sev, _C.RESET)
    return f"{_C.BOLD}{c}{sev}{_C.RESET}"


# ==========================================================
# TELEGRAM (низкоуровневый хелпер)
# ==========================================================
def send_telegram_message(
    token: str, chat_id: str, text: str,
    timeout: int = TELEGRAM_TIMEOUT,
) -> tuple[bool, str]:
    """Отправить сообщение в Telegram.

    Args:
        token: токен бота.
        chat_id: ID чата (пользователь/группа).
        text: текст сообщения (plain-text; >4096 символов обрезается).
        timeout: таймаут HTTP-запроса.

    Returns:
        ``(ok, note)`` — успех и строка-пояснение.
    """
    if not token or not chat_id:
        return False, "TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID не заданы"

    if len(text) > TELEGRAM_MAX_LEN:
        text = text[: TELEGRAM_MAX_LEN - 100] + "\n… (сообщение обрезано)"

    url = TELEGRAM_API.format(token=token)
    try:
        r = requests.post(
            url,
            json={
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": True,
            },
            timeout=timeout,
        )
    except requests.RequestException as e:
        return False, f"сетевая ошибка: {type(e).__name__}: {e}"

    if r.status_code != 200:
        return False, f"HTTP {r.status_code}: {r.text[:200]}"
    try:
        data = r.json()
    except ValueError:
        return False, f"ответ не JSON: {r.text[:200]}"
    if not data.get("ok"):
        return False, f"telegram error: {data.get('description', '?')}"
    return True, "ok"


# ==========================================================
# СВОДКА ДЛЯ TELEGRAM
# ==========================================================
def build_telegram_summary(actions: list[dict]) -> str:
    """Компактная сводка для Telegram.

    Формат:
        🛡 Threat Monitor: N угроз
        Критичных: X
        Высоких:   Y
        Средних:   Z
        Низких:    W

        Топ-3:
          1. [critical] <indicator> score=...
             <rule>
          2. ...
          3. ...
    """
    if not actions:
        return "🛡 Threat Monitor: угроз нет"

    total = len(actions)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "other": 0}
    for a in actions:
        lvl = str(a.get("risk_level") or a.get("severity") or "").lower()
        if lvl in counts:
            counts[lvl] += 1
        else:
            counts["other"] += 1

    lines: list[str] = [f"🛡 Threat Monitor: {total} угроз"]
    for key, label in [("critical", "Критичных"),
                       ("high", "Высоких"),
                       ("medium", "Средних"),
                       ("low", "Низких"),
                       ("other", "Прочих")]:
        if counts[key]:
            lines.append(f"  {label}: {counts[key]}")

    # Топ-3: по risk_score (если есть), иначе как пришли.
    ranked = sorted(
        actions,
        key=lambda a: -(float(a.get("risk_score") or 0.0)),
    )[:3]

    if ranked:
        lines.append("")
        lines.append("Топ-3:")
        for i, a in enumerate(ranked, 1):
            lvl = str(a.get("risk_level") or a.get("severity") or "?")
            ind = str(a.get("indicator", "?"))
            rule = str(a.get("rule", "?"))
            score = a.get("risk_score")
            score_s = f" score={score:.2f}" if score is not None else ""
            lines.append(f"  {i}. [{lvl}] {ind}{score_s}")
            lines.append(f"     {rule}")

    return "\n".join(lines)


# ==========================================================
# NOTIFIER
# ==========================================================
class Notifier:
    """Отправляет уведомления о найденных угрозах в выбранный канал."""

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

        self.telegram = {
            "token": env.get("TELEGRAM_BOT_TOKEN", ""),
            "chat_id": env.get("TELEGRAM_CHAT_ID", ""),
        }

        notif = config.get("notifications") or {}
        channel = str(notif.get("channel", "email")).lower()
        if channel not in ("email", "telegram", "both", "none"):
            channel = "email"
        self.channel = channel

    def notify(self, actions: list[dict]) -> None:
        """Отправить уведомление в выбранный канал(ы)."""
        if not actions:
            print(f"{_C.YEL}[NOTIFY]{_C.RESET} "
                  f"Событий для уведомления нет")
            return

        self._console(actions)

        if self.channel == "none":
            return

        if self.channel in ("email", "both"):
            self._email(actions)

        if self.channel in ("telegram", "both"):
            self._telegram(actions)

    # ---------- консоль ----------
    @staticmethod
    def _console(actions: list[dict]) -> None:
        """Выводит список действий в консоль."""
        print(f"\n{_C.BOLD}{_C.CYN}[NOTIFY]{_C.RESET} "
              f"Событий для реагирования: "
              f"{_C.BOLD}{len(actions)}{_C.RESET}")
        for a in actions[:30]:
            cvss = (f" {_C.DIM}CVSS={a['cvss']:.1f}{_C.RESET}"
                    if a.get("cvss") is not None else "")
            act_color = (_C.RED if "block" in str(a.get("action", ""))
                         else _C.YEL)
            print(f"  [{_colored_severity(a['severity'])}] "
                  f"{_C.CYN}{a['indicator_type']}{_C.RESET}"
                  f"={a['indicator']}")
            print(f"      {_C.DIM}правило:{_C.RESET} {a['rule']} "
                  f"{_C.DIM}действие:{_C.RESET} "
                  f"{act_color}{a['action']}{_C.RESET}{cvss}")
            if a.get("recommendation"):
                print(f"      {_C.GRN}→ рекомендация:{_C.RESET} "
                      f"{a['recommendation']}")
        if len(actions) > 30:
            print(f"  {_C.DIM}... и ещё "
                  f"{len(actions) - 30}{_C.RESET}")

    # ---------- email ----------
    def _email(self, actions: list[dict]) -> None:
        """Отправляет письмо со списком угроз через SMTP."""
        s = self.smtp
        if not (s["host"] and s["from"] and s["to"]):
            logger.warning("SMTP: не хватает настроек "
                           "(host/from/to) — email пропущен")
            return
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
            print(f"{_C.GRN}[EMAIL]{_C.RESET} "
                  f"Отправлено на {s['to']}")
            logger.info("Email отправлен на %s (%d угроз)",
                        s["to"], len(actions))
        except Exception as e:  # noqa: BLE001
            logger.warning("Email не отправлен: %s: %s",
                           type(e).__name__, e)
            print(f"{_C.RED}[EMAIL]{_C.RESET} Ошибка "
                  f"({type(e).__name__}: {e}) — "
                  f"уведомления выведены в консоль")

    # ---------- telegram ----------
    def _telegram(self, actions: list[dict]) -> None:
        """Отправляет компактную сводку в Telegram."""
        token = self.telegram["token"]
        chat_id = self.telegram["chat_id"]
        if not (token and chat_id):
            logger.warning("Telegram: не заданы TELEGRAM_BOT_TOKEN "
                           "или TELEGRAM_CHAT_ID — пропущено")
            print(f"{_C.YEL}[TELEGRAM]{_C.RESET} "
                  f"не настроен (см. .env) — пропущено")
            return

        text = build_telegram_summary(actions)
        ok, note = send_telegram_message(token, chat_id, text)
        if ok:
            print(f"{_C.GRN}[TELEGRAM]{_C.RESET} "
                  f"Отправлено в чат {chat_id} ({len(actions)} угроз)")
            logger.info("Telegram отправлен в чат %s (%d угроз)",
                        chat_id, len(actions))
        else:
            logger.warning("Telegram не отправлен: %s", note)
            print(f"{_C.YEL}[TELEGRAM]{_C.RESET} Ошибка: {note}")