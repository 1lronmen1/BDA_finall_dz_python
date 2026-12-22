"""siem_soar_hard.py — усиленная версия siem_soar_lite.py.

Блок А (Корреляция и оценка риска):
  • корреляция логов и API по indicator (IP / домен / ПО);
  • risk_score = 0.7*CVSS + 0.2*min(VT,20)/2 + 0.1*min(freq,10)  ∈ [0,10];
  • уровни: low / medium / high / critical;
  • реагирование: critical -> блок+уведомл.; high/medium -> уведомл.; low -> журнал;
  • risk_distribution.png.

Блок Б (Надёжность и качество кода):
  • .env / config.json вне кода, в git — только .env.example;
  • argparse: --logs, --mode, --cvss-threshold, --format, --run, ...
  • ошибки API/сети/файлов не роняют скрипт;
  • logging в файл + консоль (WARNING+);
  • автотесты в tests/test_siem_soar.py (pytest).

Python 3.8+. Базовый siem_soar_lite.py должен лежать рядом.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from siem_soar_lite import (
    BASE, DATA, OUT, LOGS, INV, MOCK, THREAT_COLUMNS,
    C, _configure_windows_console, _ask, _print_header, _mask_secret,
    _style_axes,
    utc_now_iso, ensure_dirs,
    load_config, load_env,
    severity_from_cvss, get_recommendation,
    generate_synthetic_eve, generate_software_inventory,
    load_events, analyze_logs, classify_dns_query, shannon,
    analyze_api, print_block_banner,
    plot_cvss_distribution,
)
from notifier import Notifier
from rules import (
    RISK_WEIGHTS_DEFAULT,
    calculate_risk_score,
    classify_risk_level,
    get_risk_thresholds,
    get_risk_weights,
    get_rules,
    response_action_for_level,
)

from reactions import dispatch_block

logger = logging.getLogger("siem_soar_hard")


# ==========================================================
# БЛОК А. КОРРЕЛЯЦИЯ
# ==========================================================
_VT_RULE_RE = re.compile(r"(\d+)\s+malicious", re.IGNORECASE)


def correlate_threats(
    log_threats: pd.DataFrame,
    api_threats: pd.DataFrame,
    config: dict | None = None,
) -> pd.DataFrame:
    """Сопоставляет источники по indicator, обогащает и скорит.

    Args:
        log_threats: сработки из логов Suricata.
        api_threats: сработки из VirusTotal / Vulners.
        config: результат ``load_config()``. Из него берутся веса
            (``risk_weights``) и пороги уровней
            (``risk_level_thresholds``). Если None — значения
            по умолчанию из ``rules.py``.

    Returns:
        DataFrame с добавленными колонками ``freq_in_logs``,
        ``vt_malicious``, ``risk_score``, ``risk_level``.
    """
    base_cols = THREAT_COLUMNS + [
        "freq_in_logs", "vt_malicious", "risk_score", "risk_level",
    ]
    if log_threats.empty and api_threats.empty:
        return pd.DataFrame(columns=base_cols)

    weights = get_risk_weights(config)
    thresholds = get_risk_thresholds(config)

    freq_map: dict[str, int] = {}
    if not log_threats.empty and "indicator" in log_threats.columns:
        freq_map = {
            str(k): int(v)
            for k, v in (log_threats["indicator"].astype(str)
                         .value_counts().items())
        }

    vt_map: dict[str, int] = {}
    if not api_threats.empty and "indicator" in api_threats.columns:
        vt_rows = api_threats[api_threats["source"] == "virustotal"]
        for _, row in vt_rows.iterrows():
            ind = str(row["indicator"])
            m = _VT_RULE_RE.search(str(row.get("rule", "")))
            if m:
                vt_map[ind] = max(vt_map.get(ind, 0), int(m.group(1)))

    merged = pd.concat([log_threats, api_threats], ignore_index=True)
    merged["freq_in_logs"] = (merged["indicator"].astype(str)
                              .map(lambda x: freq_map.get(str(x), 0)))
    merged["vt_malicious"] = (merged["indicator"].astype(str)
                              .map(lambda x: vt_map.get(str(x), 0)))

    merged["risk_score"] = merged.apply(
        lambda r: calculate_risk_score(
            r.get("cvss"),
            r.get("vt_malicious"),
            r.get("freq_in_logs"),
            weights,
        ),
        axis=1,
    )
    merged["risk_level"] = merged["risk_score"].apply(
        lambda s: classify_risk_level(s, thresholds)
    )
    return merged


# ==========================================================
# БЛОК А. РЕАГИРОВАНИЕ ПО УРОВНЮ
# ==========================================================
def respond_by_risk(
    threats: pd.DataFrame,
    config: dict,
    notifier: Notifier | None = None,
) -> list[dict]:
    """Реагирование по уровню риска.

    Уровень → действие:
        critical  → блокировка (reactions.dispatch_block) + уведомление;
        high      → уведомление (без блокировки);
        medium    → уведомление (без блокировки);
        low       → запись в журнал.

    В режиме ``critical`` для IP печатается баннер (как в lite) и
    вызывается ``dispatch_block`` — он же решает mock/real + backend.
    """
    actions: list[dict] = []
    if threats.empty:
        logger.info("Реагирование: угроз нет")
        return actions

    reaction = config.get("reaction") or {}
    logger.info("Реакция: mode=%s backend=%s",
                reaction.get("mode", "mock"),
                reaction.get("backend", "none"))

    for _, row in threats.iterrows():
        level = str(row.get("risk_level", "low"))
        action_type = response_action_for_level(level)
        ind = str(row["indicator"])
        rule = str(row["rule"])
        sev = str(row["severity"])
        raw_cvss = row.get("cvss")
        cvss = (float(raw_cvss)
                if (raw_cvss is not None and pd.notna(raw_cvss))
                else None)
        score = float(row.get("risk_score", 0.0))

        action = {
            "indicator": ind,
            "indicator_type": row["indicator_type"],
            "rule": rule,
            "severity": sev,
            "cvss": cvss,
            "risk_score": score,
            "risk_level": level,
            "action": action_type,
            "recommendation": get_recommendation(rule, sev, cvss),
        }

        if action_type == "block+notify":
            res = dispatch_block(ind, rule, sev, config)
            if res.get("blocked"):
                if row["indicator_type"] == "ip":
                    print_block_banner(ind, rule, sev, cvss)
                    if res["backend"] == "mock":
                        action["action"] = "blocked+notified"
                    else:
                        action["action"] = (
                            f"blocked+notified({res['backend']})"
                        )
                else:
                    action["action"] = "notified"
                action["block_backend"] = res["backend"]
            else:
                action["action"] = "notified"
                action["block_note"] = res["note"]
            logger.warning("[%s] %s | %s | score=%.2f",
                           level.upper(), ind, rule, score)
        elif action_type == "notify":
            action["action"] = "notified"
            logger.info("[%s] %s | %s | score=%.2f",
                        level.upper(), ind, rule, score)
        else:
            action["action"] = "logged"
            logger.debug("[%s] %s | %s | score=%.2f",
                         level.upper(), ind, rule, score)

        actions.append(action)

    if notifier:
        notify_actions = [a for a in actions
                          if a["risk_level"] in ("critical", "high")]
        notifier.notify(notify_actions)

    return actions

# ==========================================================
# БЛОК А. ГРАФИК РАСПРЕДЕЛЕНИЯ ПО УРОВНЯМ
# ==========================================================
def plot_risk_distribution(threats: pd.DataFrame) -> None:
    """Bar chart: сколько угроз каждого уровня риска.

    Оформление: цвета по уровням (low зелёный → critical красный),
    подписи «N (P%)» над столбцами, в подзаголовке — средний risk_score
    по всем угрозам, сетка только по y, `sns.despine`.
    """
    ensure_dirs()
    out_path = OUT / "risk_distribution.png"
    fig, ax = plt.subplots(figsize=(9, 5.5))

    if threats.empty or "risk_level" not in threats.columns:
        ax.text(0.5, 0.5, "Нет данных для визуализации",
                ha="center", va="center",
                fontsize=13, color="#666")
        ax.set_axis_off()
    else:
        order = ["critical", "high", "medium", "low"]
        counts = (threats["risk_level"].value_counts()
                  .reindex(order, fill_value=0))
        total = int(counts.sum())
        colors_map = {
            "critical": "#c0392b",
            "high": "#e67e22",
            "medium": "#f1c40f",
            "low": "#27ae60",
        }
        labels = [str(x) for x in counts.index]
        values = [int(v) for v in counts.values]

        bars = ax.bar(
            labels, values,
            color=[colors_map.get(k, "#95a5a6") for k in labels],
            edgecolor="#222", linewidth=0.8,
        )

        vmax = max(values) if values else 1
        for bar, v in zip(bars, values):
            if v > 0:
                pct = 100.0 * v / total if total else 0
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    v + vmax * 0.02,
                    f"{v} ({pct:.0f}%)",
                    ha="center", va="bottom",
                    fontsize=10, fontweight="bold",
                    color="#222",
                )

        avg = float(threats["risk_score"].mean()) \
            if "risk_score" in threats.columns else 0.0
        ax.set_title(
            f"Распределение угроз по уровням риска (n={total})\n"
            f"средний risk_score = {avg:.2f}",
            fontsize=13, fontweight="bold", pad=12,
        )
        ax.set_xlabel("Уровень риска", fontsize=11)
        ax.set_ylabel("Количество угроз", fontsize=11)
        ax.set_ylim(0, vmax * 1.2)
        _style_axes(ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=160, bbox_inches="tight")
    plt.close(fig)
    print(f"{C.GRN}[i]{C.RESET} График сохранён: {out_path}")
    
# ==========================================================
# БЛОК Б. РАСШИРЕННЫЕ ОТЧЁТЫ
# ==========================================================
def export_reports_hard(
    threats: pd.DataFrame,
    actions: list[dict],
    config: dict,
    formats: list[str],
) -> None:
    """Сохраняет отчёт в нужных форматах (json/csv)."""
    ensure_dirs()
    summary: dict[str, Any] = {
        "generated_at": utc_now_iso(),
        "total_threats": int(len(threats)),
        "by_source": (threats.groupby("source").size().to_dict()
                      if not threats.empty else {}),
        "by_severity": (threats.groupby("severity").size().to_dict()
                        if not threats.empty else {}),
        "by_risk_level": (threats.groupby("risk_level").size().to_dict()
                          if not threats.empty
                          and "risk_level" in threats.columns else {}),
        "response_actions": len(actions),
        "cvss_threshold": config.get("cvss_threshold", 1.0),
    }

    if "json" in formats:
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
        print(f"{C.GRN}[i]{C.RESET} Отчёт JSON: {OUT / 'report.json'}")

    if "csv" in formats:
        if threats.empty:
            cols = THREAT_COLUMNS + [
                "freq_in_logs", "vt_malicious",
                "risk_score", "risk_level",
            ]
            pd.DataFrame(columns=cols).to_csv(
                OUT / "report.csv", index=False, encoding="utf-8-sig")
        else:
            threats.to_csv(OUT / "report.csv",
                           index=False, encoding="utf-8-sig")
        print(f"{C.GRN}[i]{C.RESET} Отчёт CSV:  {OUT / 'report.csv'}")


# ==========================================================
# БЛОК Б. LOGGING + ARGPARSE
# ==========================================================
def setup_logging(level: str, log_file: Path) -> logging.Logger:
    """Настраивает logging: файл + консоль (WARNING+).

    FileHandler и StreamHandler подключаются не только к
    ``threat_monitor_hard``, но и к ``siem_soar_lite``, ``reactions`` и
    ``notifier`` — чтобы сообщения из этих модулей тоже попадали в
    журнал (а не только в stderr).
    """
    log_file.parent.mkdir(parents=True, exist_ok=True)

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setLevel(getattr(logging, level))
    fh.setFormatter(fmt)

    ch = logging.StreamHandler(sys.stderr)
    ch.setLevel(logging.WARNING)
    ch.setFormatter(fmt)

    for name in (
        "threat_monitor_hard",
        "siem_soar_lite",
        "reactions",
        "notifier",
    ):
        lg = logging.getLogger(name)
        lg.setLevel(getattr(logging, level))
        lg.handlers.clear()
        lg.addHandler(fh)
        lg.addHandler(ch)
        lg.propagate = False

    return logging.getLogger("threat_monitor_hard")


def build_arg_parser() -> argparse.ArgumentParser:
    """CLI-интерфейс усиленной версии."""
    p = argparse.ArgumentParser(
        prog="threat_monitor_hard",
        description=("Усиленный мониторинг угроз (блоки А+Б). "
                     "Запуск без --run открывает меню."),
    )
    p.add_argument("--logs", type=Path, default=None,
                   help="Путь к JSON-логу EVE "
                        "(если не указан — генерируется синтетика).")
    p.add_argument("--inventory", type=Path,
                   default=INV / "software.json",
                   help="Путь к JSON-инвентарю ПО.")
    p.add_argument("--mode", choices=["auto", "mock", "real"],
                   default=None, help="Режим API.")
    p.add_argument("--cvss-threshold", type=float, default=None,
                   help="Порог CVSS (переопределяет config.json).")
    p.add_argument("--format", choices=["json", "csv", "both"],
                   default="both", help="Формат отчёта.")
    p.add_argument("--no-email", action="store_true",
                   help="Не отправлять email.")
    p.add_argument("--no-vt", action="store_true",
                   help="Отключить VirusTotal.")
    p.add_argument("--no-vulners", action="store_true",
                   help="Отключить Vulners.")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Уровень логирования.")
    p.add_argument("--log-file", type=Path,
                   default=BASE / "siem_soar.log",
                   help="Файл журнала.")
    p.add_argument("--run", action="store_true",
                   help="CLI-режим: выполнить конвейер и выйти.")
    return p


# ==========================================================
# БЛОК А+Б. КОНВЕЙЕР
# ==========================================================
def run_pipeline_hard(
    config: dict,
    env: dict,
    log_path: Path,
    inv_path: Path,
    use_notifier: bool = True,
    report_formats: list[str] | None = None,
) -> int:
    """Конвейер: логи → API → корреляция → реагирование → отчёты.

    Устойчив к сбоям: при отсутствии или повреждении файла логов
    продолжает анализ с доступными источниками (Vulners по инвентарю
    ПО; VirusTotal — если найдены индикаторы). Возвращает 0, потому
    что даже при пустых источниках скрипт корректно формирует
    «пустые» отчёты и графики-заглушки.
    """
    if report_formats is None:
        report_formats = ["json", "csv"]

    # --- 1. Логи: ошибки не фатальны (блок Б: не завершаемся аварийно) ---
    df = pd.DataFrame()
    if not log_path.exists():
        logger.warning(
            "Файл логов не найден: %s — продолжаем с API-источниками",
            log_path,
        )
        print(f"{C.YEL}[!] Файл логов не найден: {log_path} — "
              f"продолжаем с API-источниками{C.RESET}")
    else:
        try:
            df = load_events(log_path)
        except Exception as e:  # noqa: BLE001
            logger.warning(
                "Не удалось загрузить логи (%s) — "
                "продолжаем с API-источниками", e,
            )
            print(f"{C.YEL}[!] Не удалось загрузить логи: {e} — "
                  f"продолжаем с API-источниками{C.RESET}")
            df = pd.DataFrame()

    # --- 2. Анализ логов с правилами из config (блок Б: правила снаружи) ---
    rules = get_rules(config)
    log_threats = analyze_logs(df, rules=rules)
    logger.info("Угроз по логам: %d", len(log_threats))

    # --- 3. API ---
    inventory: list[dict] = []
    if inv_path.exists():
        try:
            inventory = json.loads(
                inv_path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            logger.warning("Не удалось загрузить инвентарь: %s", e)
            inventory = []

    try:
        api_threats = analyze_api(
            log_threats, inventory, config, env, rules=rules,
        )
    except Exception as e:  # noqa: BLE001
        logger.error("Ошибка API: %s", e)
        print(f"{C.YEL}[!] Ошибка API: {e} — "
              f"продолжаем только с логами{C.RESET}")
        api_threats = pd.DataFrame(columns=THREAT_COLUMNS)
    logger.info("Угроз по API: %d", len(api_threats))

    # --- 4. Корреляция ---
    threats = correlate_threats(log_threats, api_threats, config)
    logger.info("Всего угроз: %d", len(threats))

    # --- 5. Реагирование ---
    notifier = Notifier(config, env) if use_notifier else None
    actions = respond_by_risk(threats, config, notifier)

    # --- 6. Отчёты и графики ---
    export_reports_hard(threats, actions, config, report_formats)
    plot_cvss_distribution(threats)
    plot_risk_distribution(threats)

    print(f"\n{C.GRN}{C.BOLD}[OK]{C.RESET} "
          f"Артефакты в: {OUT}")
    return 0

def run_cli(args: argparse.Namespace) -> int:
    """CLI-режим (argparse)."""
    config = load_config()
    env = load_env()

    if args.mode:
        config.setdefault("api", {})["mode"] = args.mode
    if args.cvss_threshold is not None:
        config["cvss_threshold"] = args.cvss_threshold
    if args.no_vt:
        config.setdefault("api", {})["virustotal_enabled"] = False
    if args.no_vulners:
        config.setdefault("api", {})["vulners_enabled"] = False

    if args.logs:
        log_path, inv_path = args.logs, args.inventory
    else:
        log_path = LOGS / "suricata_synthetic.json"
        inv_path = args.inventory
        generate_synthetic_eve(log_path)
        generate_software_inventory(inv_path)

    formats = (["json", "csv"] if args.format == "both"
               else [args.format])

    return run_pipeline_hard(
        config=config, env=env,
        log_path=log_path, inv_path=inv_path,
        use_notifier=not args.no_email,
        report_formats=formats,
    )


# ==========================================================
# МЕНЮ (упрощённое)
# ==========================================================
def main_menu_hard() -> None:
    """Интерактивное меню усиленной версии."""
    while True:
        config, env = load_config(), load_env()
        _print_header("Threat Monitor HARD — Главное меню")
        print(f"  {C.GRN}[1]{C.RESET}  "
              f"▶  Запустить мониторинг (блоки А+Б)")
        print(f"  {C.CYN}[2]{C.RESET}  "
              f"⚙  Показать config.json")
        print(f"  {C.CYN}[3]{C.RESET}  "
              f"[K] Показать .env (маскированно)")
        print(f"  {C.CYN}[4]{C.RESET}  "
              f"[D] Открыть папку с отчётами")
        print(f"  {C.DIM}[0]{C.RESET}  Выход")
        print(f"{C.CYN}{'─' * 68}{C.RESET}")

        c = _ask("Выбор: ", {"0", "1", "2", "3", "4"})
        if c == "0":
            print(f"{C.GRN}До встречи!{C.RESET}")
            return

        if c == "1":
            src = _ask("Источник логов [1-синт, 2-свой]: ",
                       {"1", "2"})
            mode = _ask("Режим API [1-auto, 2-mock, 3-real]: ",
                        {"1", "2", "3"})
            config.setdefault("api", {})["mode"] = {
                "1": "auto", "2": "mock", "3": "real"}[mode]
            if src == "1":
                log_path = LOGS / "suricata_synthetic.json"
                inv_path = INV / "software.json"
                generate_synthetic_eve(log_path)
                generate_software_inventory(inv_path)
            else:
                log_path = Path(
                    input("Путь к JSON-логу: ").strip())
                inv_path = INV / "software.json"
            run_pipeline_hard(config, env, log_path, inv_path)

        elif c == "2":
            _print_header("config.json")
            print(json.dumps(config, ensure_ascii=False,
                             indent=2))

        elif c == "3":
            _print_header(".env (маскированно)")
            for k in ("VIRUSTOTAL_API_KEY", "VULNERS_API_KEY",
                      "SMTP_HOST", "SMTP_PORT", "SMTP_USER",
                      "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TO",
                      "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
                v = env.get(k, "")
                if "PASSWORD" in k or "KEY" in k or "TOKEN" in k:
                    v = _mask_secret(v)
                print(f"  {k} = {v or 'не задан'}")

        elif c == "4":
            ensure_dirs()
            try:
                import os
                if os.name == "nt":
                    os.startfile(OUT)  # type: ignore[attr-defined]
                else:
                    print(f"Откройте вручную: {OUT}")
            except Exception:
                print(f"Откройте вручную: {OUT}")

        input(f"\n{C.DIM}Нажмите Enter...{C.RESET}")


def main() -> int:
    """argparse + выбор режима: --run -> CLI, иначе меню."""
    parser = build_arg_parser()
    args = parser.parse_args()

    _configure_windows_console()
    ensure_dirs()
    setup_logging(args.log_level, args.log_file)

    logger.info("=== siem_soar_hard: start ===")
    logger.info("Аргументы: %s", vars(args))

    if args.run:
        rc = run_cli(args)
        logger.info("=== siem_soar_hard: done, rc=%d ===", rc)
        return rc

    main_menu_hard()
    logger.info("=== siem_soar_hard: exit from menu ===")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n{C.YEL}Прервано пользователем.{C.RESET}")
        sys.exit(0)