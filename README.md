# Threat Monitor — автоматизированный мониторинг и реагирование на угрозы

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Status](https://img.shields.io/badge/status-учебный--проект-orange)]()

> **Конвейер «сбор → анализ → реагирование → отчёт» для мониторинга угроз.**
> Источники: синтетические Suricata EVE-логи, VirusTotal API, Vulners API.
> На выходе — `report.json` / `report.csv`, графики CVSS и распределения по уровням риска (`.png`), журнал реакций `blocklist.csv`.

## Информация о проекте

| Поле | Значение |
| --- | --- |
| **Автор** | Байстрюченко Д.А. |
| **Группа / организация** | МКБ261 |
| **Язык** | Python 3.13 (совместимо с 3.8+) |
| **ОС** | Windows 10 LTSC |
| **IDE** | VSCode |
| **Дата** | 18.12.2026 |

## Содержание

- [Возможности](#возможности)
- [Стек технологий](#стек-технологий)
- [Структура проекта](#структура-проекта)
- [Требования и окружение](#требования-и-окружение)
- [Установка](#установка)
- [Настройка](#настройка)
- [Запуск](#запуск)
- [Примеры работы](#примеры-работы)
- [Данные](#данные)
- [Результаты](#результаты)
- [Задание повышенной сложности](#задание-повышенной-сложности)
- [Возможные проблемы](#возможные-проблемы)
- [Дисклеймер](#дисклеймер)
- [Лицензия](#лицензия)

## Возможности

- **Три источника данных:** синтетические Suricata EVE-логи, VirusTotal API, Vulners API.
- **Анализ:** DNS-эвристики (DGA, длинные домены, TOS-подобные), beaconing (`Frequent queries to rare domain`), классификация alert'ов Suricata, разбор CVSS-метрик Vulners (`cvelist_metrics=True`).
- **Реагирование:** два режима — `mock` (CSV + лог) и `real` (backend'ы `netsh` / `iptables` / `api` / `none`).
- **Уведомления:** каналы `email` / `telegram` / `both` / `none`.
- **Отчёты:** `output/report.json`, `output/report.csv`, `output/blocklist.csv`.
- **Графики:** `output/cvss_distribution.png`, `output/risk_distribution.png` (+ fallback `top5_indicators.png`).
- **Интерактивное меню** (lite) и **CLI через argparse** (hard).
- **Настраиваемые правила и веса** — всё в `config.json`.
- **Устойчивость к сбоям API:** режим `auto` (real → mock при ошибке), кэширование ответов, fallback в mock-фикстуры.

## Стек технологий

| Назначение | Инструмент |
| --- | --- |
| Анализ данных | `pandas` |
| HTTP-запросы к API | `requests` |
| Визуализация | `matplotlib`, `seaborn` |
| Vulnerabilities API | `vulners` (SDK v4, `audit.software`) |
| Сериализация | `json` (stdlib) |
| CLI / логирование | `argparse`, `logging` (stdlib) |
| Тесты | `pytest` |

## Структура проекта

```
.
├── siem_soar_lite.py             # базовый скрипт: меню, конвейер, отчёты, графики
├── siem_soar_hard.py             # усиленный: корреляция, risk_score, argparse, logging
├── rules.py                      # настраиваемые правила детекции и формулы risk-score
├── reactions.py                  # реакции: mock / real + backend'ы netsh/iptables/api/none
├── notifier.py                   # уведомления: email + telegram + выбор канала
├── test_siem_soar.py             # автотесты (pytest)
├── config.json                   # пороги, веса риска, реакции, каналы уведомлений
├── .env.example                  # шаблон секретов (в .gitignore — реальный .env)
├── .gitignore
├── requirements.txt
├── README.md
├── data/
│   ├── logs/suricata_synthetic.json   # EVE-логи (генерируются при запуске)
│   ├── inventory/software.json        # инвентарь ПО (генерируется)
│   └── api_mock/
│       ├── vt_responses.json          # mock для VirusTotal
│       └── vulners_responses.json     # mock для Vulners
└── output/
    ├── report.json
    ├── report.csv
    ├── blocklist.csv
    ├── cvss_distribution.png
    └── risk_distribution.png
```

## Требования и окружение

- **Python** 3.8+ (проверено на 3.13)
- **Библиотеки:** `requests`, `pandas`, `matplotlib`, `seaborn`, `vulners`, `pytest`
- **ОС:** Windows 10/11 (проверено); на Linux/macOS также работает — backend `iptables` доступен только на Linux.

## Установка

```bash
python -m venv .venv
# Windows
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

Для корректного отображения кириллицы на графиках используется шрифт `Segoe UI` (fallback — `Arial`, `DejaVu Sans`), задан в `plt.rcParams`.

## Настройка

Скопируйте шаблон и заполните секреты:

```bash
copy .env.example .env      # Windows
cp .env.example .env        # Linux / macOS
```

`.env`:

```
# API
VIRUSTOTAL_API_KEY=...
VULNERS_API_KEY=...

# SMTP (Yandex, Mail.ru, Gmail и т.д.)
SMTP_HOST=smtp.yandex.ru
SMTP_PORT=465
SMTP_USER=your_account@yandex.ru
SMTP_PASSWORD=app-password          # пароль приложения, не обычный пароль
SMTP_FROM=your_account@yandex.ru
SMTP_TO=recipient@example.com

# Telegram Bot (создаётся у @BotFather)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
```

Все пороги, веса и режимы — в `config.json`:

- `cvss_threshold`, `high_severity_blocks`;
- `rules.dns.*`, `rules.virustotal.*`, `rules.suricata_alert_severity_map`;
- `api.mode` (`auto` / `mock` / `real`), `api.max_lookups`, `api.timeout`, `api.vulners_delay_sec`;
- `risk_weights`, `risk_level_thresholds`;
- `reaction.mode` (`mock` / `real`), `reaction.backend` (`netsh` / `iptables` / `api` / `none`), `reaction.api_url`, `reaction.iptables_chain`;
- `notifications.channel` (`email` / `telegram` / `both` / `none`).

## Запуск

### Базовый скрипт (интерактивное меню)

```bash
python siem_soar_lite.py
```

Главное меню:

```
  [1]  ▶  Запустить мониторинг (полный конвейер)
  [2]  ⚙  Настройки анализа (config.json)
  [3]  [K] API-ключи (.env)
  [4]  ✉  Уведомления: email / telegram
  [5]  [D] Открыть папку с отчётами
  [0]  Выход
```

После `[1]` предлагается выбрать источник логов (генерировать синтетику / свой EVE-JSON) и режим API (`auto` / `mock` / `real`).

### Усиленный скрипт (CLI через argparse)

```bash
# Демонстрационный прогон на синтетике с mock-API
python siem_soar_hard.py --run --mode mock --no-email

# Свои параметры
python siem_soar_hard.py --run \
    --logs data/logs/suricata_synthetic.json \
    --cvss-threshold 4.0 \
    --format json \
    --no-email --no-vt

# Интерактивное меню
python siem_soar_hard.py
```

Основные флаги:

| Флаг | Назначение |
| --- | --- |
| `--logs PATH` | путь к EVE-JSON (если не указан — сгенерировать синтетику) |
| `--inventory PATH` | путь к инвентарю ПО (по умолчанию `data/inventory/software.json`) |
| `--mode {auto,mock,real}` | режим API (переопределяет `config.json`) |
| `--cvss-threshold N` | порог CVSS (переопределяет `config.json`) |
| `--format {json,csv,both}` | формат отчёта |
| `--no-email` | не отправлять уведомления |
| `--no-vt` / `--no-vulners` | отключить соответствующий API |
| `--log-level {DEBUG,INFO,WARNING,ERROR}` | уровень `logging` |
| `--log-file PATH` | файл журнала (по умолчанию `threat_monitor.log`) |
| `--run` | CLI-режим (без него открывается меню) |

### Автотесты

```bash
pytest -v
```

## Примеры работы

**Базовый прогон (lite, mock):**

```
[1/5] Загрузка логов...
[2/5] Анализ логов...
  Угроз по логам: 254
[3/5] Анализ через API...
  [VT] к проверке: 3 индикаторов (лимит 10)
  [mock] mock-режим: задержка Vulners (6.0 с) пропущена
  Угроз по API: 38
[4/5] Реагирование...
[i] Реакция: mode=mock, backend=none
[NOTIFY] Событий для реагирования: 147
  [High] domain=beacon.evil-domain.com
      правило: Frequent queries to rare domain
      → рекомендация: Изолировать хост; проверить процессы на C2-активность
[5/5] Отчёты и график...
[i] График сохранён: output/cvss_distribution.png
[OK] Готово. Артефакты в: output
```

**Баннер блокировки IP (lite, mock):**

```
████████████████████████████████████████████████████████████████████
  [!]  БЛОКИРОВКА IP-АДРЕСА  [!]
████████████████████████████████████████████████████████████████████
  IP-адрес:     192.168.1.42
  Правило:      MALWARE-CNC Win.Trojan.Jadtre outbound connection
  Важность:     High
  Действие:     Добавлен в blocklist.csv
  Рекомендация: Заблокировать исходящее соединение; запустить антивирусное сканирование
████████████████████████████████████████████████████████████████████
```

**Графики:**

![Распределение CVSS](output/cvss_distribution.png)

![Распределение по уровням риска](output/risk_distribution.png)

## Данные

| Источник | Описание | Где взять |
| --- | --- | --- |
| `data/logs/suricata_synthetic.json` | EVE-подобный JSON (dns + alert), ~190 событий | генерируется автоматически (`generate_synthetic_eve`) |
| `data/inventory/software.json` | инвентарь ПО (openssl, apache, openssh, bash) | генерируется автоматически (`generate_software_inventory`) |
| `data/api_mock/vt_responses.json` | mock-ответы VirusTotal | фикстура, лежит в репозитории |
| `data/api_mock/vulners_responses.json` | mock-ответы Vulners (46 CVE с CVSS) | фикстура, лежит в репозитории |
| **VirusTotal API** | реальный API (при наличии ключа и доступности) | <https://www.virustotal.com/gui/my-apikey> |
| **Vulners API** | реальный API (`audit.software`) | <https://vulners.com/userinfo> |

Если реальные API недоступны (сеть / лимит / кредиты) — в режиме `auto` подставляются mock-фикстуры.

## Результаты

После прогона в `output/`:

| Файл | Содержимое |
| --- | --- |
| `report.json` | `summary` (агрегаты) + `threats` + `actions` |
| `report.csv` | плоская таблица угроз (UTF-8-SIG, для Excel) |
| `blocklist.csv` | журнал «заблокированных» IP/доменов (дедупликация) |
| `cvss_distribution.png` | гистограмма CVSS-баллов (пороги 7.0 / 9.0) |
| `risk_distribution.png` | распределение угроз по уровням риска (только hard) |
| `top5_indicators.png` | fallback, если CVSS-данных нет |

Также в hard-режиме создаётся журнал `threat_monitor.log`.

## Задание повышенной сложности

Выполнены **оба блока** — А и Б. Реализация: `siem_soar_hard.py` (усиленный скрипт), плюс общие модули `rules.py`, `reactions.py`, `notifier.py`. Базовый `siem_soar_lite.py` остаётся рабочим.

### Блок А. Корреляция данных и оценка уровня риска

**Корреляция источников.** `correlate_threats()` объединяет сработки из логов Suricata и ответов VirusTotal / Vulners по общему признаку — `indicator` (IP / домен / строка «product:version@host»). Для каждого indicator подтягиваются:

- `freq_in_logs` — сколько раз indicator встретился в логах;
- `vt_malicious` — число malicious-детекций VirusTotal из ответа по этому indicator.

**Формула risk score** (`rules.calculate_risk_score`):

```
risk_score = 0.70 · CVSS
           + 0.20 · (min(VT, 20) / 20) · 10
           + 0.10 · (min(freq, 10) / 10) · 10
```

где `CVSS ∈ [0, 10]`, `VT` — число malicious-детекций VirusTotal, `freq` — число вхождений indicator в логах. Итог ограничен `[0, 10]`, округляется до 2 знаков.

Веса (`risk_weights`) и пороги (`risk_level_thresholds`) хранятся в `config.json` и могут быть переопределены без правки кода.

**Уровни риска:**

| Уровень | `risk_score` |
| --- | --- |
| `critical` | ≥ 8.5 |
| `high` | 6.5 – 8.49 |
| `medium` | 4.0 – 6.49 |
| `low` | < 4.0 |

**Реагирование по уровням** (`respond_by_risk`):

| Уровень | Действие |
| --- | --- |
| `critical` | Блокировка IP (через `reactions.dispatch_block` — mock/real + backend) + email/telegram-уведомление |
| `high` | Уведомление |
| `medium` | Уведомление |
| `low` | Только запись в журнал (`logging`) |

**Отчёт и график.** В `report.json` / `report.csv` для каждой угрозы добавлены поля `freq_in_logs`, `vt_malicious`, `risk_score`, `risk_level`. Строится график `output/risk_distribution.png` (цвета по уровням, подписи `N (P%)`, средний `risk_score` в подзаголовке).

### Блок Б. Надёжность и качество кода

- **Секреты вне кода.** Ключи API и SMTP/Telegram — в `.env` (в репозитории только `.env.example`); пороги и режимы — в `config.json`. `.env` в `.gitignore`.
- **CLI через argparse.** Флаги описаны в разделе [Запуск](#запуск).
- **Обработка ошибок без падений.**
  - Отсутствие/повреждение файла логов → лог + сообщение + `exit code 1`.
  - Ошибка API (timeout, 4xx, 429, error 900, Cloudflare) → лог + предупреждение + продолжение работы с доступными источниками (в `mode=auto` — через mock).
  - Ошибка backend'а реакции → warning в лог + fallback в `blocklist.csv`.
  - Ошибка Telegram/email → warning + fallback в консоль.
- **Журналирование.** `logging` (файл `threat_monitor.log` + stderr для `WARNING`/`ERROR`).
- **Автотесты.** `test_siem_soar.py` (pytest) — **49 тестов**, покрывают:
  - чистые правила (`severity_from_cvss`, `classify_dns_query`, `classify_suricata_alert`, `classify_virustotal`);
  - config-driven поведение (`risk_weights`, `risk_level_thresholds`, пороги правил);
  - `correlate_threats` (корреляция и обогащение);
  - `reactions.dispatch_block` (mock, real-backend'ы, fallback);
  - `notifier` (формат Telegram-сводки, отправка с monkeypatch, обрезка, `channel=none`);
  - все проходят без сети.

### Команды для запуска и тестов

```bash
# Установка
pip install -r requirements.txt

# Усиленный конвейер (CLI, mock)
python siem_soar_hard.py --run --mode mock --no-email

# С параметрами
python siem_soar_hard.py --run --cvss-threshold 4.0 --format json

# Интерактивное меню
python siem_soar_hard.py

# Автотесты
pytest -v

# Базовая версия
python siem_soar_lite.py
```

## Возможные проблемы

| Симптом | Решение |
| --- | --- |
| `ModuleNotFoundError: No module named 'vulners'` | `pip install vulners` |
| `ModuleNotFoundError: No module named 'pytest'` | `pip install pytest` |
| VT: `ReadTimeout` / `curl: (35) Recv failure` | TLS к `virustotal.com` рвётся на сетевом уровне; в `auto` сработает mock. Для реальных запросов нужен VPN/прокси |
| Vulners: `Not enough credits (errorCode 900)` | Исчерпан пул кредитов; в `auto` сработает mock. Сброс — 1-го числа месяца, либо докупить |
| Vulners: `APIStatusError` (429 / rate limit) | Превышена частота запросов; пауза задана `api.vulners_delay_sec`, можно сократить инвентарь |
| Пустая гистограмма (`n=0`) | Нет CVSS-данных: проверьте `cvelist_metrics=True` в `vulners_search`; либо запустите в `mock` с заполненным `data/api_mock/vulners_responses.json` |
| `blocklist.csv` пустой при повторных запусках | IP уже были заблокированы ранее. `Remove-Item output\blocklist.csv` и перезапуск |
| Кракозябры `�` в меню | Запускайте из Windows Terminal или замените эмодзи на ASCII (`[K]`, `[D]`, `[!]`) |
| Ошибка Telegram `chat not found` | Проверьте `TELEGRAM_CHAT_ID`; сначала отправьте боту `/start` |
| SMTP: `bad credentials` | Yandex требует «пароль приложения», не обычный пароль |

## Дисклеймер

> Проект создан в **учебных целях** в рамках курса по Python (задание «Автоматизированный мониторинг и реагирование на угрозы»).
> Инструменты анализа логов могут использоваться только на **собственных или легально полученных данных**. Автор не несёт ответственности за применение кода вне учебного контекста.

## Лицензия

Код распространяется под лицензией MIT (учебная работа).
