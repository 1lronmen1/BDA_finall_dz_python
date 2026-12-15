# Автоматизированный мониторинг и реагирование на угрозы

Скрипт `threat_monitor.py` для домашнего задания: конвейер «сбор данных → анализ → реагирование → отчёты». Источники — синтетические Suricata EVE-логи, VirusTotal API и Vulners API. По результатам анализа формируются отчёты (`.json` + `.csv`) и график распределения CVSS-баллов (`.png`).

## Информация о работе

| Поле | Значение |
| --- | --- |
| **Автор** | Байстрюченко Д.А. |
| **Группа** | МКБ261 |
| **Тема занятия** | Итоговое домашнее задание |
| **Номер домашнего задания** | - |
| **Дата выполнения** | 15.12.2026 |
| **Операционная система** | Windows 10 LTSC |
| **Язык программирования** | Python 3.13 |
| **Среда разработки** | VSCode |

---

## Содержание

- [Возможности](#возможности)
- [Структура проекта](#структура-проекта)
- [Требования](#требования)
- [Установка](#установка)
- [Настройка](#настройка)
- [Запуск](#запуск)
- [Правила детекции](#правила-детекции)
- [Результаты работы](#результаты-работы)
- [Соответствие заданию](#соответствие-заданию)
- [Возможные проблемы](#возможные-проблемы)

---

## Возможности

Скрипт `threat_monitor.py` реализует полный конвейер мониторинга угроз:

1. **Сбор данных из трёх источников:**
   - синтетические Suricata EVE-логи (`data/logs/suricata_synthetic.json`);
   - **VirusTotal API** — проверка IP и доменов (`ip_addresses` / `domains`), извлечение `last_analysis_stats`;
   - **Vulners API** — поиск уязвимостей по инвентарю ПО с обогащением метрик через `cvelist_metrics=True`.

2. **Анализ логов:**
   - 6 эвристик DNS: DGA, длинные домены, глубокие поддомены, подозрительные TLD, OOB/C2, TXT;
   - частотный анализ `(src, query)` для детекции beaconing (`Frequent queries to rare domain`);
   - разбор `alert`-событий Suricata с маппингом severity.

3. **Анализ API:**
   - VirusTotal: классификация по числу детекций в `Critical / High / Medium`;
   - Vulners: извлечение CVSS из 4 источников (`cvelistMetrics`, `cvss`, `cvss3`, `cvss2`), фильтрация по `cvss_threshold`.

4. **Реагирование:**
   - имитация блокировки IP: цветной ANSI-баннер + запись в `output/blocklist.csv`;
   - блокировка доменов (DNS-имена) — запись в тот же CSV без баннера;
   - уведомления в консоль и на **email** (SMTP, `SMTP_SSL` для 465, STARTTLS для 587, fallback в консоль);
   - **рекомендации по устранению** для каждой категории угрозы.

5. **Отчёты и визуализация:**
   - `output/report.json` — `summary`, `threats`, `actions`;
   - `output/report.csv` — плоская таблица (UTF-8-SIG для Excel);
   - `output/cvss_distribution.png` — гистограмма CVSS (пороги 7.0 / 9.0); fallback — `top5_indicators.png`.

6. **Интерактивное меню:**
   - запуск конвейера (`[1]`);
   - настройки анализа в `config.json` (`[2]`);
   - управление API-ключами в `.env` (`[3]`);
   - настройка SMTP и тестовое письмо (`[4]`);
   - открытие папки с отчётами (`[5]`);
   - выход (`[0]`).

7. **Устойчивость к сбоям API:**
   - режимы `auto` / `mock` / `real`;
   - при недоступности сервиса (timeout, 4xx, 429, error 900, Cloudflare) — автоматический fallback на локальные фикстуры из `data/api_mock/`.

---

## Структура проекта

```
.
├── threat_monitor.py                # основной скрипт (единый модуль)
├── config.json                      # пороги, режимы API, SMTP (без секретов)
├── .env                             # API-ключи и SMTP (НЕ коммитится)
├── .env.example                     # шаблон без секретов
├── .gitignore                       # .env, .venv/, __pycache__/
├── requirements.txt
├── README.md
├── data/
│   ├── logs/suricata_synthetic.json # EVE-логи (генерируются)
│   ├── inventory/software.json      # инвентарь ПО (генерируется)
│   └── api_mock/
│       ├── vt_responses.json        # mock для VirusTotal
│       └── vulners_responses.json   # mock для Vulners
└── output/
    ├── report.json
    ├── report.csv
    ├── blocklist.csv
    └── cvss_distribution.png
```

---

## Требования

- **Python** 3.8+
- **Библиотеки:** `requests`, `pandas`, `matplotlib`, `seaborn`, `vulners`

---

## Установка

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install requests pandas matplotlib seaborn vulners
```

Для корректного отображения кириллицы на графиках используется шрифт `Segoe UI` (fallback — `Arial`, `DejaVu Sans`), задан в `plt.rcParams`.

На Windows автоматически включается UTF-8 в консоли (`chcp 65001`) и ANSI-цвета, чтобы эмодзи и подсветка отображались корректно.

---

## Настройка

Скопируйте шаблон и заполните секреты:

```powershell
copy .env.example .env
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
```

Все остальные параметры (`cvss_threshold`, `api.mode`, `max_lookups`, `timeout`, `high_severity_blocks`) редактируются из меню `[2] Настройки анализа` и сохраняются в `config.json`.

### Значения по умолчанию в `config.json`

```json
{
  "cvss_threshold": 1.0,
  "high_severity_blocks": true,
  "api": {
    "mode": "auto",
    "virustotal_enabled": true,
    "vulners_enabled": true,
    "timeout": 15,
    "max_lookups": 10
  },
  "smtp": { "enabled": false }
}
```

---

## Запуск

```powershell
python threat_monitor.py
```

Главное меню:

```
════════════════════════════════════════════════════════════════════
  Threat Monitor — Главное меню
════════════════════════════════════════════════════════════════════
  [1]  ▶  Запустить мониторинг (полный конвейер)
  [2]  ⚙  Настройки анализа (config.json)
  [3]  [K] API-ключи (.env)
  [4]  ✉  Настройки почты (.env)
  [5]  [D] Открыть папку с отчётами
  [0]  Выход
```

После выбора `[1]` предлагается указать:

- **Источник логов**: `1` — сгенерировать синтетику / `2` — свой EVE-подобный JSON.
- **Режим API**: `1 auto` (real → mock при ошибке), `2 mock`, `3 real`.

### Режимы API

| Режим | Поведение |
| --- | --- |
| `auto` | Реальный запрос; при ошибке (timeout, 4xx, 429, error 900) — mock-фикстура. **Рекомендуется.** |
| `mock` | Только локальные фикстуры из `data/api_mock/`. Мгновенно, работает без сети и ключей. |
| `real` | Только реальные вызовы; при ошибке — пустой результат. |

---

## Правила детекции

### Suricata (логи)

| Правило | Условие | Критичность |
| --- | --- | --- |
| High-entropy label (DGA) | первый лейбл > 12 симв., энтропия Шеннона > 3.5 | High |
| Long domain name | длина > 40 | Medium |
| Deep subdomain | ≥ 5 точек в имени | Medium |
| Suspicious TLD | `.ru`, `.cn`, `.tk`, `.top`, `.xyz`, `.zip`, `.click`, … | Medium |
| OOB / C2 service | `dnslog`, `burpcollab`, `ngrok`, `interactsh`, `canarytokens`, `ceye` | High |
| Unusual TXT query | `qtype=TXT` и длина > 25 | Medium |
| **Frequent queries to rare domain** | `(src, query)` ≥ 5 раз, при этом уникальных `src` для домена ≤ 3 | High |

Последнее правило реализует классический C2-beaconing.

### VirusTotal

| Условие `last_analysis_stats` | Критичность |
| --- | --- |
| `malicious ≥ 10` | Critical |
| `malicious ≥ 3` | High |
| `malicious + suspicious ≥ 1` | Medium |
| иначе | не флагуется |

### Vulners

| Условие | Критичность |
| --- | --- |
| `cvss ≥ 9.0` | Critical |
| `7.0 ≤ cvss < 9.0` | High |
| `4.0 ≤ cvss < 7.0` | Medium |
| `cvss_threshold ≤ cvss < 4.0` | Low |

Порог `cvss_threshold` задаётся в `config.json` (по умолчанию `1.0`).

---

## Результаты работы

Скрипт выводит в консоль:

1. Количество загруженных логов и угроз по каждому источнику.
2. Прогресс API-запросов (`[1/3] VT -> ...`, `Vulners SDK OK (...)`).
3. **Цветной баннер** `[!] БЛОКИРОВКА IP-АДРЕСА` для каждого нового IP.
4. Список сработок с **рекомендациями** по устранению.
5. Сводку «Заблокировано новых IP/DNS-имён: N».
6. Подтверждение отправки email.

### Артефакты в `output/`

| Файл | Содержимое |
| --- | --- |
| `report.json` | `summary` (агрегаты) + `threats` + `actions` |
| `report.csv` | плоская таблица угроз (UTF-8-SIG, открывается в Excel) |
| `blocklist.csv` | журнал заблокированных IP и доменов (с дедупликацией) |
| `cvss_distribution.png` | гистограмма CVSS-баллов (n уязвимостей) |

### Пример баннера блокировки

```
████████████████████████████████████████████████████████████████████
  [!]  БЛОКИРОВКА IP-АДРЕСА  [!]
████████████████████████████████████████████████████████████████████
  IP-адрес:     <ip>
  Правило:      <rule>
  Важность:     High
  CVSS:         7.5
  Действие:     Добавлен в blocklist.csv
  Рекомендация: Заблокировать исходящее соединение; запустить антивирусное сканирование
████████████████████████████████████████████████████████████████████
```

---

## Соответствие заданию

| Пункт задания | Реализация |
| --- | --- |
| **Этап 1.** Источник — VirusTotal API | `virustotal_lookup()` — `ip_addresses` / `domains` |
| **Этап 1.** Источник — Vulners API | `vulners_search()` — `audit.software(cvelist_metrics=True)` |
| **Этап 1.** Источник — логи Suricata | `generate_synthetic_eve()` + `load_events()` |
| **Этап 1.** Минимум 2 из 3 источников | все 3 (логи + VT + Vulners) |
| **Этап 2.** Анализ CVSS | `analyze_api()` + `_parse_vulners_vulns()` + фильтр `cvss < threshold` |
| **Этап 2.** Подозрительные IP / частые DNS | `classify_dns_query()` + `add_dns_frequency_rule()` + разбор `alert` |
| **Этап 2.** Pandas / json / requests | используются все три |
| **Этап 3.** Сообщение о найденной угрозе | `[NOTIFY]` в консоль + email (SMTP) |
| **Этап 3.** Имитация блокировки IP | `print_block_banner()` + запись в `blocklist.csv` |
| **Этап 3.** Уведомления в email | `Notifier._email()`, fallback в консоль при ошибке SMTP |
| **Этап 4.** Отчёт `.json` / `.csv` | `export_reports()` → `report.json` + `report.csv` |
| **Этап 4.** График `.png` | `plot_cvss_distribution()` → `cvss_distribution.png` (fallback — `top5_indicators.png`) |
| **Без реальных вирусов** | только синтетика + запросы к API по IoC |
| **Имитация действий** | блокировка = print + CSV; mock-фикстуры при недоступности API |

---

## Возможные проблемы

**`ModuleNotFoundError: No module named 'vulners'`** — выполните `pip install vulners`.

**VirusTotal падает с `ReadTimeout` / `curl: (35) Recv failure`** — TLS-сессия к `virustotal.com` обрывается на сетевом уровне. В режиме `auto` скрипт автоматически использует mock. Для реальных запросов нужен VPN/прокси.

**Vulners: `Not enough credits (errorCode 900)`** — исчерпан пул кредитов бесплатного тарифа. В режиме `auto` срабатывает mock. Сброс — 1-го числа месяца, либо докупить кредиты.

**Vulners: `APIStatusError` (rate limit)** — превышена частота запросов. В `analyze_api` стоит пауза 6 секунд; сократите инвентарь в `data/inventory/software.json`.

**Vulners: `BadRequestError`** — параметр `fields` содержит недопустимые поля. Не передавайте `fields` вручную; используйте `cvelist_metrics=True`.

**Кракозябры `�` в меню** — эмодзи не поддерживаются шрифтом консоли. Замените на ASCII-обозначения (`[K]`, `[D]`, `[!]`), либо запускайте из Windows Terminal.

**Пустая гистограмма (`n=0`)** — в колонке `cvss` нет непустых значений. Проверьте, что `cvelist_metrics=True` в вызове SDK; либо запустите в режиме `mock` с заполненным `data/api_mock/vulners_responses.json`.

**`blocklist.csv` пустой при повторных запусках** — IP уже были заблокированы ранее. Удалите файл и перезапустите: `Remove-Item output\blocklist.csv`.

**`Файл не найден: ...`** — проверьте путь; для пункта `2` меню источник должен существовать на диске.

---

## Лицензия

Код создан в учебных целях в рамках домашнего задания.
