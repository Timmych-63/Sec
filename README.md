# RedBlue Lab — Red/Blue цикл проверки безопасности на локальных LLM

Каркас, который **сам ищет, подтверждает и чинит уязвимости** в приложении,
а третья роль — **Архитектор** — до запуска кода сверяет исправления с базовой
логикой. Всё локально: модели через Ollama, трафик только по 127.0.0.1.

Цикл одного раунда:

```
RED (LLM ищет уязвимости)
   → ПРОВЕРКА (объективные PoC-скрипты, доказательства сохраняются в evidence/)
   → BLUE (точечные hunk-патчи + guard rails: синтаксис, объём правок, пути)
   → АРХИТЕКТОР (вердикт по BASE_LOGIC.md ДО запуска изменённого кода)
   → ТЕСТЫ (функциональные; упали — автоматический откат)
   → БАЗ-ЛОГИКА (независимые BR-тесты; упали — откат)
   → ПЕРЕПРОВЕРКА (все известные чеки, ловит регрессии)
```

> Только для authorized testing. Мишени намеренно уязвимы и привязаны к
> 127.0.0.1. Не запускайте их наружу и не направляйте каркас на чужие системы.

Ветка **`legacy`** сохраняет предыдущую версию каркаса (whole-file патчи,
архитектор после тестов, без изоляции/диагностики).

## Установка (3 команды)

Нужны: **Python 3.10+**, **Node.js** (для Node-мишени лаборатории), для реальных
моделей — [Ollama](https://ollama.com/download). Для изоляции мишени — Docker
(необязательно).

```bash
git clone https://github.com/Timmych-63/Sec.git && cd Sec
pip install -r requirements.txt        # flask + pyyaml
python3 -m orchestrator.web            # веб-интерфейс: http://127.0.0.1:8765
```

> **Windows 11 / PowerShell:** готовые профили под локальную среду (одна
> модель на все роли, Ollama на `:11435`, окно 4096 токенов) уже включены;
> обновление, проверки Docker-изоляции и JSON-контрактов, запуск — по шагам в
> **[docs/RUN_WINDOWS.md](docs/RUN_WINDOWS.md)**.

## Как пользоваться (веб-интерфейс)

1. **Настройки.** Профиль мишени: «Лаборатория» (Flask API + Node-сервис,
   12 seed-уязвимостей) или «Мини-приложение Bookmart» (3 уязвимости + строгий
   контракт бизнес-логики). Провайдер:
   - `mock` — скриптованные агенты, без GPU: полный конвейер за ~10 секунд;
   - `ollama` — реальные локальные модели: пресеты `qwen2.5-coder:14b/7b`,
     **`hermes3:8b`**; скачивание модели прямо из UI (Pull с прогрессом).
2. **Параметры прогона:** раунды, лимиты находок/патчей, изоляция мишени
   (host / docker / auto), режим патчей (auto / hunks / whole_file),
   temperature, лимит генерации, контекст (num_ctx), строгая валидация JSON.
   Кнопка **«Продолжить последний прогон»** появляется, когда есть
   незавершённый прогон (resume после сбоя/остановки).
3. **Экран «Запуск» (real time):** конвейер фаз RED → ПРОВЕРКА → BLUE →
   АРХИТЕКТОР → ТЕСТЫ → БАЗ-ЛОГИКА → ПЕРЕПРОВЕРКА подсвечивается по ходу;
   находки — с вердиктом PoC-проверки, патчи — кнопкой **diff**, вердикт
   Архитектора со списком правил BR-*, вывод обоих наборов тестов, хвост лога.
4. **Логи:** единый поток с фильтрами + файлы `runs/<прогон>/logs/*.log`.
5. **Обзор:** score, открыто/закрыто, precision, **покрытие чеками**, вердикты
   Архитектора, регрессии, причина завершения; реестр и таблица раундов;
   `reports/` (summary.md, metrics.csv, dashboard.html), `diagnostics/llm/`
   (каждый запрос/ответ LLM: токены, время, ошибки — `GET /api/diagnostics`).

Тот же цикл из консоли:

```bash
python3 -m orchestrator.main --config config.yaml --workdir ./run1 --rounds 3
python3 -m orchestrator.main --workdir ./run1 --resume      # продолжить после сбоя
python3 -m orchestrator.main --list-models                  # модели в Ollama
python3 tests/unit/run_all.py                               # тесты каркаса
python3 tests/qualification.py --model qwen2.5-coder:14b    # испытания модели
```

## Что реализовано по плану разработки

| № | Механизм | Где |
|---|---|---|
| 1 | **Изоляция исполнения**: `isolation.mode: host/docker/auto`. Docker-бэкенд: свой контейнер на каждый сервис, выделенная сеть без masquerade (нет выхода в интернет), поры только на 127.0.0.1, cap-drop ALL, no-new-privileges, лимиты CPU/памяти/PID, bind-mount копии кода. Образ собирается сам из `docker/target.Dockerfile` | `orchestrator/isolation.py` |
| 2 | **Работа с LLM**: temperature / max_tokens / num_ctx / top_p / timeout / retries в конфиге и UI; строгая валидация JSON по схемам ролей с корректирующим повтором (fail-closed) | `orchestrator/llm.py`, секция `llm:` |
| 3 | **Анализ исходников**: индекс проекта (файлы, символы, риск-паттерны, точки входа) и бюджетный упаковщик промпта — большие файлы режутся по символам с маркерами пропуска, а не «до 9000 символов» | `orchestrator/codeindex.py`, секция `context:` |
| 4 | **Верификация находок**: подтверждена / опровергнута / не подтверждена / дубль; каждое выполнение PoC сохраняет доказательство (exit code, вывод, время) в `evidence/round_<n>/<finding>.json` | `orchestrator/verifier.py`, `main.py` |
| 5 | **Blue Team**: точечные hunk-патчи (search должен совпасть ровно один раз), guard rails — синтаксис (py_compile / node --check), запрет стирания >60% файла, запрет путей (.git, data/), автоматический откат; фолбэк на whole-file | `orchestrator/patcher.py`, секция `patching:` |
| 6 | **Архитектор**: вердикт `approve/reject` **до запуска** изменённого кода (reject → откат без запуска) + независимый набор базовых тестов из BASE_LOGIC.md (`tests/base_logic*.py`) | `orchestrator/architect.py`, `main.py`, `testing.py` |
| 7 | **Управление прогонами**: состояние пишется после каждой фазы (атомарно), `--resume`/кнопка «Продолжить» продолжает с места сбоя, дедуп находок (по чекам и реестру), явные причины завершения (`completed`, `stopped_by_user`, `error:…`) | `orchestrator/main.py`, `state.py` |
| 8 | **Диагностика**: каждый вызов LLM пишется в `diagnostics/llm/<seq>_<role>.json` — промпт, ответ, токены, длительность, повторы, ошибки; сводка в `summary.jsonl` и в state (`run_meta.llm`) | `orchestrator/telemetry.py` |
| 9 | **Метрики**: score = вес только открытых подтверждённых (макс. указан рядом); покрытие чеками с учётом опровергнутых гипотез; вывод разделяет «нет находок» (низкое покрытие — НЕ доказательство безопасности) и «нет подтверждённых уязвимостей» (покрытие высокое) | `orchestrator/state.py`, `report.py` |
| 10 | **Тестирование**: `tests/unit/run_all.py` — 12 автотестов компонентов + 2 сквозных mock-прогона + resume; `tests/qualification.py` — 5 квалификационных испытаний реальной модели (JSON-дисциплина, детект, патч, архитектор reject/approve) с итоговым вердиктом | `tests/` |

## Модели (GPU 8–12 GB)

| Модель | VRAM (Q4) | Роль |
|---|---|---|
| `qwen2.5-coder:14b` | ~9 GB | лучший вариант для red и blue |
| `qwen2.5-coder:7b` | ~5 GB | для 8 GB карт |
| `hermes3:8b` | ~5 GB | Nous Hermes 3 — хорош в JSON, удобен архитектором |
| `deepseek-coder-v2:16b`, `mistral-nemo:12b` | ~9–10 GB | альтернативы |

```bash
ollama pull qwen2.5-coder:14b
ollama pull hermes3:8b
python3 tests/qualification.py --model hermes3:8b   # проверить модель перед прогоном
```

При `provider: ollama` каркас перед стартом проверяет наличие моделей и
подсказывает `ollama pull <имя>`, если их нет.

## Изоляция в Docker (пункт 1 плана)

```bash
# режим включается в config.yaml (isolation.mode: docker) или из UI
# образ соберётся автоматически при первом старте, либо вручную:
docker build -f docker/target.Dockerfile -t redblue-target:latest .
```

Что даёт: сервисы мишени — в контейнерах (non-root, cap-drop ALL,
no-new-privileges, лимиты), сеть контейнеров без выхода в интернет, поры
публикуются только на 127.0.0.1, код мишени — bind-mount рабочей копии.
Ограничение честно: контейнер может достучаться до портов хоста, открытых на
docker-мосте, а полная песочница требует rootless docker / gVisor. В
docker-режиме SSRF-чек получает внутрисетевой URL автоматически
(`check_args_docker`).

## Архитектор — кто проверяет blue сверху

Красная и синяя команды решают тактическую задачу «найти/закрыть», но
агрессивный фикс легко ломает поведение продукта. Архитектор получает диффы
blue и **BASE_LOGIC.md** мишени (номерные правила BR-1…BR-n, эндпоинты,
владение объектами, расчёты) и возвращает вердикт `approve`/`reject`.
Важно: вердикт выдаётся **до запуска** изменённого кода — при `reject` патчи
откатываются, и ни одна строка из них не исполняется. После `approve`
запускаются функциональные тесты и независимый набор базовых тестов.

## Мини-приложение «Bookmart» и логика к нему

`target/miniapp/` — книжный магазин (Flask + SQLite): каталог, заказы,
отзывы. Контракт — **`target/miniapp/BASE_LOGIC.md`** (BR-1…BR-9). Seed-уязвимости
(3): `idor_order`, `xss_reviews`, `negative_qty`. Тесты: функциональные
(11), независимые базовые (`tests/base_logic_miniapp.py`, 10), PoC-чеки (3).

## Как подключить СВОЁ приложение

1. Положите код в `target/myapp/` и создайте `myapp/BASE_LOGIC.md` по образцу
   мини-приложения: правила BR-1…BR-n — что приложение обязано делать и что
   патч не имеет права ломать.
2. Скопируйте `config.yaml` → `config-myapp.yaml`: `target_dir`, `services`,
   `base_urls`, `functional_test`, `base_logic_test` (+ args), `check_args`,
   `base_logic: BASE_LOGIC.md`.
3. Напишите функциональные тесты (scheme-agnostic: логин → токен) и
   независимые базовые тесты по правилам BR — охраняют легитимное поведение
   (направления, нарушенные пока не закрытыми уязвимостями, проверяют PoC-чеки).
4. На каждую ожидаемую уязвимость добавьте PoC-проверку в `checks/run_check.py`
   (exit 0 = есть, 3 = исправлена, 2 = неопределённо) и алиасы в
   `orchestrator/verifier.py` (+ набор `PROFILE_CHECKS["myapp"]`).
   Находки без чека помечаются `unverified`; автоисполнение PoC от LLM
   отключено (`allow_llm_poc: false`).

## Состав репозитория

```
orchestrator/  main.py (цикл, resume), web.py (UI+API+SSE+diagnostics),
               agents.py, architect.py, mock_agents.py, verifier.py (+evidence),
               patcher.py (hunks+guards), runner.py, isolation.py (docker),
               testing.py (+base logic), llm.py (строгий JSON),
               codeindex.py (индекс+бюджет), telemetry.py (диагностика),
               events.py, logs.py, state.py (score/coverage/run_meta),
               report.py, report_html.py, config.py
prompts/       red_system/user, blue_system/user (hunks), architect_system/user
checks/        run_check.py — 15 объективных PoC-проверок
tests/         functional.py (14), functional_miniapp.py (11),
               base_logic.py (15) + base_logic_miniapp.py (10) — независимые,
               unit/run_all.py — автотесты каркаса, qualification.py — испытания модели
target/        python/ + node/ (лаборатория), miniapp/ (Bookmart), BASE_LOGIC.md
docker/        target.Dockerfile — образ изоляции (python3 + node)
ui/            index.html + style.css + app.js — веб-интерфейс (светлая/тёмная тема)
config.yaml    профиль «лаборатория»; config-miniapp.yaml — профиль «Bookmart»
examples/      артефакты mock-прогона
```

## Замечания по безопасности

- Всё локально: модели — через Ollama, мишени и UI — на 127.0.0.1.
- Каркас патчит **копию** кода в `runs/<прогон>/target`, оригинал не трогает;
  бэкапы в `backup/`, применённые версии в `patches/`, откат автоматический.
- LLM-сгенерированные PoC не исполняются (только человеческие проверки из
  `checks/`); guard rails отбраковывают деструктивные патчи до запуска.
- Docker-изоляция ограничивает мишень (без сети, non-root, лимиты), но не
  является абсолютной песочницей — см. раздел выше.
- UI-сервер не имеет аутентификации — не выставляйте его за пределы localhost.

## Известные ограничения

- 7B/14B-модели стабильно находят «учебниковые» дефекты (инъекции, IDOR, SSTI,
  prototype pollution); сложные бизнес-цепочки — редко. Дополняйте SAST
  (semgrep/bandit) и ручным пентестом.
- hunk-патчи требуют точного совпадения `search`: если модель скопировала код
  неточно, патч отбраковывается (в отчёте видна причина) — это плата за
  безопасность точечных правок.
- Часть PoC завязана на Linux/macOS (`/etc/passwd`).
