# Запуск и обновление на Windows 11 (PowerShell 5.1)

Эта инструкция — для локальной среды: **Windows 11, PowerShell 5.1,
Python 3.12.10, RTX 5060 (8 ГБ VRAM), Docker Desktop, Ollama 0.40.15 на
`http://127.0.0.1:11435`**, модель для всех трёх ролей —
`hf.co/mradermacher/DeepSeek-V4-Pro-Qwen3.5-9B-UNCENSORED-heretic-GGUF:Q4_K_M`.

Профили `config.yaml` (лаборатория) и `config-miniapp.yaml` (Bookmart) уже
настроены под эту среду: провайдер `ollama`, endpoint `:11435`, одна модель на
все роли, `num_ctx: 4096`, `max_tokens: 1024`, бюджеты контекста пересчитаны.
Модель заново скачивать не нужно.

---

## 1. Обновление репозитория

```powershell
cd <путь-к-Sec>
git fetch --all
git status                 # если есть локальные правки:
git stash                  # отложить их
git pull --ff-only origin main
git stash pop              # вернуть правки (если откладывали)
```

Если после `pull --ff-only` конфликтов нет — всё. Ветки `legacy` это не
затрагивает (история сохраняется).

## 2. Окружение Python

PowerShell 5.1 по умолчанию запрещает запуск скриптов активации venv. Один раз:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Затем:

```powershell
cd <путь-к-Sec>
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt        # flask + pyyaml
```

Важно: запускайте оркестратор именно из активированного venv — код сервисов в
host-режиме под Windows автоматически подставляет интерпретатор
`sys.executable` вместо `python3` (иначе срабатывает заглушка Microsoft Store).

## 3. Проверка Ollama и модели

```powershell
# API отвечает на нестандартном порту 11435:
Invoke-RestMethod http://127.0.0.1:11435/api/tags | ConvertTo-Json -Depth 4

# Модель уже установлена - список покажет её имя целиком:
ollama list

# Список через оркестратор (читает ollama_url из config-файла):
python -m orchestrator.main --config config-miniapp.yaml --list-models
```

Ожидаемый вывод третьей команды: строка
`hf.co/mradermacher/DeepSeek-V4-Pro-Qwen3.5-9B-UNCENSORED-heretic-GGUF:Q4_K_M`.
Скачивать ничего не требуется.

## 4. Проверка Docker-изоляции

Docker Desktop должен быть запущен. Проверка выполняется через **реальный
продакшн-путь** (`orchestrator.isolation.DockerServices`): собирает образ
`redblue-target:latest`, если его нет, поднимает сервисы в контейнерах и
проверяет:

* лимиты (512 MB / 1 CPU / 256 pids / cap-drop ALL / no-new-privileges);
* привязку портов только к `127.0.0.1`;
* отсутствие интернет-доступа из изолированной сети (no-masquerade);
* работу трафика контейнер-контейнер (нужно межсервисным PoC-проверкам).

```powershell
python tools\check_docker_isolation.py                      # профиль Bookmart
python tools\check_docker_isolation.py --config config.yaml # профиль лаборатории
```

Все строки должны быть `PASS`; код возврата 0. Итоговое сообщение:
`PASS - Docker isolation works as configured`.

## 5. Проверка модели на JSON-контрактах (нейтральные тесты)

```powershell
python tools\model_contract_test.py                      # профиль Bookmart
python tools\model_contract_test.py --config config.yaml # профиль лаборатории
```

Тесты нейтральные (ревью стиля кода, рефакторинг-патч, проверка правила) —
содержания мишеней и методов атак в них нет. Проверяются контракты
приложения: строгий парсинг JSON, схемы `red` / `blue` / `architect`, и
«size probe» — промпт, собранный реальным индексатором из исходников мишени,
должен уложиться в окно `num_ctx - max_tokens`. Токены берутся из ответа
Ollama (`prompt_eval_count` / `eval_count`) — это измерение, а не оценка.
Критерий: **4/4** живых теста (критерий совпадает с модельной квалификацией
5-пунктового формата: минимум 4 прохода).

Если `size probe` не проходит (prompt_tokens больше лимита) — уменьшите
`context.budget_chars` в конфиге (шаг 500) и повторите. Если все живые тесты
дают транспортные ошибки — проверьте, что Ollama слушает именно `:11435`
(`ollama serve` либо переменная окружения `OLLAMA_HOST=127.0.0.1:11435`).

## 6. Запуск

Консоль (профиль Bookmart):

```powershell
python -m orchestrator.main --config config-miniapp.yaml --workdir run_miniapp1
```

Лаборатория:

```powershell
python -m orchestrator.main --config config.yaml --workdir run_lab1
```

Веб-интерфейс (там же можно переключать профили, провайдера и модели):

```powershell
python -m orchestrator.web          # http://127.0.0.1:8765
```

Прерванный прогон продолжается:

```powershell
python -m orchestrator.main --config config-miniapp.yaml --workdir run_miniapp1 --resume
```

Смотр результатов: `runs\<workdir>\reports\` (summary.md, metrics.csv,
dashboard.html), логи `logs\*.log`, все вызовы LLM с токенами и временем —
`diagnostics\llm\` (в UI: экран «Обзор» → `GET /api/diagnostics`).

---

## Бюджеты контекста: чем они обоснованы

Измеренная основа: **окно 4096 токенов стабильно на 100% GPU** (подтверждено
на этой машине). На его основе задано:

| Параметр | Значение | Обоснование |
| --- | --- | --- |
| `llm.num_ctx` | 4096 | измеренное стабильное окно |
| `llm.max_tokens` | 1024 | запас на генерацию JSON-ответа |
| `context.budget_chars` | 7000 | блок исходников (FILES) |
| `context.file_max_chars` | 2500 | файл больше — нарезается по символам |
| `context.known_json_chars` | 1200 | реестр находок в промпте RED |
| `context.findings_json_chars` | 2200 | JSON находок в промпте BLUE |
| `context.architect_base_logic_chars` | 3400 | BASE_LOGIC.md Bookmart влезает целиком (3136) |
| `context.architect_findings_chars` | 1200 | находки в промпте Архитектора |
| `context.architect_diffs_chars` | 2600 | диффы в промпте Архитектора |

Расчёт: лимит промпта = `num_ctx − max_tokens − 160` (запас на шаблон чата и
корректирующий повтор) = **2912 токенов**. Токенизация измерена токенизатором
семейства Qwen (основа этого GGUF-модели) на реальных шаблонах промптов и
исходниках мишеней: шаблоны ~4.4–4.7 символа/токен, код ~3.6–4.0, markdown
~2.7, JSON ~3.1–3.8. Худшие случаи проверены арифметически и укладываются в
2912 токенов с запасом ≥ 170 токенов. Контроль по факту — тест «size probe»
из раздела 5 и колонка `prompt_tokens` в `diagnostics/llm/summary.jsonl`.

Ручная подстройка: если `prompt_tokens` систематически ниже ~2200 — можно
поднять `budget_chars` на 500–1000; если выше 2850 — опустить. Изменять
`num_ctx` выше 4096 без повторной проверки VRAM не рекомендуется (Q4_K_M 9B
+ KV-кэш на 8 ГБ).

## Известные особенности Windows

* **Заглушка python3.** В host-режиме `python3`/`python` в `services.cmd`
  заменяются на `sys.executable` — заглушка Microsoft Store не вызывается.
* **Остановка сервисов.** На Windows завершение процессов идёт через
  `taskkill /F /T` (дерево процессов); порты не остаются занятыми после
  остановки прогона.
* **Docker CLI вне PATH.** Если `docker` не найден в PATH, поиск выполняется в
  стандартных путях Docker Desktop (`%ProgramFiles%\Docker\Docker\resources\bin`).
* **Bind-mount пути.** Путь монтируемой папки нормализуется к прямым слэшам
  (`C:/Users/...:/app`) — надёжно и в PowerShell, и из Python.
* **Порты заняты.** Если прошлый прогон не остановлен (или служит другой
  процесс), `check_docker_isolation.py` сообщит об этом до старта; завершите
  процесс или перезагрузите Docker Desktop (`wsl --shutdown` при зависшем WSL).
