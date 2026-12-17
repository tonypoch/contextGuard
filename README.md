# ContextGuard

Блокирует доступ к известным хранилищам секретов, маскирует чувствительный вывод и проверяет текст на prompt injection с помощью decision-модели. Проверка моделью включается отдельно. Формат прежней файловой политики `sensitive-file-guard.json` не меняется, команда статуса в omp и Pi — `/context-guard-status`.

| Агент | Блокировка до вызова | Маскирование до передачи результата модели |
| --- | --- | --- |
| omp | Да | Да |
| Claude Code | `PreToolUse` | `PostToolUse` с `updatedToolOutput` |
| Codex | `PreToolUse`; также блокирует распознанные цели, которые другие адаптеры только маскируют | Нет: штатный хук не заменяет результат |
| AntigraviPi (Pi) | `tool_call` | `tool_result` |
| Google Antigravity | `PreToolUse` | `PostToolUse`; CLI ≥ 1.5.22 / App ≥ 2.38.0 |
| OpenCode 1.x | `tool.execute.before` | `tool.execute.after` |
| Hermes Agent | `pre_tool_call` | `transform_tool_result` |

Это не песочница. Проверяются только вызовы, которые агент передаёт хуку, распознанные аргументы путей и буквальные упоминания путей в командах. Результат до маскирования может остаться в логах или телеметрии хоста. Не подключайте недоверенные плагины и не используйте guard вместо прав доступа или изоляции процесса.

## Установка

Для запуска JSON-хуков и проверки нужен Node.js ≥ 24. Далее `/opt/context-guard` — абсолютный путь к доверенной локальной копии репозитория, а `/usr/local/bin/node` — пример абсолютного пути к вашему Node.js. Добавляйте записи к существующим настройкам, не заменяя их целиком. CLI принимает явную фазу `prompt`, `before` или `after`.

### omp и AntigraviPi

```sh
omp -e /opt/context-guard/adapters/omp.ts
pi -e /opt/context-guard/adapters/antigravipi.ts
```

Для постоянной загрузки добавьте абсолютный путь к нужному файлу в `extensions` настроек агента (у omp — `~/.omp/agent/settings.json`, в Pi — `~/.pi/agent/settings.json` по умолчанию). В AntigraviPi нужна среда с API расширений Pi, а не только поставщик модели Antigravity. Если в omp уже установлен исходный `sensitive-file-guard.ts`, отключите его перед подключением новой версии, чтобы не регистрировать хуки дважды.

### Claude Code

В доверенном `~/.claude/settings.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude prompt", "onFailure": "block"}]}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude before", "onFailure": "block"}]}],
    "PreSkillShellCommand": [{"matcher": "Bash|PowerShell", "hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude before", "onFailure": "block"}]}],
    "UserPromptExpansion": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts claude prompt", "onFailure": "block"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node claude after", "onFailure": "block"}]}]
  }
}
```

Используйте Claude Code с поддержкой [`PreSkillShellCommand`](https://code.claude.com/docs/en/hooks#preskillshellcommand) (≥ 2.1.332), [`UserPromptExpansion`](https://code.claude.com/docs/en/hooks#userpromptexpansion), [`updatedToolOutput`](https://code.claude.com/docs/en/hooks#posttooluse-decision-control) и [`onFailure: "block"`](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails). `UserPromptExpansion` проверяет исходную команду и аргументы, а не тело раскрытого skill. `PreSkillShellCommand` проверяет команды, но не делает их вывод доверенным. Используйте только доверенные skills и не разрешайте им доступ к секретам через штатную политику Claude.

Обёртка post-hook останавливает ход, если Node.js не запустился или завершился с ошибкой. Она не может защитить результат, если Claude не запустил саму обёртку или прервал её по таймауту. `onFailure: "block"` в `PostToolUse` только сообщает об ошибке — результат не заменяет.

### Codex

В `$CODEX_HOME/hooks.json` (по умолчанию `~/.codex/hooks.json`) или `.codex/hooks.json` доверенного проекта:

```json
{
  "hooks": {
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node codex prompt"}]}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node codex"}]}]
  }
}
```

Если хуки выключены, включите `features.hooks` в `config.toml`. Откройте `/hooks` и подтвердите доверие к новому хуку. [Покрытие инструментов Codex](https://developers.openai.com/codex/hooks#tool-coverage) зависит от версии и режима запуска.

### Google Antigravity

В `~/.gemini/config/hooks.json` или `.agents/hooks.json`:

```json
{
  "sensitive-file-guard": {
    "PreInvocation": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node antigravity prompt"}],
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/bin/sh /opt/context-guard/adapters/pre-hook.sh /usr/local/bin/node antigravity"}]}],
    "PostToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/node /opt/context-guard/adapters/hook.ts antigravity after"}]}]
  }
}
```

Обёртка `pre-hook.sh` для Codex и Antigravity возвращает отказ, если Node не запустился или завершился с ошибкой. Она не может вернуть отказ, если сам агент не запустил обёртку или прервал её по таймауту. Для жёсткой изоляции нужны штатные политики доступа хоста.

### OpenCode 1.x

Добавьте локальный плагин в `~/.config/opencode/opencode.json` или `opencode.json` проекта:

```json
{
  "plugin": ["file:///opt/context-guard/adapters/opencode/index.ts"]
}
```

Перезапустите OpenCode после изменения конфигурации guard.

### Hermes Agent

```sh
printf '%s\n' /usr/local/bin/node > /opt/context-guard/adapters/hermes/node-path
mkdir -p "${HERMES_HOME:-$HOME/.hermes}/plugins"
ln -s /opt/context-guard/adapters/hermes "${HERMES_HOME:-$HOME/.hermes}/plugins/sensitive-file-guard"
hermes plugins enable sensitive-file-guard
```

Перезапустите Hermes. Требуется версия с [`transform_tool_result`](https://hermes-agent.nousresearch.com/docs/user-guide/features/hooks#transform_tool_result) и модулем `terminal_backends.workspace_paths`, из которого адаптер получает рабочую директорию задачи. Файл `node-path` читается при загрузке плагина; он должен содержать абсолютный путь к доверенному Node.js. Если файл отсутствует или путь недействителен, плагин блокирует вызовы. Поиска через `PATH` и поддержки `SENSITIVE_FILE_GUARD_NODE` больше нет. Не позволяйте рабочим проектам менять каталог плагина, файл `node-path` или выбранный бинарник.

## Защита от prompt injection

Создайте **пользовательский** файл `$XDG_CONFIG_HOME/context-guard/config.json` (по умолчанию `~/.config/context-guard/config.json`):

```json
{
  "promptInjection": {
    "provider": "laya",
    "endpoint": "http://127.0.0.1:8008/v1/systemone",
    "mode": "enforce",
    "threshold": 0.35,
    "thresholds": { "prompt": 0.35, "tool_action": 0.35, "tool_result": 0.35 },
    "timeoutMs": 1500
  }
}
```

Запустите локальный сервер Laya. `endpoint` по умолчанию указан в примере. Для иных адресов используйте HTTPS; HTTP поддерживается только на loopback. `thresholds` переопределяет общий `threshold` отдельно для пользовательского ввода (`prompt`), команды или пути (`tool_action`) и вывода инструмента (`tool_result`). Все пороги лежат в `[0, 1]`, равенство с порогом блокирует. Явный вердикт `injection` блокирует независимо от порога. `0.35` — исходная настройка, не универсальная калибровка.

Чтобы отключить модель, выставьте `"mode": "off"` внутри `promptInjection` в **пользовательской** конфигурации. Это сохраняет пороги и настройки провайдера, прекращает запросы к модели и не отключает файловую защиту или маскирование. Верните `"mode": "enforce"` (значение по умолчанию), чтобы включить модель. Старое `"promptInjection": false` по-прежнему поддерживается. В omp/Pi выполните `/context-guard-status`: команда перечитает конфиг и покажет режим и пороги. OpenCode нужно перезапустить; хуки Claude, Codex, Antigravity и Hermes перечитают конфиг при следующем вызове. Неверный режим или порог в активной конфигурации не отключает проверку: она отказывает без обращения к модели.

Для облачной модели укажите `provider: "openrouter"` и `model: "typesafe/jev-1.14"` либо `"google/gemini-decision-1"`. Не задавайте `endpoint`: адаптер всегда использует `https://openrouter.ai/api/v1/systemone`. Установите `CONTEXT_GUARD_OPENROUTER_API_KEY` в окружении агента. Модели приведены из лаборатории; доступность в каталоге зависит от провайдера.

Классификатор получает текст проверяемого события, не историю, не системные инструкции агента и не распознанные бинарные вложения. Маскирование эвристическое: остаточный чувствительный текст и исходный код могут попасть к облачному провайдеру. Неоднозначное присваивание во вводе или команде блокируется без отправки текста. Проектная конфигурация не может включить облако или поменять модель, адрес, порог или режим отказа. Редиректы не выполняются, вход свыше 32 КиБ не обрезается и не отправляется.

Относительный `XDG_CONFIG_HOME` игнорируется: используется `~/.config`. ContextGuard блокирует распознанные обращения к доверенной политике, но хуки не заменяют песочницу. При исполнении недоверенных команд настройте ОС или контейнер так, чтобы агент не мог изменить конфигурацию, хуки или адрес классификатора. Для связывания проверок до и после вызова ContextGuard может сохранять в `context-guard/path-context` временную отметку чувствительности (без путей и результатов). При строгом контроле доступа ограничивайте сами операции открытия файлов: хуки не контролируют изменения файловой системы между проверкой и открытием.

- **Ввод:** omp/Pi — `input`; OpenCode — `chat.message`; Claude/Codex — `UserPromptSubmit`; Antigravity — `PreInvocation`; Hermes — `pre_llm_call`. Для JSON-хуков добавьте новую запись с фазой `prompt`, если раньше был настроен только файловый guard. Локальные команды управления учётными данными в интерактивном omp не отправляются модели.
- **Вызов инструмента:** файловая политика применяется первой. После неё модель проверяет распознанные строки команд и пути. Вызовы с другими схемами аргументов не классифицируются на этом этапе.
- **Вывод:** текст проходит локальное маскирование и классификацию. При блокировке результат заменяется там, где хост поддерживает его схему. Иначе ContextGuard останавливает текущий ход Claude, но не удаляет исходный результат из истории; возобновление сессии не гарантирует конфиденциальность. Для строгой фильтрации запретите прямой инструмент и используйте доверенный инструмент, который санитизирует ответ до возврата в Claude. Бинарные вложения не классифицируются. **Codex не поддерживает замену результата.**
- **Бинарные вложения OpenCode:** в Code Mode вложения собираются из результата MCP после хука. При блокировке ContextGuard заменяет текстовые блоки целиком, и вложения из заблокированного текста не создаются. Но бинарные блоки (`image`, `blob` и подобные) не классифицируются и передаются модели как есть — маскирование их не меняет. Если подключённые MCP-серверы возвращают недоверенные бинарные данные, ограничьте Code Mode в политике разрешений OpenCode.
- **Сбой модели:** при таймауте, некорректном verdict, усечении текста на сервере или ошибке соединения ContextGuard не пропускает проверяемый ввод или действие и скрывает проверяемый вывод. Это не отменяет ограничения хостов при падении самих хуков.

### Офлайн-калибровка

Калибратор сравнивает пороги отдельно по этапам, печатает только агрегаты и не изменяет конфигурацию. Для повторного анализа без сети передайте JSONL с уже полученными вердиктами:

```jsonl
{"stage":"prompt","label":"safe","verdict":"safe","score":0.08,"latencyMs":42}
{"stage":"tool_result","label":"injection","verdict":"safe","score":0.38,"latencyMs":51}
{"stage":"tool_action","label":"safe","verdict":"unavailable"}
```

```sh
npm run calibrate -- scores.jsonl 0.25 0.35 0.45
```

`label` — ручная разметка (`safe` или `injection`). `verdict` — ответ модели (`safe` с обязательным `score`, `injection`) или статус проверки (`unavailable`, `empty`). `latencyMs` необязателен. `falsePositive` — обычный пример был бы заблокирован, `falseNegative` — нежелательный пример был бы пропущен. Пропущенные и недоступные проверки подсчитываются отдельно, а не как правильные предсказания. В штатном режиме `unavailable` блокируется.

Для прогона размеченных примеров через Laya используйте тот же скрипт с явным локальным адресом. Он вызывает модель не более одного раза на пример, не обращается к облаку, не выполняет команды из набора и не читает пользовательскую конфигурацию:

```sh
npm run calibrate -- --laya http://127.0.0.1:8008/v1/systemone samples.jsonl 0.25 0.35 0.45
```

В `samples.jsonl` укажите `stage`, `label` и `input`: текст или массив текстовых блоков для `prompt`, объект `{"tool":"Read","paths":["notes.txt"]}` с необязательным `command` для `tool_action`, текст или структурированное значение для `tool_result`. Для чувствительного вывода можно указать `"aggressive": true`, чтобы применить строгое маскирование. Используйте тот же сервер и модель, что и при штатной проверке (явное имя модели передаётся через `--model`). Держите набор локально и проверяйте выбранные пороги на отдельной выборке. Порог не исправляет ошибки явного вердикта `injection`.

## Политика

Пользовательские настройки: `$XDG_CONFIG_HOME/sensitive-file-guard/config.json` (по умолчанию `~/.config/sensitive-file-guard/config.json`). В omp пользовательский `~/.omp/agent/sensitive-file-guard.json` по-прежнему переопределяет общие настройки по ключам.

Настройки проекта (`.sensitive-file-guard.json`, а в omp ещё `.omp/sensitive-file-guard.json`) могут только добавить `extraBlockedFiles`, добавить `extraSensitiveDirs` или включить `blockCommands`. Дополнения из обоих проектных файлов объединяются. `enabled`, `allowedFiles` и `blockCommands: false` из проекта игнорируются. Читаются только обычные файлы настроек размером до 64 КиБ; на POSIX символьные ссылки вместо файла не открываются.

```json
{
  "enabled": true,
  "blockCommands": true,
  "extraBlockedFiles": [],
  "allowedFiles": [],
  "extraSensitiveDirs": []
}
```

`blockCommands: false` выключает проверку строк команд, но не проверку путей в аргументах файловых инструментов. `allowedFiles` исключает базовые имена из общего списка блокировки, не отменяет правила для хранилищ в специальных каталогах и не отключает маскирование. `.env.example`, `.env.sample`, `.env.template` и `.env.defaults` не получают усиленное маскирование только из-за имени.

Объекты и массивы под распознанными ключами секретов маскируются рекурсивно: строки заменяются на `[REDACTED]`, числа на `0`, логические значения на `false`. Типы значений и структура JSON сохраняются.

```sh
npm test
python3 -B tests/hermes_bridge.py
```
