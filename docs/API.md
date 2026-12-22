# Документация API сервиса DigitalGulag (`IService`)

Сервис работает локально как Windows-служба и отдаёт единый интерфейс `DigitalGulag.Contracts.IService` через **StreamJsonRpc** поверх именованного канала (**Named Pipe**).

> Все методы потокобезопасны. Изменяющие политики операции сериализуются внутри сервиса.

---

## 1. Подключение к сервису

- **Канал по умолчанию:** `\\.\pipe\DigitalGulag.Service` (задаётся в `appsettings.json` → `DigitalGulag:PipeName`).
- **Транспорт:** `NamedPipeServerStream` / `NamedPipeClientStream` (двунаправленный, асинхронный).
- **Формат:** `StreamJsonRpc` с `JsonMessageFormatter` и `HeaderDelimitedMessageHandler` (это же по умолчанию использует `JsonRpc.Attach<IService>(pipe)`).
- **Права доступа к каналу:** `SYSTEM`, `Administrators` и пользователь, под которым запущен процесс сервиса.
- **Сборка с контрактами:** подключите проект или DLL `DigitalGulag.Contracts`.

### Минимальный пример на C#

```csharp
using System.IO.Pipes;
using DigitalGulag.Contracts;
using StreamJsonRpc;

await using var pipe = new NamedPipeClientStream(
    serverName: ".",
    pipeName: "DigitalGulag.Service",
    direction: PipeDirection.InOut,
    options: PipeOptions.Asynchronous);

await pipe.ConnectAsync(5000);

IService api = JsonRpc.Attach<IService>(pipe);

// Подписка на события (приходят с сервера в реальном времени)
api.ProcessStarted += (_, e) => Console.WriteLine($"Запущен: {e.Name} (PID {e.ProcessId})");
api.ProcessExited  += (_, e) => Console.WriteLine($"Завершён: {e.Name} (PID {e.ProcessId})");
api.AppBlocked     += (_, e) => Console.WriteLine($"Заблокирован: {e.Name} — {e.Reason}");

ServiceStatus status = await api.GetStatusAsync();
Console.WriteLine($"Готов: {status.IsInitialized}, админ: {status.IsRunningAsAdministrator}");
```

---

## 2. Общие типы и коды ошибок

### `OperationResult` и `OperationResult<T>`

Почти все изменяющие методы возвращают этот объект вместо выбрасывания исключений:

| Поле | Тип | Описание |
| --- | --- | --- |
| `Success` | `bool` | `true`, если операция выполнена успешно. |
| `ErrorCode` | `string?` | Код ошибки из `ErrorCodes` (если `Success == false`). |
| `Message` | `string?` | Понятное описание результата или ошибки. |
| `ValidationErrors` | `List<RuleValidationError>` | Список ошибок валидации (если `ErrorCode == "VALIDATION_FAILED"`). |
| `Data` | `T?` | Полезные данные (только у `OperationResult<T>`). |

### `RuleValidationError`

| Поле | Тип | Описание |
| --- | --- | --- |
| `RuleId` | `Guid?` | ID правила, в котором найдена ошибка (`null` для ошибок уровня всей политики). |
| `Field` | `string` | Имя проблемного поля. |
| `Message` | `string` | Что именно не так. |

### `ErrorCodes`

| Константа | Значение | Когда возвращается |
| --- | --- | --- |
| `ValidationFailed` | `"VALIDATION_FAILED"` | Невалидное правило, политика или входные параметры. |
| `NotFound` | `"NOT_FOUND"` | Правило, процесс, пакет или ПО не найдены. |
| `AccessDenied` | `"ACCESS_DENIED"` | Не хватает прав (например, нет прав администратора). |
| `ProtectedProcess` | `"PROTECTED_PROCESS"` | Попытка убить или перезапустить защищённый системный процесс или сам сервис. |
| `PolicyBlocked` | `"POLICY_BLOCKED"` | Попытка запустить через `StartProcessAsync` запрещённое активной политикой приложение. |
| `ProcessExited` | `"PROCESS_EXITED"` | Процесс уже завершился или завершился во время операции. |
| `RollbackUnavailable` | `"ROLLBACK_UNAVAILABLE"` | Нет сохранённого предыдущего состояния для отката. |
| `ApplyFailed` | `"APPLY_FAILED"` | Не удалось применить политику приложений (выполнен автоматический откат). |
| `FirewallError` | `"FIREWALL_ERROR"` | Ошибка работы с Windows Firewall COM API (при применении выполняется попытка отката). |
| `SoftwareOperationFailed` | `"SOFTWARE_OPERATION_FAILED"` | Установщик/деинсталлятор не запустился, не найден или завершился с ненулевым кодом (кроме `3010`). |
| `NotInitialized` | `"NOT_INITIALIZED"` | Зарезервированный код (в текущей реализации не возвращается). |
| `Cancelled` | `"CANCELLED"` | Операция отменена через `CancellationToken` или превысила таймаут. |
| `InternalError` | `"INTERNAL_ERROR"` | Прочая внутренняя ошибка (подробности в `Message`). |

---

## 3. События (`IService`)

| Событие | Аргументы | Когда приходит |
| --- | --- | --- |
| `ProcessStarted` | `ProcessEventArgs` | WMI/WQL обнаружил запуск нового процесса. |
| `ProcessExited` | `ProcessEventArgs` | WMI/WQL обнаружил завершение процесса. |
| `AppBlocked` | `AppBlockedEventArgs` | Процесс нарушил политику приложений (и при старте, и при применении политики к уже запущенным процессам). |

### `ProcessEventArgs`
- `ProcessId` (`int`) — PID процесса.
- `ParentProcessId` (`int?`) — PID родительского процесса.
- `Name` (`string`) — имя процесса/файла.
- `ExecutablePath` (`string?`) — полный путь к `.exe`, если доступен.
- `Timestamp` (`DateTimeOffset`) — время фиксации события.

### `AppBlockedEventArgs`
- `ProcessId` (`int`), `Name` (`string`), `ExecutablePath` (`string?`).
- `RuleId` (`Guid?`), `RuleName` (`string?`) — сработавшее правило (в режиме `Whitelist` может быть `null`, если процесс просто не попал в список разрешённых).
- `Reason` (`string`) — причина блокировки.
- `Terminated` (`bool`) — удалось ли завершить процесс.
- `AuditOnly` (`bool`) — `true`, если включён режим только аудита (процесс не убивался).
- `Timestamp` (`DateTimeOffset`).

---

## 4. Методы жизненного цикла и диагностики

| Метод | Возвращает | Описание |
| --- | --- | --- |
| `InitializeAsync(ct)` | `Task<OperationResult>` | Загружает сохранённые постоянные политики с диска, применяет их, запускает WMI-наблюдатели и таймер снятия просроченных правил. Вызывается автоматически при старте службы; повторный вызов безопасен. |
| `ShutdownAsync(ct)` | `Task<OperationResult>` | Останавливает таймер истечения правил и WMI-наблюдатели. Вызывается автоматически при остановке службы. |
| `GetStatusAsync(ct)` | `Task<ServiceStatus>` | Возвращает текущее состояние сервиса. |
| `EmergencyResetAsync(ct)` | `Task<OperationResult>` | **Аварийный сброс:** сбрасывает политики приложений и сети, удаляет все правила брандмауэра с префиксом `DigitalGulag_`, восстанавливает исходный `DefaultOutboundAction` (если менялся) и очищает файл состояния на диске. |
| `SyncWithControlServerAsync(ct)` | `Task<OperationResult>` | **Не используется (заглушка).** Связь с центральным сервером не входит в этот сервис; сейчас бросает `NotImplementedException` (на клиенте `RemoteInvocationException`). |
| `ReportStatusToControlServerAsync(ct)` | `Task<OperationResult>` | **Не используется (заглушка).** Сейчас бросает `NotImplementedException` (на клиенте `RemoteInvocationException`). |

### `ServiceStatus`

| Поле | Тип | Описание |
| --- | --- | --- |
| `IsInitialized` | `bool` | Инициализирован ли сервис. |
| `IsAppWatcherRunning` | `bool` | Работают ли WMI/WQL наблюдатели процессов. |
| `IsRunningAsAdministrator` | `bool` | Запущен ли сервис с правами администратора. |
| `IsControlServerConfigured` | `bool` | Всегда `false` (центральный сервер не используется). |
| `AppPolicyMode` | `AppPolicyMode` | Текущий режим контроля приложений. |
| `ActiveAppRuleCount` | `int` | Число активных прямо сейчас правил приложений. |
| `NetworkPolicyMode` | `NetworkPolicyMode` | Текущий режим контроля сети. |
| `ActiveNetworkRuleCount` | `int` | Число активных прямо сейчас сетевых правил. |
| `StartedAt` | `DateTimeOffset` | Время запуска сервиса. |
| `LastError` | `string?` | Последняя зафиксированная ошибка, если была. |
| `PipeName` | `string` | Имя Named Pipe. |
| `Version` | `string` | Версия сборки сервиса. |

---

## 5. Политики запуска приложений

> **Важно про механизм блокировки:** используются WMI/WQL события `__InstanceCreationEvent` / `__InstanceDeletionEvent` для `Win32_Process` (интервал опроса задаётся `WmiPollIntervalSeconds`, минимум 1 сек). Процесс фиксируется **после** запуска и сразу завершается, если он запрещён и `AuditOnly == false`. Предотвратить запуск *до* создания процесса этот механизм не умеет.

### Режимы `AppPolicyMode`
- `Unrestricted (0)` — ограничений нет.
- `Blacklist (1)` — разрешено всё, кроме явно запрещённых правил.
- `Whitelist (2)` — запрещено всё, кроме явно разрешённых правил и системных исключений (`explorer`, `conhost`, `dwm` и др., список в `ServiceOptions.WhitelistSystemExceptions`).
- `Custom (3)` — применяются только явно заданные правила; если ни одно не совпало, процесс разрешён.

### Как разрешаются конфликты
1. Защищённые системные процессы (`System`, `csrss`, `lsass`, `svchost`, сам `DigitalGulag.Service` и др.) **всегда разрешены**.
2. Рассматриваются только активные правила: `IsEnabled == true`, `StartsAt <= now` (если задано) и `EndsAt > now` (если задано).
3. Сортировка по убыванию `Priority`.
4. При одинаковом `Priority` правило **`Deny` приоритетнее `Allow`**.
5. Берётся первое совпавшее правило.

### Критерии совпадения `AppMatchType`
- `FileName (0)` — имя файла без учёта регистра и с/без `.exe` (например, `notepad` или `notepad.exe`).
- `FullPath (1)` — полный абсолютный путь к исполняемому файлу (без учёта регистра).
- `Sha256 (2)` — SHA-256 файла: ровно 64 hex-символа (пробелы, `-` и `:` игнорируются, регистр не важен).
- `Publisher (3)` — поиск подстроки (без учёта регистра) в `Subject` сертификата цифровой подписи файла.

### Методы

| Метод | Возвращает | Описание |
| --- | --- | --- |
| `GetAppPolicyStateAsync(ct)` | `Task<AppPolicyState>` | Фактическое состояние контроля приложений и список активных правил. |
| `GetAppRulesAsync(ct)` | `Task<IReadOnlyList<AppRule>>` | Все сохранённые правила (включая выключенные и отложенные), отсортированные по приоритету и имени. |
| `UpsertAppRuleAsync(rule, ct)` | `Task<OperationResult<Guid>>` | Создаёт новое или обновляет существующее правило (по `Id`). Если `Id == Guid.Empty`, генерируется новый. Сразу проверяет уже запущенные процессы. |
| `DeleteAppRuleAsync(ruleId, ct)` | `Task<OperationResult>` | Удаляет правило по `Id` (если правила нет — возвращает `NOT_FOUND`). |
| `SetAppRuleEnabledAsync(ruleId, enabled, ct)` | `Task<OperationResult>` | Включает или выключает правило и сразу перепроверяет запущенные процессы. |
| `ApplyAppPolicyAsync(policy, ct)` | `Task<OperationResult>` | Меняет `Mode`/`AuditOnly` и **добавляет/обновляет** правила из `policy.Rules` (без дублирования по `Id`), сохраняя старые правила, которых нет в запросе. |
| `ReplaceAppPolicyAsync(policy, ct)` | `Task<OperationResult>` | Меняет `Mode`/`AuditOnly` и **полностью заменяет** набор правил на `policy.Rules`. |
| `ValidateAppPolicyAsync(policy, ct)` | `Task<OperationResult<IReadOnlyList<RuleValidationError>>>` | Проверяет политику без применения. |
| `RollbackAppPolicyAsync(ct)` | `Task<OperationResult>` | Откатывается к предыдущему состоянию (хранится 1 последний шаг). |
| `ResetAppPolicyAsync(ct)` | `Task<OperationResult>` | Переключает в `Unrestricted`, выключает `AuditOnly` и очищает все правила приложений. |
| `CheckAppComplianceAsync(executablePathOrName, ct)` | `Task<AppComplianceResult>` | Проверяет, разрешено ли указанное приложение по текущей политике (по имени или полному пути). |

### Модели

**`AppRule`**
- `Id` (`Guid`), `Name` (`string`, обязательно), `Description` (`string`).
- `Action` (`AppRuleAction`: `Allow = 0`, `Deny = 1`).
- `MatchType` (`AppMatchType`), `MatchValue` (`string`, обязательно).
- `Priority` (`int`, больше = выше).
- `StartsAt` (`DateTimeOffset?`), `EndsAt` (`DateTimeOffset?`, если оба заданы, `EndsAt > StartsAt`).
- `IsEnabled` (`bool`, по умолчанию `true`).
- `PersistAfterReboot` (`bool`) — если `true`, правило сохраняется в `state.json` и переживает перезапуск службы/ПК. Временные правила с истёкшим `EndsAt` удаляются локально автоматически.

**`AppPolicySnapshot`**
- `Mode` (`AppPolicyMode`, по умолчанию `Unrestricted`).
- `AuditOnly` (`bool`) — если `true`, нарушения только логируются и шлют `AppBlocked`, но процессы не убиваются.
- `Rules` (`List<AppRule>`).

**`AppPolicyState`**
- `Mode`, `AuditOnly`, `IsWatcherRunning`, `CanRollback`.
- `TotalRuleCount` (все правила), `ActiveRuleCount` (действующие сейчас).
- `BlockedEventsCount` (сколько раз сработала блокировка с момента запуска).
- `LastUpdatedAt`, `ActiveRules`.

**`AppComplianceResult`**
- `IsAllowed` (`bool`), `IsProtectedSystemProcess` (`bool`), `Mode` (`AppPolicyMode`).
- `MatchedRuleId` (`Guid?`), `MatchedRuleName` (`string?`), `Reason` (`string`).

### Пример: заблокировать `notepad.exe` на 10 минут

```csharp
var res = await api.ApplyAppPolicyAsync(new AppPolicySnapshot
{
    Mode = AppPolicyMode.Blacklist,
    AuditOnly = false,
    Rules =
    [
        new AppRule
        {
            Name = "Блокировка Блокнота",
            Action = AppRuleAction.Deny,
            MatchType = AppMatchType.FileName,
            MatchValue = "notepad.exe",
            Priority = 100,
            EndsAt = DateTimeOffset.UtcNow.AddMinutes(10),
            PersistAfterReboot = false
        }
    ]
});
```

---

## 6. Управление процессами

| Метод | Возвращает | Описание |
| --- | --- | --- |
| `GetRunningProcessesAsync(ct)` | `Task<IReadOnlyList<ProcessInfo>>` | Список запущенных процессов (через WMI, с fallback на `Process.GetProcesses()`). Поле `User` в массовом списке не заполняется ради скорости. |
| `GetProcessInfoAsync(processId, ct)` | `Task<ProcessInfo?>` | Подробная информация по одному процессу, включая `User` (`DOMAIN\user`). Возвращает `null`, если процесса нет. |
| `GetProcessTreeAsync(processId, ct)` | `Task<ProcessTreeInfo?>` | Сам процесс, его родитель (`Parent`) и прямые дочерние процессы (`Children`). |
| `StartProcessAsync(request, ct)` | `Task<OperationResult<ProcessInfo>>` | Запускает приложение с проверкой активной политики (если запрещено и не `AuditOnly` — `POLICY_BLOCKED`). Когда служба запущена в Session 0 и `RunInInteractiveUserSession == true`, запускает в активной интерактивной сессии пользователя (`CreateProcessAsUser`). |
| `TerminateProcessAsync(processId, force = false, gracefulTimeoutMs = 3000, ct)` | `Task<OperationResult>` | Сначала пытается закрыть окно штатно (`CloseMainWindow`) и ждёт `gracefulTimeoutMs`. Если не вышло и `force == true` — убивает дерево процессов (`Kill(entireProcessTree: true)`). Защищённые процессы и PID `<= 4` отклоняются с `PROTECTED_PROCESS`. |
| `TerminateProcessesAsync(criteria, ct)` | `Task<OperationResult<int>>` | Завершает группу процессов по критериям (все заданные фильтры работают как логическое «И»). Возвращает количество успешно завершённых процессов. Защищённые процессы пропускаются. |
| `RestartProcessAsync(processId, ct)` | `Task<OperationResult<ProcessInfo>>` | Принудительно завершает процесс и запускает его снова по сохранённому пути и аргументам командной строки (в интерактивной сессии, если `SessionId > 0`). |

### Модели

**`ProcessInfo`**: `ProcessId`, `ParentProcessId`, `Name`, `ExecutablePath`, `CommandLine`, `User`, `StartTime`, `SessionId`, `IsProtected`, `IsCompliant`, `NonComplianceReason`.

**`ProcessTreeInfo`**: `Process` (`ProcessInfo`), `Parent` (`ProcessInfo?`), `Children` (`List<ProcessInfo>`).

**`ProcessStartRequest`**:
- `ExecutablePath` (`string`, обязательно).
- `Arguments` (`string?`).
- `WorkingDirectory` (`string?`, по умолчанию папка с `.exe`).
- `RunInInteractiveUserSession` (`bool`, по умолчанию `true`).

**`ProcessKillCriteria`** (нужно указать хотя бы один фильтр):
- `NameContains` (`string?`) — подстрока в имени.
- `ExactFileName` (`string?`) — точное имя (без учёта регистра и `.exe`).
- `ExecutablePathPrefix` (`string?`) — начало пути к файлу.
- `ProcessIds` (`List<int>`) — конкретные PID.
- `OnlyNonCompliant` (`bool`) — только нарушающие текущую политику.
- `Force` (`bool`, по умолчанию `true`).
- `GracefulTimeoutMs` (`int`, по умолчанию `3000`).

---

## 7. Управление установленным ПО

Список читается из веток реестра `Uninstall`: `HKLM64`, `HKLM32`, `HKCU` (системные компоненты `SystemComponent=1` пропускаются, дубликаты отсеиваются по `Name|Version|Publisher`).

> Если в настройках `RequireAdminForSoftwareOperations == true` (по умолчанию), установка и удаление требуют прав администратора (`ACCESS_DENIED`).

| Метод | Возвращает | Описание |
| --- | --- | --- |
| `GetInstalledSoftwareAsync(ct)` | `Task<IReadOnlyList<InstalledSoftwareInfo>>` | Весь список установленного ПО, отсортированный по имени. |
| `FindInstalledSoftwareAsync(nameQuery, ct)` | `Task<InstalledSoftwareInfo?>` | Ищет по точному `Id`, затем по точному `Name`, затем по подстроке в `Name`. |
| `InstallSoftwareAsync(request, ct)` | `Task<OperationResult<SoftwareOperationStatus>>` | Запускает локальный пакет `.msi` (через `msiexec.exe /i`, при `Silent=true` добавляет `/qn /norestart`) или `.exe` (тихие флаги нужно передать в `Arguments`). Таймаут ограничивается диапазоном `10..3600` сек. Коды выхода `0` и `3010` считаются успехом. |
| `UninstallSoftwareAsync(softwareNameOrId, silent = true, ct)` | `Task<OperationResult<SoftwareOperationStatus>>` | Ищет ПО и запускает `QuietUninstallString` (если `silent == true` и ключ есть) либо `UninstallString` (для `msiexec` автоматически меняет `/I` на `/X` и дописывает `/qn /norestart`). |
| `GetSoftwareOperationStatusAsync(operationId, ct)` | `Task<SoftwareOperationStatus?>` | Возвращает статус операции установки/удаления по её `OperationId` (хранится в памяти текущего запуска службы). |

> Даже если установка/удаление завершились ошибкой или отменой (`Success == false`), в `OperationResult<SoftwareOperationStatus>.Data` обычно лежит актуальный `SoftwareOperationStatus` с `ExitCode` и `ErrorMessage`.

### Модели

- **`InstalledSoftwareInfo`**: `Id`, `Name`, `Version`, `Publisher`, `InstallLocation`, `UninstallString`, `QuietUninstallString`, `Scope` (`"HKLM64"`, `"HKLM32"` или `"HKCU"`).
- **`SoftwareInstallRequest`**: `PackagePath`, `Arguments`, `Silent` (по умолчанию `true`), `TimeoutSeconds` (по умолчанию `600`).
- **`SoftwareOperationState`**: `Pending (0)`, `Running (1)`, `Succeeded (2)`, `Failed (3)`, `Cancelled (4)`.
- **`SoftwareOperationStatus`**: `OperationId`, `OperationType` (`"Install"` / `"Uninstall"`), `Target`, `State`, `ExitCode`, `ErrorMessage`, `StartedAt`, `CompletedAt`.

---

## 8. Политики сети (Windows Firewall COM API)

Сервис управляет правилами через `HNetCfg.FwPolicy2` / `HNetCfg.FWRule`.

**Важные особенности:**
- Все правила сервиса создаются с префиксом `DigitalGulag_` и группой `DigitalGulag` — чужие и системные правила брандмауэра **никогда не меняются и не удаляются**.
- Повторное применение политики не создаёт дубликатов.
- При ошибке применения автоматически выполняется попытка отката к предыдущему состоянию.
- Так как в Windows Firewall правила `Block` всегда сильнее `Allow`, сервис **сам разрешает конфликты по приоритету**: из диапазонов адресов низкоприоритетного `Block` вычитаются адреса перекрывающегося `Allow` с более высоким `Priority` (поддерживаются IPv4 и IPv6).
- Домены (`RemoteDomains`) резолвятся через DNS на момент применения политики. Если домен не удалось разрешить (и в правиле не указаны `RemoteAddresses`), правило пропускается, чтобы случайно не заблокировать вообще весь трафик.
- Списки `ControlServerEndpoints` и `ServiceExcludedAddresses` задаются как адреса/подсети/IP:Port-исключения, которые не блокируются. Если в переданном снимке они пустые, сервис сохраняет текущие (изначально берутся из `appsettings.json`).

### Режимы `NetworkPolicyMode`
- `Unrestricted (0)` — все управляемые правила снимаются (если только не выставлены `BlockInternet` или `BlockLocalNetwork`).
- `Blacklist (1)` — трафик разрешён, кроме явно заблокированного.
- `Whitelist (2)` — для профилей Domain/Private/Public сохраняется исходный `DefaultOutboundAction`, ставится `BLOCK`, автоматически добавляются `Allow` для loopback (`127.0.0.0/8`, `::1`), DHCPv4/v6, DNS (UDP/TCP 53) и исключений. При сбросе исходный `DefaultOutboundAction` восстанавливается.
- `Isolation (3)` — блокируется интернет (публичные IPv4/IPv6 кроме исключений и явных широких `Allow`-правил), локальная сеть и служебные исключения остаются доступны.
- `Custom (4)` — применяются только заданные правила.

### Перечисления
- `NetworkRuleAction`: `Allow (0)`, `Block (1)`.
- `NetworkDirection`: `Inbound (0)`, `Outbound (1)`, `Both (2)`.
- `NetworkProtocol`: `Any (0)`, `Tcp (1)`, `Udp (2)`, `IcmpV4 (3)`, `IcmpV6 (4)`.

### Методы

| Метод | Возвращает | Описание |
| --- | --- | --- |
| `GetNetworkPolicyStateAsync(ct)` | `Task<NetworkPolicyState>` | Текущий режим, флаги, активные правила и список реально созданных правил в Windows Firewall (`AppliedFirewallRules`). |
| `GetNetworkRulesAsync(ct)` | `Task<IReadOnlyList<NetworkRule>>` | Все сохранённые сетевые правила, отсортированные по приоритету и имени. |
| `UpsertNetworkRuleAsync(rule, ct)` | `Task<OperationResult<Guid>>` | Добавляет/обновляет правило по `Id` и сразу синхронизирует брандмауэр. |
| `DeleteNetworkRuleAsync(ruleId, ct)` | `Task<OperationResult>` | Удаляет правило по `Id` и обновляет брандмауэр. |
| `SetNetworkRuleEnabledAsync(ruleId, enabled, ct)` | `Task<OperationResult>` | Включает/выключает правило и обновляет брандмауэр. |
| `ApplyNetworkPolicyAsync(policy, ct)` | `Task<OperationResult>` | Применяет `Mode`/`BlockInternet`/`BlockLocalNetwork` и **добавляет/обновляет** правила из `policy.Rules` (без дублей по `Id`). |
| `ReplaceNetworkPolicyAsync(policy, ct)` | `Task<OperationResult>` | Применяет режим/флаги и **полностью заменяет** набор сетевых правил. |
| `ValidateNetworkPolicyAsync(policy, ct)` | `Task<OperationResult<IReadOnlyList<RuleValidationError>>>` | Проверяет сетевую политику без применения. |
| `RollbackNetworkPolicyAsync(ct)` | `Task<OperationResult>` | Откатывается к предыдущему состоянию сети (1 шаг). |
| `ResetNetworkPolicyAsync(ct)` | `Task<OperationResult>` | Сбрасывает режим в `Unrestricted`, удаляет все правила `DigitalGulag_*` и восстанавливает `DefaultOutboundAction`. |

### Модели

**`NetworkRule`**
- `Id` (`Guid`), `Name` (`string`, обязательно), `Description` (`string`).
- `Action` (`NetworkRuleAction`, по умолчанию `Block`).
- `Direction` (`NetworkDirection`, по умолчанию `Outbound`).
- `Protocol` (`NetworkProtocol`, по умолчанию `Any`).
- `LocalAddresses`, `RemoteAddresses` (`List<string>`) — IPv4, IPv6, CIDR (например `"192.168.1.0/24"`, `"fe80::/10"`) или `"*"`.
- `RemoteDomains` (`List<string>`) — доменные имена (например `"example.com"`).
- `LocalPorts`, `RemotePorts` (`string?`) — порт, список или диапазон (`"80,443,8000-8080"` или `"*"`). **Можно указывать только если `Protocol` = `Tcp` или `Udp`.**
- `ApplicationPath` (`string?`) — полный путь к `.exe`.
- `Priority` (`int`, больше = выше).
- `StartsAt`, `EndsAt` (`DateTimeOffset?`, `EndsAt > StartsAt`).
- `IsEnabled` (`bool`, по умолчанию `true`).
- `PersistAfterReboot` (`bool`).

**`NetworkPolicySnapshot`**
- `Mode` (`NetworkPolicyMode`, по умолчанию `Unrestricted`).
- `BlockInternet` (`bool`), `BlockLocalNetwork` (`bool`).
- `ControlServerEndpoints` (`List<string>`) — IP/CIDR или `IP:Port`, которые нельзя блокировать.
- `ServiceExcludedAddresses` (`List<string>`) — дополнительные служебные IP/CIDR-исключения.
- `Rules` (`List<NetworkRule>`).

**`NetworkPolicyState`**
- `Mode`, `BlockInternet`, `BlockLocalNetwork`, `DefaultOutboundBlocked`, `CanRollback`.
- `TotalRuleCount`, `ActiveRuleCount`, `LastUpdatedAt`.
- `ActiveRules` (`List<NetworkRule>`).
- `AppliedFirewallRules` (`List<AppliedFirewallRuleInfo>`) — фактическое содержимое правил в Windows Firewall.

**`AppliedFirewallRuleInfo`**
- `Name`, `Description`, `Action`, `Direction`, `Protocol`, `LocalAddresses`, `RemoteAddresses`, `LocalPorts`, `RemotePorts`, `ApplicationPath`, `Enabled`.

### Пример: заблокировать домен по HTTP/HTTPS

```csharp
var res = await api.ApplyNetworkPolicyAsync(new NetworkPolicySnapshot
{
    Mode = NetworkPolicyMode.Blacklist,
    Rules =
    [
        new NetworkRule
        {
            Name = "Блокировка example.com",
            Action = NetworkRuleAction.Block,
            Direction = NetworkDirection.Outbound,
            Protocol = NetworkProtocol.Tcp,
            RemoteDomains = ["example.com"],
            RemotePorts = "80,443",
            Priority = 100
        }
    ]
});
```

---

## 9. Конфигурация и аварийный сброс

Файл `appsettings.json` (секция `"DigitalGulag"`):

| Параметр | По умолчанию | Описание |
| --- | --- | --- |
| `PipeName` | `"DigitalGulag.Service"` | Имя локального Named Pipe. |
| `StateFilePath` | `%ProgramData%\DigitalGulag\state.json` | Файл сохранения постоянных правил (`PersistAfterReboot == true`). |
| `WmiPollIntervalSeconds` | `1` | Интервал опроса WMI/WQL событий процессов (минимум `1`). |
| `ExpirationCheckIntervalSeconds` | `5` | Как часто локально удаляются истёкшие временные правила. |
| `ControlServerEndpoints` | `[]` | Адреса/подсети/IP:Port, всегда исключаемые из сетевых блокировок. |
| `ServiceExcludedAddresses` | `[]` | Дополнительные служебные исключения (IP/CIDR). |
| `RequireAdminForSoftwareOperations` | `true` | Требовать ли права администратора для установки/удаления ПО. |
| `ProtectedProcessNames` | системные + `DigitalGulag.Service` | Процессы, которые нельзя блокировать и завершать. |
| `WhitelistSystemExceptions` | `explorer`, `conhost`, `dwm` и др. | Системные процессы, автоматически разрешённые в режиме `Whitelist`. |

Аварийный сброс из командной строки (работает даже если сам RPC-сервис не запущен):

```powershell
DigitalGulag.Service.exe --emergency-reset
```
