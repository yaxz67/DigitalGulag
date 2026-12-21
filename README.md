# DigitalGulag Service

Локальный Windows-сервис на C# (.NET 10), объединяющий:
- **Контроль приложений и процессов** (WMI/WQL события `Win32_Process`, политики `Unrestricted`/`Blacklist`/`Whitelist`/`Custom`, идентификация по имени, полному пути, SHA-256 и издателю, управление процессами и установленным ПО).
- **Контроль сети** (Windows Firewall COM API `HNetCfg.FwPolicy2`, режимы `Unrestricted`/`Blacklist`/`Whitelist`/`Isolation`/`Custom`, IPv4/IPv6, CIDR, домены через DNS, порты и протоколы).
- **Единый локальный RPC-контракт `IService`** поверх `StreamJsonRpc` и именованного канала (`NamedPipeServerStream`).

## Структура решения

- `src/DigitalGulag.Contracts` — общий контракт `IService`, DTO, перечисления и коды ошибок (`ErrorCodes`).
- `src/DigitalGulag.Service` — Windows-сервис (`Microsoft.Extensions.Hosting.WindowsServices`), WMI-наблюдатель, менеджер процессов и ПО, backend брандмауэра, JSON-хранилище состояния, сервер `StreamJsonRpc`.
- `src/DigitalGulag.DemoClient` — консольный клиент для демонстрации вызова `IService` по Named Pipe.
- `tests/DigitalGulag.Tests` — модульные и интеграционные тесты (xUnit), включая сквозной тест `StreamJsonRpc` поверх Named Pipe.

## Сборка и запуск

```powershell
dotnet build DigitalGulag.sln -c Release
dotnet test DigitalGulag.sln -c Release
```

### Запуск в консоли (для разработки/демонстрации)

```powershell
dotnet run --project src/DigitalGulag.Service
# в другом окне:
dotnet run --project src/DigitalGulag.DemoClient
```

### Установка как Windows-сервиса

```powershell
dotnet publish src/DigitalGulag.Service -c Release -o C:\Services\DigitalGulag
sc.exe create DigitalGulagService binPath= "C:\Services\DigitalGulag\DigitalGulag.Service.exe" start= auto
sc.exe start DigitalGulagService
```

### Аварийный сброс локальным администратором

```powershell
C:\Services\DigitalGulag\DigitalGulag.Service.exe --emergency-reset
```

Команда удаляет только правила брандмауэра с префиксом `DigitalGulag_`, восстанавливает исходное значение `DefaultOutboundAction` (если сервис переключал его в режиме `Whitelist`) и очищает локальный файл состояния.

## Конфигурация (`appsettings.json`)

Секция `"DigitalGulag"`:
- `PipeName` — имя локального канала (по умолчанию `"DigitalGulag.Service"`).
- `StateFilePath` — путь к JSON-файлу сохранения правил (по умолчанию `%ProgramData%\DigitalGulag\state.json`).
- `WmiPollIntervalSeconds` — интервал опроса WQL-событий процессов (минимум `1` сек).
- `ExpirationCheckIntervalSeconds` — интервал локальной проверки истёкших временных правил.
- `ControlServerEndpoints` — список IP/CIDR или `IP:Port` центрального сервера, которые не блокируются сетевыми политиками.
- `ServiceExcludedAddresses` — дополнительные служебные IP/CIDR-исключения.
- `RequireAdminForSoftwareOperations` — требовать права администратора для установки/удаления ПО (по умолчанию `true`).

## Интеграция с .NET-клиентом

```csharp
await using var pipe = new NamedPipeClientStream(".", "DigitalGulag.Service", PipeDirection.InOut, PipeOptions.Asynchronous);
await pipe.ConnectAsync(5000);

IService service = JsonRpc.Attach<IService>(pipe);
service.AppBlocked += (_, e) => Console.WriteLine($"Blocked {e.Name}: {e.Reason}");
var status = await service.GetStatusAsync();
```

Доступ к Named Pipe ограничен ACL: `SYSTEM`, `Administrators` и пользователь, от имени которого запущен процесс сервиса.

## Ограничения и принятые решения

1. **Контроль запуска приложений (WMI/WQL)**: используется подписка `__InstanceCreationEvent` / `__InstanceDeletionEvent` для `Win32_Process`. Этот механизм фиксирует процесс **после** его создания и немедленно завершает запрещённый процесс (при `AuditOnly = false`); предотвратить запуск *до* создания процесса без драйвера ядра/AppLocker/WDAC он не может.
2. **Windows Firewall COM API (`HNetCfg.FwPolicy2`)**:
   - Все управляемые сервисом правила имеют префикс `DigitalGulag_` и группу `DigitalGulag`; сторонние и системные правила не изменяются и не удаляются.
   - В Windows Firewall правила `Block` всегда приоритетнее `Allow`. Для режима `Isolation`, `BlockInternet`/`BlockLocalNetwork` и конфликтующих правил с более высоким приоритетом `Allow` сервис вычисляет точное дополнение IPv4/IPv6-диапазонов (`IpRangeMath`).
   - В режиме `Whitelist` сохраняется исходное значение `DefaultOutboundAction` по профилям Domain/Private/Public, устанавливается `BLOCK`, и добавляются явные `Allow`-правила для loopback, DHCP, DNS, исключений и разрешённых правил. При `Reset` / `Unrestricted` исходное значение восстанавливается.
   - Фильтрация по доменным именам выполняется через DNS-разрешение в IP на момент применения политики; при недоступности DNS правило не превращается в wildcard-блокировку.
3. **Установка и удаление ПО**: для `.msi` используется `msiexec.exe /qn /norestart`. Для `.exe` ключи тихой установки зависят от конкретного установщика, поэтому их нужно передавать в `SoftwareInstallRequest.Arguments`.
4. **Связь с центральным сервером**: сервер ещё не реализован, поэтому методы `SyncWithControlServerAsync` и `ReportStatusToControlServerAsync` (через `NotImplementedControlServerClient`) выбрасывают `NotImplementedException`. Все локальные политики и автоматическое снятие временных ограничений работают полностью автономно.

## Коды ошибок (`ErrorCodes`)

`VALIDATION_FAILED`, `NOT_FOUND`, `ACCESS_DENIED`, `PROTECTED_PROCESS`, `POLICY_BLOCKED`, `PROCESS_EXITED`, `ROLLBACK_UNAVAILABLE`, `APPLY_FAILED`, `FIREWALL_ERROR`, `SOFTWARE_OPERATION_FAILED`, `NOT_INITIALIZED`, `CANCELLED`, `INTERNAL_ERROR`.
