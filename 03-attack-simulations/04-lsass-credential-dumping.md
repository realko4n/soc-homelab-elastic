# Кейс 04: Попытка дампа памяти LSASS через comsvcs.dll (Credential Dumping)

## 1. Описание сценария и MITRE ATT&CK
* **Тактика:** Credential Access (TA0006)
* **Техника:** OS Credential Dumping: LSASS Memory ([T1003.001](https://mitre.org))
* **Целевой узел (Endpoint):** Windows 10 Pro (`192.168.1.207`, хост `DESKTOP-6OV69S7`)
* **Инструмент симуляции:** Штатная утилита `rundll32.exe` + системная библиотека `comsvcs.dll` (LOLBins)

### Механизм атаки:
Процесс `lsass.exe` (Local Security Authority Subsystem Service) хранит в оперативной памяти учетные данные активных пользователей (NT-хэши, Kerberos-билеты). Вместо загрузки сторонних утилит (таких как Mimikatz), которые блокируются антивирусными средствами, злоумышленники вызывают экспортную функцию `MiniDump` из встроенной в Windows библиотеки `comsvcs.dll` с помощью `rundll32.exe`.

## 2. Симуляция атаки (Red Team)
На рабочей станции `192.168.1.207` из-под учетной записи с повышенными привилегиями выполнена попытка выгрузки дампа памяти `lsass.exe` в публичную директорию `C:\Users\Public\`:

```cmd
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).Id C:\Users\Public\lsass.dmp full
```

**Наблюдаемое поведение:**
* Процесс `rundll32.exe` успешно стартовал с повышенными привилегиями (`IntegrityLevel: High`).
* Так как конструкция `(Get-Process lsass).Id` (синтаксис PowerShell) была передана напрямую в аргументы `rundll32.exe` без предварительного вычисления числового PID процесса, функция `MiniDump` завершилась с ошибкой аргумента до обращения к памяти `lsass.exe` и создания файла `lsass.dmp` на диске.

## 3. Обнаружение и анализ в SIEM (Blue Team — Kibana)

### Поисковый запрос KQL:
```kql
(event.code: "1" and *rundll32* and *comsvcs.dll*) or (event.code: "10" and *lsass.exe*)
```

### Ключевые артефакты расследования:
1. **Запуск подписанного системного файла с индикаторами дампа (`Sysmon Event ID 1`):**
   * **Процесс (`winlog.event_data.Image`):** `C:\Windows\System32\rundll32.exe`
   * **Командная строка (`winlog.event_data.CommandLine`):** `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).Id C:\Users\Public\lsass.dmp full`
   * **Контекст привилегий (`IntegrityLevel`):** `High` (указывает на запуск от имени администратора).
   * **Хэши исполняемого файла:** зафиксированы `MD5` и `SHA256` легитимного `rundll32.exe`, что подтверждает использование тактики *Living off the Land*.
2. **Оценка риска:** несмотря на то, что из-за синтаксической ошибки передачи PID само обращение к памяти (`Sysmon Event ID 10`) и запись файла на диск не состоялись, сам факт запуска `rundll32.exe` с `comsvcs.dll` и `MiniDump` является критическим индикатором попытки кражи учетных данных.

### Доказательства (Kibana Discover):
<img width="2202" height="1072" alt="image" src="https://github.com/user-attachments/assets/c6f884c1-1d3c-497d-b12c-18555c9a90ff" />


## 4. Рекомендации по реагированию и защите (Remediation)
1. **Сдерживание и проверка:** убедиться в отсутствии файла `C:\Users\Public\lsass.dmp` на диске, проверить историю команд пользователя и источник запуска процесса.
2. **Защита процесса LSASS (Hardening):**
   * Активировать режим **Credential Guard** и **RunAsPPL (Protected Process Light)** для `lsass.exe` через ключ реестра `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = 1`, чтобы заблокировать чтение памяти даже процессам с правами администратора.
3. **Расширение телеметрии:** подключить сбор журнала **Microsoft-Windows-Windows Defender/Operational** (`Event ID 1116`, `1117`) в конфигурацию `winlogbeat.yml` для фиксации реакций встроенного антивируса в SIEM.
4. **Автоматизация детекта в SIEM:** настроить правило корреляции уровня `Critical` на любые упоминания `comsvcs.dll` совместно с `MiniDump` в `CommandLine`, а также на `Sysmon Event ID 10` с обращением к `lsass.exe` от несистемных процессов.
