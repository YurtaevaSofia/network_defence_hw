# Домашнее задание: Сетевая защита - Юртаева Софья Вячеславовна

## Стенд

| Роль | IP | ОС | Инструменты |
|------|----|----|-------------|
| Защищаемая система | 192.168.0.146 | Ubuntu 24.04 LTS | Suricata 7.0.3, Fail2Ban |
| Машина злоумышленника | 192.168.0.200 | Ubuntu | nmap 7.94, hydra 9.5 |

---

## Задание 1 — Разведка с помощью nmap

### Выполненные сканирования

#### 1. `sudo nmap -sA 192.168.0.146` — ACK сканирование
Отправляет TCP пакеты с флагом ACK. Используется для определения правил файрвола (какие порты фильтруются, а какие нет). Не устанавливает соединение — только проверяет, получит ли RST в ответ.

#### 2. `sudo nmap -sT 192.168.0.146` — TCP Connect сканирование
```
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
```
Полное TCP-соединение (SYN → SYN-ACK → ACK). Обнаружены открытые порты: SSH (22) и HTTP (80).

#### 3. `sudo nmap -sS 192.168.0.146` — SYN (Stealth) сканирование
```
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
```
Полуоткрытое сканирование: отправляет SYN, получает SYN-ACK, но не завершает handshake. Считается «скрытным», так как соединение не устанавливается полностью.

#### 4. `sudo nmap -sV 192.168.0.146` — определение версий сервисов
```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.16
80/tcp open  http    (HAProxy 403 Forbidden)
```
Nmap зондирует порты специальными запросами для определения версий ПО.

---

## Логи Suricata

### Зафиксированные события (fast.log)

```
06/26/2026-02:33:48 [**] [1:2024364:5] ET SCAN Possible Nmap User-Agent Observed
  [Classification: Web Application Attack] [Priority: 1]
  {TCP} 192.168.0.200:46682 -> 192.168.0.146:80

06/26/2026-02:33:48 [**] [1:2221042:1] SURICATA HTTP Request line incomplete
  [Classification: Generic Protocol Command Decode] [Priority: 3]
  {TCP} 192.168.0.200 -> 192.168.0.146:80

06/26/2026-02:33:48 [**] [1:2260002:1] SURICATA Applayer Detect protocol only one direction
  [Classification: Generic Protocol Command Decode] [Priority: 3]
  {TCP} 192.168.0.200 -> 192.168.0.146:80

06/26/2026-02:33:48 [**] [1:2260000:1] SURICATA Applayer Mismatch protocol both directions
  [Classification: Generic Protocol Command Decode] [Priority: 3]
  {TCP} 192.168.0.200 -> 192.168.0.146:80
```

### Комментарий к логам Suricata

| Правило | Сканирование | Описание |
|---------|-------------|----------|
| **ET SCAN Possible Nmap User-Agent Observed** (Priority: 1) | `-sV` | Suricata обнаружила характерный User-Agent nmap в HTTP-запросах при версионном сканировании. Наивысший приоритет — прямое детектирование инструмента разведки. |
| **SURICATA HTTP Request line incomplete** | `-sT`, `-sV` | nmap отправлял нестандартные HTTP-запросы при попытке определить версию сервиса на порту 80. |
| **SURICATA Applayer Detect protocol only one direction** | `-sT`, `-sV` | Аномалия протокола: данные приходят только в одном направлении, что характерно для зондирования портов. |
| **SURICATA Applayer Mismatch protocol both directions** | `-sV` | Несоответствие протоколов в обоих направлениях — nmap пробует разные probe-запросы на порту 80. |

**Важно:** `-sA` и `-sS` сканирования **не попали** в fast.log — Suricata не зафиксировала их как угрозу по умолчанию. Это объясняется тем, что ACK и SYN сканирования не устанавливают полное соединение и не содержат характерных сигнатур.

---

## Логи Fail2Ban

### Статус jail sshd
```
Status for the jail: sshd
|- Currently failed:  0
|- Total failed:      6
`- Actions
   |- Total banned:   1
   `- Banned IP list: (пуст — бан истёк)
```

### События из /var/log/fail2ban.log
```
2026-06-26 00:45:43 [sshd] Found 192.168.0.111 (5 раз)
2026-06-26 00:45:43 [sshd] Ban 192.168.0.111
2026-06-26 00:48:00 [sshd] Unban 192.168.0.111
```

### Комментарий к логам Fail2Ban

Fail2Ban **заблокировал macOS** (192.168.0.111) — не машину злоумышленника (192.168.0.200). Это произошло из-за наших ранних неудачных попыток подключения по SSH (при настройке стенда), которые были восприняты как попытки перебора паролей. После 5 неудачных попыток Fail2Ban автоматически забанил IP на 600 секунд (10 минут), затем разбанил.

Сами nmap сканирования (`-sA`, `-sT`, `-sS`, `-sV`) **не вызвали блокировки** в Fail2Ban, так как:
- Fail2Ban по умолчанию мониторит только SSH (sshd jail)
- nmap не пытался аутентифицироваться через SSH
- Для реакции на nmap нужно настроить дополнительные jails или связать Fail2Ban с Suricata

---

## Задание 2 — Брутфорс SSH с помощью hydra

### Настройка Fail2Ban

Файл `/etc/fail2ban/jail.local` с усиленными параметрами:
```ini
[sshd]
enabled = true
maxretry = 3
findtime = 60
bantime  = 300
```
Параметры: блокировка после **3 неудачных попыток** за 60 секунд, бан на **5 минут**.

### Команда атаки

```bash
hydra -L users.txt -P pass.txt 192.168.0.146 ssh -t 4 -V
```

Файлы:
- `users.txt`: root, admin, user, ubuntu, test, sofia_vb
- `pass.txt`: 123456, password, qwerty, letmein, admin123, welcome, tibette, secret, pass123

Итого: 6 логинов × 9 паролей = **54 комбинации**.

### Результат работы hydra

```
[DATA] max 4 tasks per 1 server, overall 4 tasks, 54 login tries (l:6/p:9)
[ATTEMPT] target 192.168.0.146 - login "root" - pass "123456" - 1 of 54
...
[ATTEMPT] target 192.168.0.146 - login "admin" - pass "qwerty" - 12 of 54
[RE-ATTEMPT] target 192.168.0.146 - login "admin" - pass "123456" (повторные попытки)
[ERROR] all children were disabled due too many connection errors
[ERROR] 1 targets did not complete
```

Hydra была остановлена на 12-й попытке из 54 — Fail2Ban заблокировал соединения.

### Логи Fail2Ban после атаки hydra

```
2026-06-26 02:37:21 [sshd] Found 192.168.0.200 - 2026-06-26 02:37:21
2026-06-26 02:37:21 [sshd] Found 192.168.0.200 - 2026-06-26 02:37:21
2026-06-26 02:37:21 [sshd] Found 192.168.0.200 - 2026-06-26 02:37:21
2026-06-26 02:37:21 [sshd] Found 192.168.0.200 - 2026-06-26 02:37:21
2026-06-26 02:37:21 [sshd] Ban 192.168.0.200
```

### Логи Suricata после атаки hydra

Suricata **не сгенерировала алертов** в fast.log во время атаки hydra на SSH.

В eve.json зафиксированы только flow-записи (служебный трафик mDNS от 192.168.0.200), но не алерты по SSH-брутфорсу.

### Комментарий к результатам задания 2

| Система | Результат | Причина |
|---------|-----------|---------|
| **Fail2Ban** | **Заблокировал 192.168.0.200** за 14 секунд | Зафиксировал 4 неудачных SSH-аутентификации подряд, превысив порог maxretry=3. Бан выставлен через nftables. |
| **Suricata** | **Не обнаружила атаку** | SSH-трафик зашифрован — Suricata не может анализировать содержимое. Стандартные правила ET не содержат сигнатур для обнаружения SSH-брутфорса по количеству соединений. |

**Вывод:** Fail2Ban и Suricata решают разные задачи:
- **Fail2Ban** — реагирует на события аутентификации из системных логов (auth.log/journald). Идеален для защиты от брутфорса.
- **Suricata** — анализирует сетевые пакеты по сигнатурам. Эффективна для детектирования разведки (nmap), эксплойтов, аномалий протоколов. SSH брутфорс она может обнаружить только если настроить правила на анализ частоты TCP-соединений (не входит в стандартный набор).
