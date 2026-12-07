<div align="center">

```text
                ███████╗██████╗ ███████╗ ██████╗████████╗██████╗ ███████╗   ██╗   ██╗██████╗
                ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝   ██║   ██║╚════██╗
                ███████╗██████╔╝█████╗  ██║        ██║   ██████╔╝█████╗     ██║   ██║ █████╔╝
                ╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══██╗██╔══╝     ╚██╗ ██╔╝ ╚═══██╗
                ███████║██║     ███████╗╚██████╗   ██║   ██║  ██║███████╗    ╚████╔╝ ██████╔╝
               ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝     ╚═══╝  ╚═════╝
```
</div>

<div align="center">
   
**Author:** Yusov.A  
**License:** MIT

### offensive security platform

**Один скрипт. Тридцать модулей. Полный спектр.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-red?style=for-the-badge)](https://github.com/Axe1592-code/SPECTREv3/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/version-3.0-ff3860?style=for-the-badge)](https://github.com/Axe1592-code/SPECTREv3)
[![Lines](https://img.shields.io/badge/lines-1800%2B-00d4ff?style=for-the-badge)](https://github.com/Axe1592-code/SPECTREv3)
[![Modules](https://img.shields.io/badge/modules-30-9b59b6?style=for-the-badge)](https://github.com/Axe1592-code/SPECTREv3)

</div>

---
<div align="center">

## ⚠️ DISCLAIMER / ОТКАЗ ОТ ОТВЕТСТВЕННОСТИ

</div>

**This tool is provided for educational purposes and authorized security testing only.**

Разрешено использовать **только** против:
- Собственных стендов и лабораторий (DVWA, vulhub, HTB, THM, встроенный `--demo`)
- Легальных публичных стендов (testphp.vulnweb.com, demo.testfire.net, OWASP Juice Shop)
- Систем, на которые у вас есть **письменное разрешение** (bug bounty в рамках scope, пентест по договору)

**Запрещено** использовать против любых систем без явного разрешения. Это незаконно и преследуется по закону.

**The author assumes no liability for any misuse or damage caused by this tool.**
Автор не несет ответственности за любое использование инструмента третьими лицами.

**By downloading or using this software, you agree that you are solely responsible for compliance with all applicable laws.**
Скачивая или используя это ПО, вы соглашаетесь, что несете полную ответственность за соблюдение применимого законодательства.

---
<div align="center">

## Описание

</div>

**SPECTRE** — автономная платформа для offensive security, упакованная в один Python-файл. 
<br>
Никаких docker-compose, никаких конфигов, никаких зависимостей кроме `pip install`. 
<br>
Запустили — и оно само прошло по цели: поддомены, порты, технологии, уязвимости, секреты, отчёты.

Это не «скрипт для пентеста». это **инструмент**, собранный так, как его собрал бы red team engineer: модульно, асинхронно, с обходом WAF, с коллаборатором для callback'ов и тремя форматами отчетов на выходе.

---
<div align="center">
<span style="color: green;">

## Установка — полная инструкция

</span>
</div>

<div align="center">
<span style="color: red;">

### 1. Python 3.10+

</span>
</div>

Проверьте версию:
```bash
python3 --version
```
Если ниже 3.10 — обновите (на Kali обычно уже 3.11+)

<div align="center">
<span style="color: red;">

### 2. Зависимости (pip)

</span>
</div>

```bash
pip install requests beautifulsoup4 rich pyfiglet colorama dnspython python-whois cryptography aiohttp
```

Или через requirements (файл в проекте):

```bash
pip install -r requirements.txt
```

<div align="center">

**Что ставится**

| Библиотека       | Назначение                                    |
|------------------|-----------------------------------------------|
| Requests         | HTTP-клиент, основа всего                     |
| Beautifulsoup4   | парсинг HTML, кролинг, формы                  |
| Rich             | UI, прогресс-бары, таблицы, цвета             |
| Pyfiglet         | ASCII-баннер (опционально)                    |
| Colorama         | цвета в терминале (Windows)                   |
| Dnspython        | DNS-записи (A/MX/TXT/NS)                      |
| Python-whois     | WHOIS-лукап                                   |
| Cryptography     | крипто-утилиты (Fernet)                       |
| Aiohttp          | async-сканер (80 конкурентных запросов)       |

</div>

Если Kali ругается на «externally managed»:

```bash
pip install --break-system-packages requests beautifulsoup4 rich pyfiglet colorama dnspython python-whois cryptography aiohttp
```

Или через venv

```bash
python3 -m venv spectre-env
source spectre-env/bin/activate
pip install -r requirements.txt
```

<div align="center">
<span style="color: red;">

### 3. Шрифт терминала (для ровного отображения)

</span>
</div>
<br>
SPECTRE выводит таблицы и рамки. Если шрифт терминала не моноширинный для кириллицы и box-drawing символов — таблицы «съезжают».

Установите моноширинный шрифт с поддержкой кириллицы:

```bash
sudo apt install fonts-hack fonts-dejavu
```

Настройте терминал:

<span style="color: Pink;">

1) Xfce4-terminal (Kali по умолчанию):

</span>

```bash
xfconf-query -c xfce4-terminal -p /font-name -n -t string -s "Hack 11"
xfconf-query -c xfce4-terminal -p /use-system-font -n -t bool -s false
```

Перезапустите терминал.

<span style="color: Pink;">

2) Qterminal (если открывается правой кнопкой):

</span>

```bash
cat > ~/.config/qterminal.org/qterminal.ini << 'EOF'
[General]
fontFamily=Hack
fontSize=11
EOF
```

<span style="color: Pink;">

3) Gnome-terminal:

</span>

```bash
Preferences → Profile → Text → Custom font → Hack 11
```

Проверка, что шрифт моноширинный:

```bash
python3 -c "
print('Поддомены        1')
print('JS endpoints     0')
print('JWT              0')
print('Open redirect    0')
"
```

Если цифры в одной колонке - шрифт ок и летим дальше!

<div align="center">
<span style="color: red;">

### 4. Docker для демо-стенда (я бы рекомендовал)

</span>
</div>

```bash
sudo apt install docker.io
sudo systemctl start docker
```

А в целом для --demo режима — стенд поднимается прямо в коде.

<div align="center">
<span style="color: Green;">

## Быстрый старт

</span>
</div>

Демо-режим (одна команда — полный пентест-отчет)

```bash
python3 SpectreV3.py --demo
```

Что происходит:

- Поднимается встроенный уязвимый стенд на 127.0.0.1:9090
- Запускается полный скан всех 30 модулей
- В spectre_out/ создаются JSON + Markdown + HTML-отчёты
- В отчёте: 39+ уязвимостей (SQLi, XSS, LFI, SSTI, SSRF, blind SQLi), секреты (AWS_KEY), CVE-2021-41773
  
<br>

Скан реальной цели (Учебный полигон)

```bash
python3 SpectreV3.py http://juice-shop.herokuapp.com
```
<br>

С коллаборатором (ловля callback'ов)

```bash
python3 SpectreV3.py http://juice-shop.herokuapp.com --collab
```
<br>

Только разведка

```bash
python3 SpectreV3.py http://juice-shop.herokuapp.com --no-fuzz --no-secrets --no-ssrf
```
<br>

С авторизацией

```bash
python3 SpectreV3.py "http://juice-shop.herokuapp.com/vulnerabilities/sqli/?id=1" --cookie "PHPSESSID=xxx; security=low"
```
<br>

Крипто-утилиты

```bash
python3 SpectreV3.py --crypto
```
<br>

Все флаги

```bash
python3 SpectreV3.py --help
```

<div align="center">
<span style="color: Green;">

## Возможности

</span>
</div>

<table>
<tr>
<td width="50%" valign="top">

### 🛰 Разведка

- WHOIS / DNS / HTTP-заголовки
- `robots.txt`, `sitemap.xml`, `security.txt`
- Fingerprinting технологий (15+ сигнатур)
- Subdomain enum (crt.sh + 90+ wordlist)
- Async порт-сканер (35 портов)
- Краулинг сайта (2 уровня, 30 страниц)
- Автодетект параметров (query + forms)

### ⚔ Эксплуатация

- SQLi: time / error / union / blind exponential
- XSS (reflected)
- SSTI (Jinja2, Freemarker, ERB, Twig)
- LFI (path traversal, null-byte, double-encode)
- SSRF (cloud metadata: AWS, GCP, Azure, Alibaba, DO)
- Command injection
- Open redirect
- Host header injection
- WAF evasion (мутации payload + spoofed headers)

</td>
<td width="50%" valign="top">

### 🔍 Анализ

- JS endpoint extractor
- Secret hunter (10+ паттернов: AWS, GCP, GitHub, Slack, Stripe, JWT, Telegram, Discord)
- JWT analyzer (alg=none, weak secret, missing exp)
- JWT bruteforce (словарь 20+ секретов)
- GraphQL introspection
- CVE hints по версиям (WordPress, jQuery, Apache, Log4j)
- CORS misconfig
- HTTP method fuzz
- S3 bucket scanner
- Dir bruteforce (60+ путей × 6 расширений)

### 🧱 Инфраструктура

- Коллаборатор — свой HTTP-сервер для ловли callback'ов
- Proxy rotator
- Rate-limit evasion (jitter)
- Async-сканер (aiohttp, 80 конкурентных запросов)
- JSON / Markdown / HTML-дашборд отчёты
- Crypto utils (md5, sha1/256/512, base64, Fernet)
- Rich UI с прогресс-барами и хакерским баннером

</td>
</tr>
</table>

<div align="center">

| #  | Модуль         | Флаг отключения | Что делает                  |
|----|----------------|-----------------|-----------------------------|
| 1  | OSINT          | —               | Whois, dns, headers, robots, tech |
| 2  | Subdomain enum | --no-subs       | Crt.sh + 90+ wordlist       |
| 3  | Port scan      | --no-ports      | 35 портов, threaded         |
| 4  | Crawl          | —               | Depth=2, 30 страниц         |
| 5  | Param extract  | —               | Query + forms               |
| 6  | Fuzz           | --no-fuzz       | SQLi/XSS/SSTI/LFI/SSRF/CMD  |
| 7  | Blind SQLi     | --no-blind      | Exponential delay           |
| 8  | SSRF cloud     | --no-ssrf       | AWS/GCP/Azure/Alibaba/DO    |
| 9  | JS extractor   | --no-js         | Endpoints + secrets         |
| 10 | JWT            | --no-jwt        | Analyze + bruteforce        |
| 11 | GraphQL        | --no-graphql    | Introspection               |
| 12 | Dir bruteforce | --no-dirb       | 60 путей × 6 расш.          |
| 13 | Method fuzz    | --no-methods    | 9 HTTP-методов              |
| 14 | CORS           | —               | Misconfig check             |
| 15 | Open redirect  | --no-redirect   | 5 payload × 12 params       |
| 16 | Host header    | —               | Injection check             |
| 17 | S3 scanner     | --no-s3         | Bucket enumeration          |
| 18 | CVE hints      | —               | Версии → CVE                |
| 19 | Collaborator   | --collab        | HTTP callback server        |
| 20 | Crypto         | --crypto        | Md5/sha/b64/fernet          |
| 21 | Reports        | —               | JSON + MD + HTML            |

</div>

<div align="center">
<span style="color: Green;">

## Пример вывода (демо-режим)

</span>
</div>

<div align="center">

```text
+---------------+
| OSINT — WHOIS |
+---------------+
[*] domain: 127.0.0.1
...
+------+
| FUZZ |
+------+
[HIT] SQLi (time) @ /product?id → ' OR SLEEP(3)-- -
[HIT] SQLi (error) @ /product?id → '
[HIT] XSS @ /search?q → <script>alert(1)</script>
[HIT] LFI @ /file?name → ../../../../etc/passwd
[HIT] SSTI @ /api/user?name → {{7*7}}
[HIT] SSRF @ /file?name → file:///etc/passwd
...
+------------------+
| FINAL SUMMARY v3 |
+------------------+
  Поддомены        1
  Порты            0
  Технологии       1
  Уязвимости      39
  Секреты          1
  Файлы            6
  CVE hints        1
```

</div>

<div align="center">
<span style="color: Green;">

## Структура репозитория

</span>
</div>

```text
SpectreV3/
├── SpectreV3.py        # Весь код, 1800+ строк
├── requirements.txt
├── README.md
├── LICENSE
├── SECURITY.md
├── .gitignore
├── spectre_out/        # Результаты сканов (gitignored)
│   ├── *.json
│   ├── *.md
│   └── *.html
└── docs/
    ├── demo.png        # Скриншот демо-режима
    └── report.png      # Скриншот HTML-отчёта
```

<div align="center">
<span style="color: Green;">

## Дисклеймер

</span>
</div>

<div align="center">

**SPECTRE** — инструмент для легального тестирования безопасности. Использование против систем без разрешения — незаконно. 
<br>
Автор не несет ответственности за применение инструмента третьими лицами. 
<br>
Вся ответственность — на пользователе.
<br>
См. полный текст в **LICENSE** и **SECURITY.md.**
</div>

<div align="center">
<span style="color: Green;">

## Лицензия

</span>
</div>

<div align="center">

MIT License — делайте что хотите, только не удаляйте копирайт. Полный текст — в **LICENSE.**

</div>
<br>
<div align="center">
SPECTRE — offensive security platform

сделано с 🔥 и ☕

[![Spectre](https://img.shields.io/badge/github-spectre-181717?style=for-the-badge&logo=github)](https://github.com/Axe1592-code/SPECTREv3)

</div>
