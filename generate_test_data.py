"""
Генератор тестовых данных для лабораторной работы
«Автоматизированный мониторинг и реагирование на угрозы».

Скрипт создаёт три набора данных (три источника из задания):
  1. data/suricata/eve.json        — пример лога Suricata (по одной JSON-записи в строке).
  2. data/virustotal/<IP>.json     — примеры ответов API VirusTotal (демо-режим).
  3. data/vulners_demo.json        — учебные данные Vulners: 10 известных CVE и их CVSS-баллы.

Все данные вымышленные. Используются только «зарезервированные для примеров»
адреса (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) и домены
в зоне .example — они не принадлежат реальным сайтам.

Запуск:  python generate_test_data.py
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

# Папка, где лежит этот скрипт (то есть корень проекта)
BASE_DIR = Path(__file__).resolve().parent
SURICATA_DIR = BASE_DIR / "data" / "suricata"
VT_DIR = BASE_DIR / "data" / "virustotal"
VULNERS_FILE = BASE_DIR / "data" / "vulners_demo.json"

# Условный внутренний DNS-сервер (адрес из диапазона, зарезервированного для примеров)
DNS_SERVER = "192.0.2.53"

# Время, с которого начинаются события в логе
START_TIME = datetime(2026, 5, 12, 10, 0, 0)

# Учебная база Vulners: известные CVE и их базовые оценки CVSS (v3.1).
# Баллы взяты из открытых описаний (NVD), сами CVE настоящие и широко известные.
# Оценки используются только для демонстрации логики «CVSS >= порога -> опасная уязвимость».
VULNERS_RECORDS = [
    {"cve": "CVE-2021-44228", "cvss_score": 10.0, "cvss_version": "3.1", "product": "Apache Log4j (Log4Shell)"},
    {"cve": "CVE-2020-1472", "cvss_score": 10.0, "cvss_version": "3.1", "product": "Windows Netlogon (Zerologon)"},
    {"cve": "CVE-2021-34473", "cvss_score": 9.8, "cvss_version": "3.1", "product": "Microsoft Exchange Server (ProxyShell)"},
    {"cve": "CVE-2019-0708", "cvss_score": 9.8, "cvss_version": "3.1", "product": "Windows Remote Desktop (BlueKeep)"},
    {"cve": "CVE-2023-34362", "cvss_score": 9.8, "cvss_version": "3.1", "product": "Progress MOVEit Transfer"},
    {"cve": "CVE-2021-34527", "cvss_score": 8.8, "cvss_version": "3.1", "product": "Windows Print Spooler (PrintNightmare)"},
    {"cve": "CVE-2023-38545", "cvss_score": 8.8, "cvss_version": "3.1", "product": "curl / libcurl"},
    {"cve": "CVE-2017-0144", "cvss_score": 8.1, "cvss_version": "3.1", "product": "Windows SMBv1 (EternalBlue)"},
    {"cve": "CVE-2014-0160", "cvss_score": 7.5, "cvss_version": "3.1", "product": "OpenSSL (Heartbleed)"},
    {"cve": "CVE-2023-38546", "cvss_score": 3.7, "cvss_version": "3.1", "product": "curl / libcurl (cookie injection)"},
]


def make_dns_event(timestamp, src_ip, domain):
    """Создаёт одну запись Suricata о DNS-запросе (event_type = dns)."""
    return {
        "timestamp": timestamp,
        "event_type": "dns",
        "src_ip": src_ip,
        "dest_ip": DNS_SERVER,
        "proto": "UDP",
        "dns": {
            "type": "query",
            "rrname": domain,
            "rrtype": "A",
        },
    }


def make_alert_event(timestamp, src_ip, dest_ip, dest_port, signature, severity, cve=None):
    """Создаёт одну запись Suricata о сработавшем правиле (event_type = alert).

    Если указан cve — добавляет его в alert.metadata.cve (так Suricata
    записывает идентификаторы уязвимостей, связанных с правилом).
    """
    event = {
        "timestamp": timestamp,
        "event_type": "alert",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": "TCP",
        "alert": {
            "signature": signature,
            "category": "A Network Trojan was detected",
            "severity": severity,
        },
    }
    if cve:
        event["alert"]["metadata"] = {"cve": [cve]}
    return event


def build_events():
    """Собирает список событий для eve.json.

    Сценарий:
      - 192.168.1.10, .20, .30 — обычные компьютеры (немного DNS-запросов);
      - 192.168.1.15           — заражённый хост: много DNS-запросов к случайным
                                 доменам (имитация DGA-бота);
      - 192.168.1.23           — заражённый хост: общается с внешними серверами,
                                 на это сработали правила Suricata (часть правил
                                 содержит ссылки на CVE).
    """
    events = []

    # Обычные DNS-запросы от «здоровых» компьютеров.
    # Ключ — IP компьютера, значение — список доменов, которые он запрашивал.
    normal_queries = {
        "192.168.1.10": [
            "example.com",
            "www.example.com",
            "mail.example.com",
            "docs.example.org",
            "example.org",
        ],
        "192.168.1.20": [
            "example.net",
            "shop.example.net",
            "cdn.example.net",
            "api.example.net",
        ],
        "192.168.1.30": [
            "example.com",
            "news.example.org",
            "video.example.org",
        ],
        "192.168.1.23": [
            "example.com",
            "update.example.net",
        ],
    }

    # Подозрительные DNS-запросы от заражённого хоста 192.168.1.15:
    # 12 «случайных» доменов + 2 обычных = 14 запросов.
    # Такой поток запросов — типичный признак работы вредоносной программы,
    # которая ищет свой управляющий сервер (DGA — domain generation algorithm).
    dga_queries = [
        "a83kd9.bad-zone.example",
        "x1m4p7.bad-zone.example",
        "q9z2w5.bad-zone.example",
        "k7l3p1.bad-zone.example",
        "m4n8b2.bad-zone.example",
        "v6c1x9.bad-zone.example",
        "r2t5y8.bad-zone.example",
        "h3j7d4.bad-zone.example",
        "w8f2s6.bad-zone.example",
        "b5g9n3.bad-zone.example",
        "z1p6k4.bad-zone.example",
        "c7v3m8.bad-zone.example",
        "example.com",
        "www.example.org",
    ]

    # Счётчик секунд — чтобы у каждого события было своё время
    seconds = 0

    def next_timestamp():
        """Возвращает время следующего события (каждое на 7 секунд позже)."""
        nonlocal seconds
        timestamp = (START_TIME + timedelta(seconds=seconds)).isoformat()
        seconds += 7
        return timestamp

    # 1) Обычные DNS-запросы
    for src_ip, domains in normal_queries.items():
        for domain in domains:
            events.append(make_dns_event(next_timestamp(), src_ip, domain))

    # 2) Поток подозрительных DNS-запросов от 192.168.1.15
    for domain in dga_queries:
        events.append(make_dns_event(next_timestamp(), "192.168.1.15", domain))

    # 3) Срабатывания правил Suricata на хосте 192.168.1.23
    # (dest_ip, dest_port, signature, severity, cve или None)
    alerts = [
        (
            "203.0.113.10", 443,
            "ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)",
            1, "CVE-2021-44228",
        ),
        (
            "203.0.113.10", 443,
            "ET TROJAN Possible C2 Beacon to Suspicious Host",
            1, None,
        ),
        (
            "203.0.113.66", 443,
            "ET EXPLOIT OpenSSL TLS Heartbeat Information Disclosure (CVE-2014-0160)",
            2, "CVE-2014-0160",
        ),
        (
            "203.0.113.99", 443,
            "ET POLICY Connection to Unwanted Domain",
            3, None,
        ),
        (
            "203.0.113.99", 443,
            "ET INFO curl Cookie Injection Attempt (CVE-2023-38546)",
            3, "CVE-2023-38546",
        ),
    ]
    for dest_ip, dest_port, signature, severity, cve in alerts:
        events.append(
            make_alert_event(
                next_timestamp(),
                "192.168.1.23",
                dest_ip,
                dest_port,
                signature,
                severity,
                cve,
            )
        )

    return events


def write_suricata_log(events):
    """Записывает события в eve.json — по одному JSON-объекту в строке."""
    SURICATA_DIR.mkdir(parents=True, exist_ok=True)
    log_path = SURICATA_DIR / "eve.json"
    with open(log_path, "w", encoding="utf-8") as file:
        for event in events:
            # ensure_ascii=False — чтобы русские символы (если появятся) не превращались в \uXXXX
            file.write(json.dumps(event, ensure_ascii=False) + "\n")
    return log_path


def write_virustotal_samples():
    """Создаёт файлы с примерами ответов VirusTotal для внешних IP.

    Структура повторяет ответ настоящего API:
    GET https://www.virustotal.com/api/v3/ip_addresses/<IP>
    """
    # IP -> статистика проверки. Числа вымышленные.
    samples = {
        # Активный управляющий сервер: его «не любят» 26 антивирусов из 101
        "203.0.113.10": {
            "country": "NL",
            "as_owner": "Example Hosting B.V.",
            "harmless": 55,
            "malicious": 26,
            "suspicious": 4,
            "undetected": 16,
        },
        # Менее известный подозрительный сервер: 6 срабатываний из 90
        "203.0.113.66": {
            "country": "DE",
            "as_owner": "Sample Network GmbH",
            "harmless": 72,
            "malicious": 6,
            "suspicious": 1,
            "undetected": 11,
        },
        # Обычный (чистый) сервер: 0 срабатываний
        "203.0.113.99": {
            "country": "US",
            "as_owner": "Example CDN Inc.",
            "harmless": 75,
            "malicious": 0,
            "suspicious": 0,
            "undetected": 15,
        },
    }

    VT_DIR.mkdir(parents=True, exist_ok=True)
    created_files = []

    for ip, info in samples.items():
        response = {
            "data": {
                "id": ip,
                "type": "ip_address",
                "attributes": {
                    "country": info["country"],
                    "as_owner": info["as_owner"],
                    "last_analysis_stats": {
                        "harmless": info["harmless"],
                        "malicious": info["malicious"],
                        "suspicious": info["suspicious"],
                        "undetected": info["undetected"],
                    },
                },
            }
        }
        file_path = VT_DIR / f"{ip}.json"
        with open(file_path, "w", encoding="utf-8") as file:
            json.dump(response, file, ensure_ascii=False, indent=2)
        created_files.append(file_path)

    return created_files


def write_vulners_demo():
    """Создаёт учебный файл Vulners с оценками CVSS для известных CVE."""
    data = {
        "synthetic": True,
        "description": (
            "Учебные данные для демо-режима: известные CVE и их базовые оценки CVSS v3.1 "
            "из открытых источников (NVD). Не являются ответом реального API Vulners."
        ),
        "records": VULNERS_RECORDS,
    }
    with open(VULNERS_FILE, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    return VULNERS_FILE


def main():
    print("Создаю тестовые данные...")

    events = build_events()
    log_path = write_suricata_log(events)
    print(f"  [OK] Лог Suricata: {log_path}  (событий: {len(events)})")

    vt_files = write_virustotal_samples()
    print(f"  [OK] Примеры ответов VirusTotal: {len(vt_files)} файлов в {VT_DIR}")
    for file_path in vt_files:
        print(f"       - {file_path.name}")

    vulners_path = write_vulners_demo()
    print(f"  [OK] Учебные данные Vulners: {vulners_path}  (CVE: {len(VULNERS_RECORDS)})")

    print("\nГотово. Теперь можно запускать: python main.py")


if __name__ == "__main__":
    main()
