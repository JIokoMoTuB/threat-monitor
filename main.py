"""
Лабораторная работа: «Автоматизированный мониторинг и реагирование на угрозы».

Что делает программа:

  Этап 1. Сбор данных
    - читает лог Suricata из data/suricata/eve.json;
    - проверяет внешние IP через VirusTotal:
        * если в config.json указан ключ API — делает настоящий запрос в интернет;
        * если ключа нет — берёт заранее подготовленные примеры ответов
          из папки data/virustotal (демо-режим);
    - получает оценки CVSS для CVE из алертов через Vulners:
        * если в config.json указан ключ API — настоящий запрос к API Vulners;
        * если ключа нет — берёт учебные данные из data/vulners_demo.json.

  Этап 2. Анализ данных
    - ищет IP с частыми DNS-запросами (порог задаётся в config.json);
    - собирает срабатывания правил Suricata (event_type = alert);
    - находит внешние IP, которые VirusTotal считает вредоносными;
    - ищет опасные уязвимости: CVE из алертов с баллом CVSS >= порога.

  Этап 3. Реагирование
    - выводит сообщение о каждой найденной угрозе и уязвимости;
    - имитирует блокировку IP (сообщение в консоль);
    - для опасных уязвимостей выводит рекомендацию обновить ПО;
    - отправляет уведомление в Telegram (если указаны токен и chat_id, иначе имитирует отправку) и имитирует отправку письма на email.

  Этап 4. Отчёт и визуализация
    - сохраняет отчёт в output/report.json, output/report.csv и output/vulnerabilities.csv;
    - строит график топ-5 IP по числу DNS-запросов -> output/graph.png.

Перед первым запуском:
    python generate_test_data.py   (создаёт тестовые данные)
Запуск:
    python main.py
"""

import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

import matplotlib

# Backend "Agg" позволяет рисовать графики без открытия окна
# (важно, чтобы график просто сохранился в файл .png).
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

import pandas as pd
import requests

# Корень проекта — папка, где лежит этот файл
BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"

# Имена файлов с результатами (лежат внутри папки output)
REPORT_JSON_NAME = "report.json"
REPORT_CSV_NAME = "report.csv"
VULN_CSV_NAME = "vulnerabilities.csv"
GRAPH_PNG_NAME = "graph.png"

# Адрес API Vulners (поиск документа по ID, в нашем случае — по CVE)
VULNERS_URL = "https://vulners.com/api/v3/search/id/"

# Формат идентификатора CVE: CVE-2021-44228 (год из 4 цифр и номер от 4 цифр)
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# Локальные (домашние) сети. IP из этих сетей в интернете не существуют,
# поэтому проверять их через VirusTotal бессмысленно.
LOCAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def load_config(path):
    """Читает настройки из config.json."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def is_local_ip(ip):
    """True, если IP принадлежит локальной сети (например, 192.168.1.10)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        # Строка не похожа на IP-адрес
        return False
    return any(address in network for network in LOCAL_NETWORKS)


def print_stage(title):
    """Печатает красивый заголовок этапа."""
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


# ---------------------------------------------------------------------------
# Этап 1. Сбор данных
# ---------------------------------------------------------------------------

def load_suricata_events(log_path):
    """Читает лог Suricata (eve.json) и превращает его в таблицу pandas.

    Формат eve.json: каждая строка — отдельный JSON-объект (одно событие).
    """
    if not log_path.exists():
        raise SystemExit(
            f"Не найден файл с логом: {log_path}\n"
            "Сначала выполните: python generate_test_data.py"
        )

    events = []
    with open(log_path, encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))

    # DataFrame — это таблица (как в Excel), с ней удобно работать через pandas
    return pd.DataFrame(events)


def check_virustotal(ip, config):
    """Получает статистику проверки IP через VirusTotal.

    Возвращает словарь со статистикой или None, если данных нет.

    Работает в двух режимах:
      - ключ API указан  -> настоящий запрос к https://www.virustotal.com;
      - ключа нет        -> читает пример ответа из data/virustotal/<IP>.json
                            (демо-режим, интернет не нужен).
    """
    api_key = config["virustotal_api_key"].strip()

    if api_key:
        # Реальный запрос к API VirusTotal
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": api_key}
        try:
            response = requests.get(url, headers=headers, timeout=15)
        except requests.RequestException as error:
            print(f"  [VirusTotal] Ошибка сети для {ip}: {error}")
            return None

        if response.status_code != 200:
            print(f"  [VirusTotal] Для {ip} API вернул код {response.status_code}")
            return None

        data = response.json()
    else:
        # Демо-режим: берём сохранённый пример ответа API
        demo_file = BASE_DIR / config["paths"]["virustotal_demo_dir"] / f"{ip}.json"
        if not demo_file.exists():
            print(f"  [VirusTotal] Нет демо-данных для {ip} ({demo_file.name}) — пропускаем")
            return None
        with open(demo_file, encoding="utf-8") as file:
            data = json.load(file)

    # В ответе VirusTotal нужные числа лежат в data -> attributes -> last_analysis_stats
    attributes = data["data"]["attributes"]
    stats = attributes.get("last_analysis_stats", {})

    return {
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "country": attributes.get("country", "неизвестно"),
        "as_owner": attributes.get("as_owner", "неизвестно"),
    }


def load_vulners_demo(config):
    """Читает учебные данные Vulners (CVE -> оценка CVSS).

    Возвращает словарь: "CVE-2021-44228" -> {cve, cvss_score, cvss_version, product}.
    """
    demo_file = BASE_DIR / config["paths"]["vulners_demo_file"]
    if not demo_file.exists():
        print(f"[Vulners] Не найден учебный файл: {demo_file} (запустите generate_test_data.py)")
        return {}
    with open(demo_file, encoding="utf-8") as file:
        data = json.load(file)
    return {
        record["cve"].strip().upper(): record
        for record in data.get("records", [])
    }


def fetch_vulners_api(cve, api_key):
    """Запрашивает сведения о CVE у настоящего API Vulners.

    Возвращает словарь {cvss_score, cvss_version} или None, если не получилось.
    """
    try:
        response = requests.post(
            VULNERS_URL,
            headers={"X-Api-Key": api_key, "Accept": "application/json"},
            json={"id": cve, "fields": ["id", "cvss", "cvss2", "cvss3", "cvss4"]},
            timeout=20,
        )
    except requests.RequestException as error:
        print(f"  [Vulners] Ошибка сети для {cve}: {error}")
        return None

    if response.status_code != 200:
        print(f"  [Vulners] API вернул код {response.status_code} для {cve}")
        return None

    payload = response.json()
    documents = payload.get("data", {}).get("documents", {})
    # Для бесплатного ключа запись может называться CVELIST:CVE-...
    document = documents.get(cve) or documents.get(f"CVELIST:{cve}")
    if not isinstance(document, dict):
        print(f"  [Vulners] Нет данных для {cve}")
        return None

    # Оценка CVSS в ответе Vulners лежит в одном из разделов.
    # Берём самый новый доступный: cvss4 -> cvss3 -> cvss2 -> cvss.
    for field, member, default_version in (
        ("cvss4", "cvssV4", "4.0"),
        ("cvss3", "cvssV3", "3.1"),
        ("cvss2", "cvssV2", "2.0"),
    ):
        section = document.get(field)
        metric = section.get(member) if isinstance(section, dict) else None
        if isinstance(metric, dict) and metric.get("baseScore") is not None:
            return {
                "cvss_score": float(metric["baseScore"]),
                "cvss_version": metric.get("version") or default_version,
            }

    compact = document.get("cvss")
    if isinstance(compact, dict) and compact.get("score") is not None:
        return {"cvss_score": float(compact["score"]), "cvss_version": None}

    print(f"  [Vulners] В ответе для {cve} нет оценки CVSS")
    return None


# ---------------------------------------------------------------------------
# Этап 2. Анализ данных
# ---------------------------------------------------------------------------

def analyze_dns(events, threshold):
    """Считает DNS-запросы по каждому IP-отправителю.

    Возвращает таблицу с колонками:
      src_ip          — IP-адрес отправителя;
      dns_queries     — сколько DNS-запросов он сделал;
      unique_domains  — сколько разных доменов запрашивал.
    """
    dns_events = events[events["event_type"] == "dns"].copy()

    if dns_events.empty:
        # Пустая таблица с нужными колонками, чтобы остальной код не упал
        return pd.DataFrame(columns=["src_ip", "dns_queries", "unique_domains"])

    # Достаём имя домена из вложенного объекта dns: {"rrname": "example.com", ...}
    dns_events["domain"] = dns_events["dns"].apply(
        lambda dns_info: dns_info.get("rrname", "неизвестно")
    )

    # Группируем по IP: считаем количество запросов и количество уникальных доменов
    counts = (
        dns_events.groupby("src_ip")
        .agg(
            dns_queries=("domain", "count"),
            unique_domains=("domain", "nunique"),
        )
        .reset_index()
        .sort_values("dns_queries", ascending=False)
    )
    return counts


def analyze_alerts(events):
    """Собирает информацию о срабатываниях правил Suricata.

    Возвращает словарь:
      IP-отправитель -> {
          "count": сколько алертов,
          "min_severity": самая высокая критичность (1 — самая опасная),
          "signatures": список названий сработавших правил,
      }
    """
    alerts = events[events["event_type"] == "alert"]
    result = {}

    for _, row in alerts.iterrows():
        src_ip = row["src_ip"]
        alert_info = row["alert"]

        if src_ip not in result:
            result[src_ip] = {"count": 0, "min_severity": 9, "signatures": []}

        result[src_ip]["count"] += 1

        severity = int(alert_info.get("severity", 3))
        result[src_ip]["min_severity"] = min(result[src_ip]["min_severity"], severity)

        signature = alert_info.get("signature", "без названия")
        if signature not in result[src_ip]["signatures"]:
            result[src_ip]["signatures"].append(signature)

    return result


def analyze_all(events, config):
    """Главная функция анализа.

    Возвращает:
      threats     — список найденных угроз (словари);
      dns_counts  — таблица DNS-запросов по IP (нужна для графика).
    """
    thresholds = config["thresholds"]
    dns_threshold = thresholds["dns_queries_per_ip"]
    vt_threshold = thresholds["vt_malicious_engines"]

    dns_counts = analyze_dns(events, dns_threshold)

    # Быстрый доступ: IP -> количество его DNS-запросов
    dns_by_ip = {
        row["src_ip"]: int(row["dns_queries"])
        for _, row in dns_counts.iterrows()
    }

    # Здесь собираем сведения об угрозах. Ключ — IP-адрес.
    records = {}

    def get_record(ip):
        """Возвращает (или создаёт) запись об угрозе для указанного IP."""
        if ip not in records:
            records[ip] = {
                "ip": ip,
                "reasons": [],
                "dns_queries": dns_by_ip.get(ip, 0),
                "suricata_alerts": 0,
                "alerts_min_severity": 9,
                "vt_malicious": 0,
                "vt_total": 0,
            }
        return records[ip]

    # --- Признак 1: частые DNS-запросы ---
    print(f"\n[1/4] DNS-запросы (порог подозрительности: {dns_threshold} с одного IP)")
    if dns_counts.empty:
        print("  В логе нет DNS-событий.")
    else:
        for _, row in dns_counts.iterrows():
            mark = "  (ПОДОЗРИТЕЛЬНО)" if row["dns_queries"] >= dns_threshold else ""
            print(
                f"  {row['src_ip']:<15} запросов: {int(row['dns_queries']):>3}, "
                f"уникальных доменов: {int(row['unique_domains']):>2}{mark}"
            )
            if row["dns_queries"] >= dns_threshold:
                record = get_record(row["src_ip"])
                record["reasons"].append(
                    f"Частые DNS-запросы: {int(row['dns_queries'])} запросов, "
                    f"уникальных доменов: {int(row['unique_domains'])}"
                )

    # --- Признак 2: срабатывания правил Suricata ---
    print("\n[2/4] Срабатывания правил Suricata")
    alert_info = analyze_alerts(events)
    if not alert_info:
        print("  Алертов нет.")
    for src_ip, info in alert_info.items():
        record = get_record(src_ip)
        record["suricata_alerts"] = info["count"]
        record["alerts_min_severity"] = info["min_severity"]

        print(f"  {src_ip}: алертов {info['count']}, самая высокая критичность {info['min_severity']}")
        for signature in info["signatures"]:
            print(f"      - {signature}")

        record["reasons"].append(
            f"Сработали правила Suricata: алертов — {info['count']}, "
            f"например «{info['signatures'][0]}»"
        )

    # --- Признак 3: проверка внешних IP через VirusTotal ---
    alerts = events[events["event_type"] == "alert"]
    # Берём внешние IP, с которыми пытались связаться внутренние хосты
    external_ips = sorted(
        ip for ip in alerts["dest_ip"].dropna().unique().tolist()
        if not is_local_ip(ip)
    )

    api_key = config["virustotal_api_key"].strip()
    mode = "реальный API" if api_key else "демо-режим (примеры ответов)"
    print(f"\n[3/4] Проверка внешних IP через VirusTotal ({mode})")

    if not external_ips:
        print("  Внешних IP для проверки нет.")
    for ip in external_ips:
        stats = check_virustotal(ip, config)
        if stats is None:
            continue

        total_engines = (
            stats["malicious"] + stats["suspicious"]
            + stats["harmless"] + stats["undetected"]
        )
        print(
            f"  {ip:<15} вредоносных: {stats['malicious']:>2} из {total_engines}, "
            f"подозрительных: {stats['suspicious']:>2} "
            f"(страна: {stats['country']}, владелец: {stats['as_owner']})"
        )

        if stats["malicious"] >= vt_threshold:
            record = get_record(ip)
            record["vt_malicious"] = stats["malicious"]
            record["vt_total"] = total_engines

            # Какие локальные хосты связывались с этим адресом
            senders = sorted(
                set(alerts[alerts["dest_ip"] == ip]["src_ip"].tolist())
            )
            who = f", с ним связывался хост {', '.join(senders)}" if senders else ""

            record["reasons"].append(
                f"VirusTotal: {stats['malicious']} из {total_engines} антивирусов "
                f"считают IP вредоносным (страна: {stats['country']}, "
                f"владелец: {stats['as_owner']}{who})"
            )

    # --- Оценка уровня риска и итоговый список ---
    def risk_level(record):
        """Простое правило оценки риска (объяснено в README)."""
        if record["vt_malicious"] >= 10 or record["alerts_min_severity"] == 1:
            return "высокий"
        if record["vt_malicious"] >= vt_threshold or record["suricata_alerts"] > 0:
            return "средний"
        return "низкий"

    threats = []
    for record in records.values():
        threats.append({
            "ip": record["ip"],
            "risk": risk_level(record),
            "reasons": record["reasons"],
            "dns_queries": record["dns_queries"],
            "suricata_alerts": record["suricata_alerts"],
            "vt_malicious": record["vt_malicious"],
            "vt_total": record["vt_total"],
        })

    # Сначала самые опасные
    risk_order = {"высокий": 0, "средний": 1, "низкий": 2}
    threats.sort(key=lambda item: (risk_order[item["risk"]], item["ip"]))

    return threats, dns_counts


def extract_cves(events):
    """Ищет идентификаторы CVE в метаданных алертов Suricata.

    В логе это выглядит так:
        "alert": {"signature": "...", "metadata": {"cve": ["CVE-2021-44228"]}}

    Возвращает словарь: CVE -> название правила, в котором он встретился.
    """
    alerts = events[events["event_type"] == "alert"]
    found = {}

    for _, row in alerts.iterrows():
        alert_info = row["alert"]
        metadata = alert_info.get("metadata", {})
        if not isinstance(metadata, dict):
            continue

        raw_cves = metadata.get("cve", [])
        if isinstance(raw_cves, str):
            # Иногда в metadata лежит одна строка вместо списка — обрабатываем оба случая
            raw_cves = [raw_cves]

        for item in raw_cves:
            cve = str(item).strip().upper()
            if CVE_PATTERN.match(cve) and cve not in found:
                found[cve] = alert_info.get("signature", "без названия")

    return found


def analyze_vulnerabilities(events, config):
    """Находит опасные уязвимости: CVE из алертов + оценка CVSS через Vulners.

    Возвращает список словарей по всем проверенным CVE. У опасных
    (CVSS >= порога из config.json) поле is_threat = True.
    """
    threshold = float(config["thresholds"]["cvss_threshold"])
    api_key = config["vulners_api_key"].strip()
    mode = "реальный API" if api_key else "демо-режим (учебные данные)"

    cves = extract_cves(events)

    print(f"\n[4/4] Проверка уязвимостей по CVE через Vulners ({mode}), порог CVSS: {threshold}")
    if not cves:
        print("  В метаданных алертов нет идентификаторов CVE.")
        return []

    demo_records = {} if api_key else load_vulners_demo(config)
    results = []

    for cve, signature in cves.items():
        # Получаем оценку CVSS: из настоящего API или из учебного файла
        product = "не указано"
        if api_key:
            record = fetch_vulners_api(cve, api_key)
            cvss_version = record.get("cvss_version") if record else None
            score = record.get("cvss_score") if record else None
            if score is not None:
                score = float(score)
        else:
            record = demo_records.get(cve)
            if record is None:
                score = None
                cvss_version = None
            else:
                score = float(record["cvss_score"])
                cvss_version = record.get("cvss_version")
                product = record.get("product", "не указано")

        if score is None:
            print(f"  {cve:<15} нет оценки CVSS — пропускаем")
            continue

        is_threat = score >= threshold
        recommendation = None
        if is_threat:
            recommendation = (
                f"Проверить версии ПО «{product}» и установить обновление "
                "по рекомендациям производителя."
            )

        mark = "  (ОПАСНО)" if is_threat else "  (ниже порога — не угроза)"
        print(f"  {cve:<15} CVSS {score:>4.1f}  {product}{mark}")

        results.append({
            "cve": cve,
            "cvss_score": score,
            "cvss_version": cvss_version,
            "product": product,
            "is_threat": is_threat,
            "recommendation": recommendation,
            "alert_signature": signature,
        })

    # Сначала самые высокие баллы CVSS
    results.sort(key=lambda item: (-item["cvss_score"], item["cve"]))
    return results


# ---------------------------------------------------------------------------
# Этап 3. Реагирование на угрозы
# ---------------------------------------------------------------------------

def print_telegram_imitation(text):
    """Показывает, какое сообщение было бы отправлено в Telegram."""
    print("\n[TELEGRAM] Имитация отправки (в config.json не указаны токен и chat_id):")
    for line in text.splitlines():
        print(f"    {line}")


def send_telegram(text, config):
    """Отправляет сообщение в Telegram или имитирует отправку.

    Если в config.json заполнены bot_token и chat_id — сообщение реально
    уходит в Telegram. Если нет (или произошла ошибка) — выводим его в консоль.
    """
    token = config["telegram"]["bot_token"].strip()
    chat_id = config["telegram"]["chat_id"].strip()

    if not token or not chat_id:
        print_telegram_imitation(text)
        return

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = requests.post(
            url,
            data={"chat_id": chat_id, "text": text},
            timeout=15,
        )
    except requests.RequestException as error:
        print(f"\n[TELEGRAM] Не удалось отправить сообщение: {error}")
        print_telegram_imitation(text)
        return

    if response.ok:
        print("\n[TELEGRAM] Сообщение отправлено в Telegram.")
    else:
        print(f"\n[TELEGRAM] Telegram ответил ошибкой (код {response.status_code}).")
        print_telegram_imitation(text)


def send_email(text, config):
    """Имитация отправки письма на email (реальная почта не используется)."""
    recipient = config["email"]["to"]
    print(f"\n[EMAIL] Имитация отправки письма на {recipient}:")
    for line in text.splitlines():
        print(f"    {line}")


def respond(threats, vulnerabilities, config):
    """Реагирует на угрозы: сообщения, «блокировка», рекомендации, уведомления."""
    print_stage("ЭТАП 3. РЕАГИРОВАНИЕ НА УГРОЗЫ")

    dangerous_vulns = [item for item in vulnerabilities if item["is_threat"]]

    if not threats and not dangerous_vulns:
        print("Угроз не обнаружено — реагирование не требуется.")
        return

    # --- Реакция на угрозы по IP ---
    for threat in threats:
        print(
            f"\n[!] ОБНАРУЖЕНА УГРОЗА: IP {threat['ip']} "
            f"(уровень риска: {threat['risk']})"
        )
        for reason in threat["reasons"]:
            print(f"    - {reason}")
        print(
            f"    [БЛОКИРОВКА] Имитация блокировки IP {threat['ip']}: "
            "адрес добавлен в чёрный список (реальная блокировка не выполняется)."
        )

    # --- Реакция на опасные уязвимости (высокий CVSS) ---
    for vuln in dangerous_vulns:
        print(
            f"\n[!] ОПАСНАЯ УЯЗВИМОСТЬ: {vuln['cve']} "
            f"(CVSS {vuln['cvss_score']:.1f}, продукт: {vuln['product']})"
        )
        print(f"    - Сработало правило Suricata: «{vuln['alert_signature']}»")
        print(
            f"    [РЕКОМЕНДАЦИЯ] {vuln['recommendation']} "
            "(имитация: реальных изменений в системе не вносим)."
        )

    # --- Текст уведомления для Telegram и email ---
    lines = []
    if threats:
        lines.append("Обнаружены угрозы информационной безопасности (IP):")
        for threat in threats:
            lines.append(
                f"- {threat['ip']} (риск: {threat['risk']}): "
                + "; ".join(threat["reasons"])
            )
    if dangerous_vulns:
        if lines:
            lines.append("")
        lines.append("Обнаружены опасные уязвимости с высоким CVSS:")
        for vuln in dangerous_vulns:
            lines.append(
                f"- {vuln['cve']} (CVSS {vuln['cvss_score']:.1f}, {vuln['product']}): "
                "рекомендуется установить обновление ПО"
            )
    notification_text = "\n".join(lines)

    send_telegram(notification_text, config)
    send_email(notification_text, config)


# ---------------------------------------------------------------------------
# Этап 4. Отчёт и визуализация
# ---------------------------------------------------------------------------

def save_reports(threats, vulnerabilities, dns_counts, events, config):
    """Сохраняет отчёты: report.json (полный), report.csv (угрозы по IP)
    и vulnerabilities.csv (уязвимости). Возвращает пути к файлам."""
    output_dir = BASE_DIR / config["paths"]["output_dir"]
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / REPORT_JSON_NAME
    csv_path = output_dir / REPORT_CSV_NAME
    vuln_csv_path = output_dir / VULN_CSV_NAME

    vt_online = bool(config["virustotal_api_key"].strip())
    vulners_online = bool(config["vulners_api_key"].strip())

    # Таблица топ-5 IP по DNS-запросам — тоже попадёт в отчёт
    top5_dns = []
    if not dns_counts.empty:
        for _, row in dns_counts.head(5).iterrows():
            top5_dns.append({
                "ip": row["src_ip"],
                "dns_queries": int(row["dns_queries"]),
                "unique_domains": int(row["unique_domains"]),
            })

    dangerous_vulns = [item for item in vulnerabilities if item["is_threat"]]

    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "virustotal_mode": "online (API VirusTotal)" if vt_online else "demo",
        "vulners_mode": "online (API Vulners)" if vulners_online else "demo",
        "summary": {
            "total_events": int(len(events)),
            "dns_events": int((events["event_type"] == "dns").sum()),
            "alert_events": int((events["event_type"] == "alert").sum()),
            "threats_found": len(threats),
            "vulnerabilities_checked": len(vulnerabilities),
            "vulnerabilities_found": len(dangerous_vulns),
        },
        "threats": threats,
        "vulnerabilities": vulnerabilities,
        "dns_top5": top5_dns,
    }

    # --- JSON ---
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)

    # --- CSV: угрозы по IP (таблица для Excel) ---
    rows = []
    for threat in threats:
        rows.append({
            "ip": threat["ip"],
            "risk": threat["risk"],
            "dns_queries": threat["dns_queries"],
            "suricata_alerts": threat["suricata_alerts"],
            "vt_malicious": threat["vt_malicious"],
            "vt_total": threat["vt_total"],
            "reasons": "; ".join(threat["reasons"]),
        })

    columns = [
        "ip", "risk", "dns_queries", "suricata_alerts",
        "vt_malicious", "vt_total", "reasons",
    ]
    # utf-8-sig — чтобы Excel правильно показал русские буквы
    pd.DataFrame(rows, columns=columns).to_csv(
        csv_path, index=False, encoding="utf-8-sig"
    )

    # --- CSV: проверенные уязвимости ---
    vuln_rows = []
    for vuln in vulnerabilities:
        vuln_rows.append({
            "cve": vuln["cve"],
            "cvss_score": vuln["cvss_score"],
            "cvss_version": vuln["cvss_version"] or "",
            "product": vuln["product"],
            "is_threat": vuln["is_threat"],
            "alert_signature": vuln["alert_signature"],
            "recommendation": vuln["recommendation"] or "",
        })

    vuln_columns = [
        "cve", "cvss_score", "cvss_version", "product",
        "is_threat", "alert_signature", "recommendation",
    ]
    pd.DataFrame(vuln_rows, columns=vuln_columns).to_csv(
        vuln_csv_path, index=False, encoding="utf-8-sig"
    )

    return json_path, csv_path, vuln_csv_path


def build_graph(dns_counts, threats, config):
    """Строит столбчатый график: топ-5 IP по количеству DNS-запросов."""
    output_dir = BASE_DIR / config["paths"]["output_dir"]
    graph_path = output_dir / GRAPH_PNG_NAME

    fig, ax = plt.subplots(figsize=(9, 5))

    if dns_counts.empty:
        # Если данных нет, всё равно сохраним картинку с пояснением
        ax.text(0.5, 0.5, "Нет данных о DNS-запросах",
                ha="center", va="center", fontsize=14)
        ax.axis("off")
    else:
        top5 = dns_counts.head(5)

        # Для горизонтального графика удобнее, когда самый большой столбик сверху,
        # поэтому переворачиваем порядок строк
        top5 = top5.iloc[::-1]
        threat_ips = {threat["ip"] for threat in threats}

        # Красный цвет — IP, который попал в список угроз, синий — обычный
        colors = [
            "#d9534f" if ip in threat_ips else "#4c78a8"
            for ip in top5["src_ip"]
        ]

        bars = ax.barh(top5["src_ip"], top5["dns_queries"], color=colors)
        ax.bar_label(bars, padding=3)

        ax.set_xlabel("Количество DNS-запросов")
        ax.set_ylabel("IP-адрес отправителя")
        ax.set_title("Топ-5 IP-адресов по числу DNS-запросов")
        ax.set_xlim(0, int(top5["dns_queries"].max()) * 1.2)

        legend_handles = [
            Patch(facecolor="#d9534f", label="IP с признаками угрозы"),
            Patch(facecolor="#4c78a8", label="Обычный IP"),
        ]
        ax.legend(handles=legend_handles, loc="lower right")

        ax.grid(axis="x", linestyle="--", alpha=0.4)

    fig.tight_layout()
    fig.savefig(graph_path, dpi=150)
    plt.close(fig)

    return graph_path


# ---------------------------------------------------------------------------
# Главная функция
# ---------------------------------------------------------------------------

def main():
    config = load_config(CONFIG_PATH)
    log_path = BASE_DIR / config["paths"]["suricata_log"]

    print_stage("ЛАБОРАТОРНАЯ РАБОТА: Автоматизированный мониторинг и реагирование на угрозы")

    # ---------- Этап 1 ----------
    print_stage("ЭТАП 1. СБОР ДАННЫХ")
    print(f"Читаю лог Suricata: {log_path}")
    events = load_suricata_events(log_path)
    print(f"Загружено событий: {len(events)}")
    print(
        "  DNS-событий:    "
        f"{int((events['event_type'] == 'dns').sum())}"
    )
    print(
        "  Алертов Suricata: "
        f"{int((events['event_type'] == 'alert').sum())}"
    )

    api_key = config["virustotal_api_key"].strip()
    if api_key:
        print("VirusTotal: используется реальный API (ключ указан в config.json).")
    else:
        print("VirusTotal: демо-режим (ключ не указан, читаются примеры ответов).")

    vulners_key = config["vulners_api_key"].strip()
    if vulners_key:
        print("Vulners: используется реальный API (ключ указан в config.json).")
    else:
        print("Vulners: демо-режим (ключ не указан, читаются учебные данные CVE/CVSS).")

    # ---------- Этап 2 ----------
    print_stage("ЭТАП 2. АНАЛИЗ ДАННЫХ")
    threats, dns_counts = analyze_all(events, config)
    vulnerabilities = analyze_vulnerabilities(events, config)
    dangerous_vulns = [item for item in vulnerabilities if item["is_threat"]]

    print(
        f"\nИтого найдено: угроз по IP — {len(threats)}, "
        f"опасных уязвимостей — {len(dangerous_vulns)} "
        f"(всего проверено CVE: {len(vulnerabilities)})"
    )
    for threat in threats:
        print(f"  - IP {threat['ip']} (риск: {threat['risk']})")
    for vuln in dangerous_vulns:
        print(f"  - {vuln['cve']} (CVSS {vuln['cvss_score']:.1f}: {vuln['product']})")

    # ---------- Этап 3 ----------
    respond(threats, vulnerabilities, config)

    # ---------- Этап 4 ----------
    print_stage("ЭТАП 4. ОТЧЁТ И ВИЗУАЛИЗАЦИЯ")

    json_path, csv_path, vuln_csv_path = save_reports(
        threats, vulnerabilities, dns_counts, events, config
    )
    print(f"[OK] Отчёт JSON:              {json_path}")
    print(f"[OK] Отчёт CSV (IP):          {csv_path}")
    print(f"[OK] Отчёт CSV (уязвимости):  {vuln_csv_path}")

    graph_path = build_graph(dns_counts, threats, config)
    print(f"[OK] График PNG:              {graph_path}")

    print("\nРабота завершена.")


if __name__ == "__main__":
    main()
