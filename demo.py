"""Демонстрація SOC-бота без сервера + інтеграційний тест REST API.

Запуск:
    python demo.py

Результати:
    results/demo_transcript.json — повний структурований транскрипт
    results/demo_output.txt      — читабельний звіт українською
    results/api_test.txt         — результати перевірки HTTP-сервера
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
APP_PATH = BASE_DIR / "app.py"
LEVELS = ["низький", "середній", "високий", "критичний"]
ENTITY_LABELS = {
    "ip_address": "IP-адреса",
    "email": "Email",
    "url": "URL",
    "domain": "Домен",
    "hash": "Хеш",
    "cve": "CVE",
    "port": "Порт",
    "hostname": "Хост",
    "protocol": "Протокол",
    "severity_market": "Критичність",
    "time_market": "Час",
}

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, str(BASE_DIR))

from bot.engine import SOCEngine  # noqa: E402

STUDENT = "Кулинич Дмитро Андрійович"
GROUP = "КН-2528Б"
DISCIPLINE = "Системи штучного інтелекту"
WORK_TITLE = "Лабораторна робота №6 — бот з технологіями ШІ для кібербезпеки (SOC)"

DEMO_DIALOG: list[dict[str, str]] = [
    {
        "expected": "greeting",
        "message": "Добрий день! Потрібна допомога з підозрілою активністю.",
    },
    {
        "expected": "phishing_report",
        "message": (
            "Отримав підозрілий лист від bank-support@example.com із посиланням "
            "http://secure-login.example.com — просять ввести пароль."
        ),
    },
    {
        "expected": "phishing_report",
        "message": "Це точно?",
    },
    {
        "expected": "phishing_report",
        "message": "Що робити далі?",
    },
    {
        "expected": "malware_suspicion",
        "message": (
            "На сервері SRV-DB01 знайшли файл з хешем "
            "44d88612fea8a8f36de82e1278abb02f, антивірус згадує CVE-2024-3400, "
            "ситуація критична."
        ),
    },
    {
        "expected": "bruteforce_detected",
        "message": (
            "У логах 500 failed login на SSH порт 22 з IP 185.220.101.7 "
            "за 10 хвилин."
        ),
    },
    {
        "expected": "account_compromise",
        "message": (
            "Користувач помітив вхід у пошту з невідомого пристрою о 03:15, "
            "можливо акаунт зламано."
        ),
    },
    {
        "expected": "suspicious_network_activity",
        "message": (
            "З мережі йде підозрілий трафік до домену cdn-update.xyz на порт 4444 "
            "через HTTPS."
        ),
    },
    {
        "expected": "data_leak_suspicion",
        "message": (
            "Можливий витік персональних даних клієнтів через пошту "
            "support@example.com, база з'явилася на форумі, критично."
        ),
    },
    {
        "expected": "create_incident_ticket",
        "message": "Створи інцидент-тікет для цієї події.",
    },
]

# Контрольний набір: ручні перефразування, яких немає в навчальному датасеті.
EVAL_CASES: list[tuple[str, str]] = [
    ("greeting", "доброго дня, колеги"),
    ("greeting", "привіт, є хвилинка поговорити"),
    ("phishing_report", "надійшов лист із проханням оновити пароль за посиланням"),
    ("phishing_report", "підозріла розсилка від імені служби підтримки"),
    ("malware_suspicion", "на робочій станції раптом з'явився невідомий виконуваний файл"),
    ("malware_suspicion", "сервер заблокував файли і показує записку про викуп"),
    ("account_compromise", "у профілі користувача з'явилися входи з чужого пристрою"),
    ("account_compromise", "не можу зайти в пошту, хтось змінив пароль"),
    ("bruteforce_detected", "система зафіксувала сотні невдалих логінів за хвилину"),
    ("bruteforce_detected", "йде перебір паролів до RDP із зовнішньої адреси"),
    ("suspicious_network_activity", "у мережі бачу регулярні звернення до невідомого домену"),
    ("suspicious_network_activity", "з хоста йде сканування портів у підмережі"),
    ("data_leak_suspicion", "конфіденційні дані співробітників з'явилися у відкритому доступі"),
    ("data_leak_suspicion", "хтось скопіював базу клієнтів на зовнішній носій"),
    ("create_incident_ticket", "зафіксуй цю подію як інцидент у системі"),
    ("create_incident_ticket", "створи кейс для розслідування цієї атаки"),
    ("unknown", "як спекти яблучний пиріг"),
    ("unknown", "яка зараз погода у Львові"),
]


# ----------------------------------------------------------------- formatting
def wrap(text: str, indent: str = "     ", width: int = 100) -> str:
    lines: list[str] = []
    for paragraph in str(text).splitlines() or [""]:
        if not paragraph.strip():
            lines.append("")
            continue
        lines.append(
            textwrap.fill(
                paragraph,
                width=width,
                initial_indent=indent,
                subsequent_indent=indent,
                break_long_words=False,
                break_on_hyphens=False,
            )
        )
    return "\n".join(lines)


def format_entities(entity_list: list[dict[str, Any]]) -> str:
    if not entity_list:
        return "не виявлено"
    parts: list[str] = []
    for entity in entity_list:
        label = ENTITY_LABELS.get(entity["type"], entity["type"])
        if entity.get("subtype"):
            label += f" ({entity['subtype']})"
        parts.append(f"{label}={entity['value']}")
    return "; ".join(parts)


def format_top_intents(top_intents: list[dict[str, Any]]) -> str:
    return "; ".join(
        f"{item['label']} — {item['confidence'] * 100:.1f}%" for item in top_intents[:3]
    )


def context_text(result: dict[str, Any]) -> str:
    context = result["context"]
    if not context["used"]:
        return "ні (самостійне повідомлення)"
    kind = context.get("kind") or "context"
    previous = context.get("previous_intent")
    return f"так ({kind}; попередній намір: {previous})"


# ----------------------------------------------------------------------- demo
def run_demo(engine: SOCEngine) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    for index, item in enumerate(DEMO_DIALOG, start=1):
        result = engine.chat(item["message"])
        steps.append(
            {
                "step": index,
                "message": item["message"],
                "expected_intent": item["expected"],
                "matches_expected": result["intent"] == item["expected"],
                "result": result,
            }
        )

    correct = sum(1 for step in steps if step["matches_expected"])
    entity_totals: dict[str, int] = {}
    severity_counts = {level: 0 for level in LEVELS}
    for step in steps:
        severity_counts[step["result"]["severity"]["level"]] += 1
        for entity_type, values in step["result"]["entities"].items():
            entity_totals[entity_type] = entity_totals.get(entity_type, 0) + len(values)

    return {
        "steps": steps,
        "demo_correct": correct,
        "demo_total": len(steps),
        "demo_accuracy": round(correct / len(steps), 4) if steps else 0.0,
        "average_confidence": round(
            sum(step["result"]["confidence"] for step in steps) / len(steps), 4
        )
        if steps
        else 0.0,
        "entity_totals": entity_totals,
        "severity_counts": severity_counts,
    }


def run_evaluation(engine: SOCEngine) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    correct = 0
    for expected, message in EVAL_CASES:
        result = engine.classifier.classify(message)
        match = result["intent"] == expected
        correct += int(match)
        cases.append(
            {
                "expected": expected,
                "predicted": result["intent"],
                "confidence": result["confidence"],
                "correct": match,
                "message": message,
            }
        )
    total = len(cases)
    return {
        "total": total,
        "correct": correct,
        "accuracy": round(correct / total, 4) if total else 0.0,
        "average_confidence": round(
            sum(case["confidence"] for case in cases) / total, 4
        )
        if total
        else 0.0,
        "cases": cases,
    }


def build_text_report(
    engine: SOCEngine,
    demo: dict[str, Any],
    evaluation: dict[str, Any],
    generated_at: str,
) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("  " + WORK_TITLE)
    lines.append(f"  Студент: {STUDENT}, група {GROUP}")
    lines.append(f"  Дисципліна: {DISCIPLINE}")
    lines.append(f"  Дата запуску: {generated_at}")
    lines.append("=" * 78)
    lines.append("")
    lines.append("КОНФІГУРАЦІЯ")
    lines.append(f"  Намірів: {len(engine.classifier.examples)}")
    lines.append(
        f"  Навчальних прикладів: "
        f"{sum(len(items) for items in engine.classifier.examples.values())}"
    )
    lines.append(f"  Словник TF-IDF: {engine.classifier.vocabulary_size} ознак")
    lines.append("  Класифікатор: TF-IDF (слова + біграми) + косинусна подібність")
    lines.append("  Сутності: 11 типів (регулярні вирази)")
    lines.append("  Пам'ять діалогу: останні 5 реплік")
    lines.append("")
    lines.append("=" * 78)
    lines.append("  ДЕМОНСТРАЦІЙНИЙ ДІАЛОГ")
    lines.append("=" * 78)

    for step in demo["steps"]:
        result = step["result"]
        mark = "OK" if step["matches_expected"] else "MISMATCH"
        lines.append("")
        lines.append("-" * 78)
        lines.append(
            f"[{step['step']:02d}] КОРИСТУВАЧ  (очікувано: {step['expected_intent']} · {mark})"
        )
        lines.append(wrap(step["message"]))
        lines.append("")
        lines.append(f"     НАМІР: {result['intent']} — {result['intent_label']}")
        lines.append(
            f"     ВПЕВНЕНІСТЬ: {result['confidence'] * 100:.1f}%   "
            f"КРИТИЧНІСТЬ: {result['severity']['level']} "
            f"({result['severity']['score']}/4)"
        )
        lines.append(f"     ТОП-3: {format_top_intents(result['top_intents'])}")
        reasons = "; ".join(result["severity"]["reasons"])
        lines.append(wrap("ПРИЧИНИ КРИТИЧНОСТІ: " + reasons, indent="     ", width=100))
        lines.append(
            f"     СУТНОСТІ ({len(result['entities_list'])}): "
            f"{format_entities(result['entities_list'])}"
        )
        lines.append(f"     КОНТЕКСТ: {context_text(result)}")
        if result.get("ticket"):
            ticket = result["ticket"]
            lines.append(
                f"     ТІКЕТ: {ticket['id']} · {ticket['priority']} · "
                f"{ticket['severity']} · {ticket['status']}"
            )
        lines.append("")
        lines.append("     БОТ:")
        lines.append(wrap(result["reply"]))
        lines.append("")
        lines.append("     РЕКОМЕНДАЦІЇ:")
        for number, recommendation in enumerate(result["recommendations"], start=1):
            lines.append(wrap(f"{number}. {recommendation}", indent="       ", width=100))

    lines.append("")
    lines.append("=" * 78)
    lines.append("  КОНТРОЛЬНИЙ НАБІР КЛАСИФІКАЦІЇ (не входить у навчання)")
    lines.append("=" * 78)
    lines.append("")
    for case in evaluation["cases"]:
        mark = "OK " if case["correct"] else "ERR"
        lines.append(
            f"  [{mark}] {case['expected']:<28} -> {case['predicted']:<28} "
            f"{case['confidence'] * 100:5.1f}%  | {case['message']}"
        )
    lines.append("")
    lines.append(
        f"  ТОЧНІСТЬ: {evaluation['correct']}/{evaluation['total']} "
        f"= {evaluation['accuracy'] * 100:.1f}%"
    )
    lines.append(
        f"  СЕРЕДНЯ ВПЕВНЕНІСТЬ: {evaluation['average_confidence'] * 100:.1f}%"
    )
    lines.append("")
    lines.append("=" * 78)
    lines.append("  ПІДСУМОК ДЕМОНСТРАЦІЇ")
    lines.append("=" * 78)
    lines.append(
        f"  Повідомлень у діалозі: {demo['demo_total']} · "
        f"збіг очікуваного наміру: {demo['demo_correct']}/{demo['demo_total']} "
        f"({demo['demo_accuracy'] * 100:.1f}%)"
    )
    lines.append(
        f"  Середня впевненість у діалозі: {demo['average_confidence'] * 100:.1f}%"
    )
    lines.append(
        "  Розподіл критичності: "
        + ", ".join(f"{level} — {count}" for level, count in demo["severity_counts"].items())
    )
    lines.append("  Покриття сутностей у діалозі:")
    for entity_type, label in ENTITY_LABELS.items():
        count = demo["entity_totals"].get(entity_type, 0)
        lines.append(f"    - {label:<14} {count}")
    lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------ API test
def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_request(
    base_url: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, str, bytes]:
    headers = {"Accept": "application/json"}
    data: bytes | None = None
    method = "GET"
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        method = "POST"
    elif raw_body is not None:
        data = raw_body
        headers["Content-Type"] = "application/json"
        method = "POST"

    request = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers.get("Content-Type", ""), response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Content-Type", ""), error.read()


def wait_for_server(base_url: str, process: subprocess.Popen[str], timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        try:
            status, _, _ = http_request(base_url, "/api/health", timeout=1.5)
            if status == 200:
                return True
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.25)
    return False


def run_api_test() -> tuple[bool, str]:
    port = find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    stdout = ""
    stderr = ""
    checks: list[tuple[str, bool, str]] = []
    process: subprocess.Popen[str] | None = None
    started_at = datetime.now().astimezone()
    stopped_code: int | str = "—"

    try:
        child_env = os.environ.copy()
        child_env["PYTHONIOENCODING"] = "utf-8"
        child_env["PYTHONUTF8"] = "1"
        process = subprocess.Popen(
            [
                sys.executable,
                str(APP_PATH),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env,
        )
        ready = wait_for_server(base_url, process)
        checks.append(("Запуск сервера та /api/health", ready, base_url if ready else "сервер не відповів"))
        if not ready:
            raise RuntimeError("Сервер не став доступним за відведений час")

        status, content_type, body = http_request(base_url, "/api/health")
        health = json.loads(body.decode("utf-8"))
        checks.append(
            (
                "GET /api/health -> 200, status=ok",
                status == 200 and health.get("status") == "ok",
                f"HTTP {status}; намірів={health.get('classifier', {}).get('intents')}; "
                f"прикладів={health.get('classifier', {}).get('examples')}",
            )
        )

        status, _, body = http_request(base_url, "/api/intents")
        catalog = json.loads(body.decode("utf-8"))
        checks.append(
            (
                "GET /api/intents -> 200, 9 намірів, 11 типів сутностей",
                status == 200
                and catalog.get("intent_count") == 9
                and len(catalog.get("entity_types", {})) == 11,
                f"HTTP {status}; намірів={catalog.get('intent_count')}; "
                f"сутностей={len(catalog.get('entity_types', {}))}",
            )
        )

        status, _, body = http_request(base_url, "/")
        page = body.decode("utf-8", errors="replace")
        checks.append(
            (
                "GET / -> 200, HTML-чат",
                status == 200 and "SOC AI Assistant" in page and "app.js" in page,
                f"HTTP {status}; розмір={len(body)} байт",
            )
        )

        first_message = (
            "Отримав підозрілий лист від bank-support@example.com із посиланням "
            "http://secure-login.example.com — просять ввести пароль."
        )
        status, _, body = http_request(
            base_url,
            "/api/chat",
            payload={"message": first_message, "session_id": "api-test-session"},
        )
        first = json.loads(body.decode("utf-8"))
        entities = first.get("entities", {})
        checks.append(
            (
                "POST /api/chat -> 200, intent=phishing_report, є URL/email",
                status == 200
                and first.get("intent") == "phishing_report"
                and bool(entities.get("url"))
                and bool(entities.get("email")),
                f"HTTP {status}; intent={first.get('intent')}; "
                f"confidence={first.get('confidence')}; "
                f"severity={first.get('severity', {}).get('level')}; "
                f"сутності={list(entities.keys())}",
            )
        )

        status, _, body = http_request(
            base_url,
            "/api/chat",
            payload={"message": "Що робити далі?", "session_id": "api-test-session"},
        )
        second = json.loads(body.decode("utf-8"))
        context_used = bool(second.get("context", {}).get("used"))
        checks.append(
            (
                "POST /api/chat (контекст) -> 200, «Що робити далі?» продовжує намір",
                status == 200
                and context_used
                and second.get("intent") == "phishing_report"
                and "1." in second.get("reply", ""),
                f"HTTP {status}; intent={second.get('intent')}; "
                f"context={second.get('context', {}).get('kind')}; "
                f"реплік у сесії={second.get('dialog', {}).get('turn')}",
            )
        )

        status, _, body = http_request(
            base_url,
            "/api/chat",
            payload={"message": "   ", "session_id": "api-test-session"},
        )
        empty_error = json.loads(body.decode("utf-8"))
        checks.append(
            (
                "POST /api/chat з порожнім message -> 400",
                status == 400 and "error" in empty_error,
                f"HTTP {status}; error={empty_error.get('error')}",
            )
        )

        status, _, body = http_request(base_url, "/api/chat", raw_body=b"{not valid json")
        invalid_error = json.loads(body.decode("utf-8"))
        checks.append(
            (
                "POST /api/chat з некоректним JSON -> 400",
                status == 400 and "error" in invalid_error,
                f"HTTP {status}; error={invalid_error.get('error')}",
            )
        )

        first_reply = first.get("reply", "")
        second_reply = second.get("reply", "")

    except Exception as error:  # noqa: BLE001 - тест має зафіксувати будь-яку помилку
        checks.append(("Виконання API-тесту", False, f"{type(error).__name__}: {error}"))
        first = {}
        second = {}
        first_reply = ""
        second_reply = ""
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate(timeout=5)
            stopped_code = process.returncode

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    all_ok = passed == total

    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("  ІНТЕГРАЦІЙНИЙ ТЕСТ REST API SOC-БОТА")
    lines.append(f"  Студент: {STUDENT}, група {GROUP}")
    lines.append(f"  Час: {started_at.isoformat(timespec='seconds')}")
    lines.append(f"  Сервер: {base_url}")
    lines.append(f"  Python: {sys.version.split()[0]} ({sys.executable})")
    lines.append("=" * 78)
    lines.append("")
    for name, ok, detail in checks:
        lines.append(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        lines.append(f"         {detail}")
    lines.append("")
    lines.append("-" * 78)
    lines.append("  ПРИКЛАД POST /api/chat")
    lines.append("-" * 78)
    lines.append("  Запит 1:")
    lines.append(wrap(first_message if "first_message" in locals() else "—", indent="    ", width=100))
    lines.append("  Відповідь 1:")
    if first:
        lines.append(f"    intent={first.get('intent')} ({first.get('intent_label')})")
        lines.append(f"    confidence={first.get('confidence')} "
                     f"({first.get('confidence_percent')}%)")
        lines.append(f"    severity={first.get('severity', {}).get('level')} "
                     f"({first.get('severity', {}).get('score')}/4)")
        lines.append(f"    entities={json.dumps(first.get('entities', {}), ensure_ascii=False)}")
        lines.append(wrap("reply: " + first_reply, indent="    ", width=100))
    else:
        lines.append("    —")
    lines.append("")
    lines.append("  Запит 2: Що робити далі? (та сама session_id)")
    lines.append("  Відповідь 2:")
    if second:
        lines.append(f"    intent={second.get('intent')}; "
                     f"context={second.get('context')}")
        lines.append(wrap("reply: " + second_reply, indent="    ", width=100))
    else:
        lines.append("    —")
    lines.append("")
    lines.append("-" * 78)
    lines.append(f"  ПІДСУМОК: {passed}/{total} перевірок пройдено — "
                 f"{'УСПІШНО' if all_ok else 'Є ПОМИЛКИ'}")
    lines.append(
        f"  Сервер зупинено після тесту (terminate), код: {stopped_code} "
        f"— примусова зупинка тестового процесу"
    )
    lines.append("-" * 78)
    lines.append("")
    lines.append("  ЛОГ СЕРВЕРА (останні рядки stderr):")
    for line in (stderr or "").strip().splitlines()[-12:]:
        lines.append("    " + line)
    lines.append("")
    lines.append("  STDOUT СЕРВЕРА:")
    for line in (stdout or "").strip().splitlines()[-8:]:
        lines.append("    " + line)
    lines.append("")
    return all_ok, "\n".join(lines)


# ---------------------------------------------------------------------- main
def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")

    print("SOC bot demo: initializing engine...")
    engine = SOCEngine(BASE_DIR)

    print("Running demo dialog (10 messages)...")
    demo = run_demo(engine)

    print("Running held-out classification evaluation (18 messages)...")
    evaluation = run_evaluation(engine)

    print("Running REST API integration test...")
    api_ok, api_report = run_api_test()

    transcript = {
        "meta": {
            "student": STUDENT,
            "group": GROUP,
            "discipline": DISCIPLINE,
            "work": WORK_TITLE,
            "generated_at": generated_at,
            "python": sys.version,
            "base_dir": str(BASE_DIR),
        },
        "configuration": {
            "intents": engine.classifier.describe(),
            "entity_types": ENTITY_LABELS,
            "memory_turns": 5,
            "severity_levels": LEVELS,
        },
        "dialog": demo["steps"],
        "demo_summary": {
            "total": demo["demo_total"],
            "expected_matches": demo["demo_correct"],
            "accuracy": demo["demo_accuracy"],
            "average_confidence": demo["average_confidence"],
            "severity_counts": demo["severity_counts"],
            "entity_totals": demo["entity_totals"],
        },
        "evaluation": evaluation,
        "api_test": {
            "passed": api_ok,
            "report_file": "results/api_test.txt",
        },
    }

    transcript_path = RESULTS_DIR / "demo_transcript.json"
    transcript_path.write_text(
        json.dumps(transcript, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    text_report = build_text_report(engine, demo, evaluation, generated_at)
    text_report += "\n" + "=" * 78 + "\n"
    text_report += f"  Детальний API-тест: results/api_test.txt\n"
    text_report += "=" * 78 + "\n"
    output_path = RESULTS_DIR / "demo_output.txt"
    output_path.write_text(text_report, encoding="utf-8")

    api_path = RESULTS_DIR / "api_test.txt"
    api_path.write_text(api_report, encoding="utf-8")

    print("")
    print(f"Demo: {demo['demo_correct']}/{demo['demo_total']} expected intents matched, "
          f"avg confidence {demo['average_confidence'] * 100:.1f}%")
    print(f"Evaluation: {evaluation['correct']}/{evaluation['total']} "
          f"({evaluation['accuracy'] * 100:.1f}%)")
    print(f"API test: {'PASS' if api_ok else 'FAIL'}")
    print(f"Saved: {transcript_path}")
    print(f"Saved: {output_path}")
    print(f"Saved: {api_path}")

    return 0 if api_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
