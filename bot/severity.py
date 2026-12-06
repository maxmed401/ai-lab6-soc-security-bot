"""Обчислення рівня критичності інциденту.

Рівень залежить від:
* базового рівня наміру (з knowledge_base.json);
* наявних сутностей (хеш, CVE, чутливий порт, зовнішня IP-адреса);
* слів критичності в тексті;
* контексту попереднього кроку діалогу.
"""

from __future__ import annotations

import re
from typing import Any

from .entities import summarize_entities

LEVELS = ["низький", "середній", "високий", "критичний"]
LEVEL_SCORES = {level: index + 1 for index, level in enumerate(LEVELS)}

SENSITIVE_PORTS = {
    21, 22, 23, 25, 53, 135, 139, 389, 445, 993, 995, 1433, 1521,
    2049, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9200, 27017,
}
EXTERNAL_IP_INTENTS = {
    "account_compromise",
    "bruteforce_detected",
    "suspicious_network_activity",
    "malware_suspicion",
}
MASS_IMPACT_RE = re.compile(
    r"(?i)\b(?:масов\w*|сотні|тисячі|багато|усі|кілька\s+(?:комп|сервер|хост)\w*|"
    r"шифруван\w*|ransomware|викуп\w*|уражен\w*)\b"
)
CRITICAL_CONTEXT_RE = re.compile(
    r"(?i)\b(?:витік|викрад\w*|ексфільтрац\w*|персональн\w*|конфіденційн\w*|"
    r"номери\s+карток|паспорт\w*|адмін\w*|домен-контролер\w*|база\s+даних)\b"
)


def _is_external_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    a, b, _, _ = (int(part) for part in parts)
    if a in {0, 10, 127}:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


def compute_severity(
    *,
    base_level: str,
    intent: str,
    intent_label: str,
    entities: list[dict[str, Any]],
    text: str,
    prior_level: str | None = None,
) -> dict[str, Any]:
    """Повертає рівень, числову оцінку та перелік причин."""
    base_level = base_level if base_level in LEVEL_SCORES else "середній"
    score = LEVEL_SCORES[base_level]
    reasons = [f"Базовий рівень для наміру «{intent_label}» — {base_level}"]

    summary = summarize_entities(entities)
    boost = 0

    if summary.get("hash"):
        boost += 1
        reasons.append("Виявлено хеш файлу — додатковий індикатор шкідливого ПЗ (+1)")
    if summary.get("cve"):
        boost += 1
        reasons.append("Виявлено ідентифікатор CVE — відома вразливість (+1)")

    sensitive = [port for port in summary.get("port", []) if port.isdigit() and int(port) in SENSITIVE_PORTS]
    if sensitive:
        boost += 1
        reasons.append(f"Задіяно чутливий порт {', '.join(sensitive)} (+1)")

    external_ips = [ip for ip in summary.get("ip_address", []) if _is_external_ip(ip)]
    if external_ips and intent in EXTERNAL_IP_INTENTS:
        boost += 1
        reasons.append(f"Зовнішня IP-адреса {external_ips[0]} (+1)")

    if MASS_IMPACT_RE.search(text):
        boost += 1
        reasons.append("Ознаки масового впливу або шифрування (+1)")

    if boost:
        applied = min(boost, 2)
        score += applied
        if boost > applied:
            reasons.append(f"Застосовано обмеження на сумарний приріст (+{applied} з {boost})")

    explicit_levels = [
        entity.get("level") for entity in entities if entity["type"] == "severity_market"
    ]
    if explicit_levels:
        explicit_scores = [LEVEL_SCORES.get(level, 0) for level in explicit_levels]
        strongest = max(explicit_scores)
        if strongest >= 3:
            before = score
            score = max(score, strongest)
            if score > before:
                reasons.append(
                    f"У тексті або контексті явно вказана критичність — не нижче «{LEVELS[strongest - 1]}»"
                )
            else:
                reasons.append(
                    f"Явно вказана критичність «{LEVELS[strongest - 1]}» підтверджує оцінку"
                )
        elif strongest == 2 and score < 2:
            score = 2
            reasons.append("У тексті вказано середню критичність — рівень піднято до «середній»")
        elif strongest == 1:
            reasons.append("У тексті вказано низьку критичність — базовий рівень збережено")

    if CRITICAL_CONTEXT_RE.search(text) and base_level != "критичний":
        if score < 4:
            score += 1
            reasons.append("Контекст містить чутливі дані або адміністративні системи (+1)")

    if prior_level and prior_level in LEVEL_SCORES:
        prior_score = LEVEL_SCORES[prior_level]
        if prior_score > score:
            score = prior_score
            reasons.append(
                f"Успадковано критичність попереднього кроку діалогу — «{prior_level}»"
            )

    score = max(1, min(4, score))
    level = LEVELS[score - 1]

    return {
        "level": level,
        "score": score,
        "base_level": base_level,
        "reasons": reasons,
    }
