"""Rule-based виділення сутностей із тексту регулярними виразами.

Підтримується 11 типів:
ip_address, email, url, domain, hash, cve, port, hostname, protocol,
severity_market, time_market.
"""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urlsplit

ENTITY_TYPE_LABELS: dict[str, str] = {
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

ENTITY_TYPE_ORDER = list(ENTITY_TYPE_LABELS.keys())

IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+")
EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
CVE_RE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")
HASH_RE = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")

PROTOCOL_RE = re.compile(
    r"(?i)(?<![a-zа-яіїєґ0-9])(rdp|ssh|https?|vpn|smb|dns|ftp)(?![a-zа-яіїєґ0-9])"
)

PORT_PATTERNS = [
    re.compile(r"(?i)\b(?:tcp|udp)\s*/\s*(\d{1,5})\b"),
    re.compile(r"(?i)\b(\d{1,5})\s*/\s*(?:tcp|udp)\b"),
    re.compile(r"(?i)\bпорт\s*[:=№#]?\s*(\d{1,5})\b"),
    re.compile(r"(?i)\bport\s*[:=#]?\s*(\d{1,5})\b"),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:(\d{1,5})\b"),
    re.compile(r"(?i)\b[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}:(\d{1,5})\b"),
]

SEVERITY_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"(?i)\b(?:критичн\w*|critical)\b"), "критичний", 4),
    (re.compile(r"(?i)\b(?:екстрен\w*|аварійн\w*|максимальн\w*|emergency)\b"), "критичний", 4),
    (re.compile(r"(?i)\b(?:термінов\w*|негайн\w*|urgent)\b"), "критичний", 4),
    (re.compile(r"(?i)\b(?:висок\w*|high)\b"), "високий", 3),
    (re.compile(r"(?i)\b(?:серйозн\w*|підвищен\w*)\b"), "високий", 3),
    (re.compile(r"(?i)\b(?:середн\w*|medium|moderate)\b"), "середній", 2),
    (re.compile(r"(?i)\b(?:низьк\w*|low)\b"), "низький", 1),
    (re.compile(r"(?i)\b(?:незначн\w*|мінімальн\w*)\b"), "низький", 1),
]

TIME_PATTERNS = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
    re.compile(r"\b\d{1,2}[./]\d{1,2}[./]\d{2,4}\b"),
    re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?\b"),
    re.compile(r"(?i)\b(?:о|об)\s+\d{1,2}(?::\d{2})?\b"),
    re.compile(
        r"(?i)\b\d+\s*(?:хв|хвилин\w*|годин\w*|год|днів?|діб|доб\w*|тижн\w*|секунд\w*)\s*(?:тому|назад)\b"
    ),
    re.compile(
        r"(?i)\b(?:за|протягом|останні)\s+\d+\s*"
        r"(?:хв|хвилин\w*|годин\w*|год|днів?|діб|доб\w*|секунд\w*)\b"
    ),
]

TIME_KEYWORDS = re.compile(
    r"(?i)\b(?:сьогодні|вчора|позавчора|зараз|щойно|нещодавно|вночі|вранці|зранку|"
    r"вдень|ввечері|увечері|останнім\s+часом|цього\s+тижня|минулого\s+тижня|"
    r"на\s+вихідних|понеділок|вівторок|середу|середа|четвер|п'ятницю|п'ятниця|"
    r"суботу|субота|неділю|неділя|січня|лютого|березня|квітня|травня|червня|"
    r"липня|серпня|вересня|жовтня|листопада|грудня)\b"
)

PUBLIC_TLDS = (
    "com|net|org|ua|io|gov|edu|info|biz|dev|cloud|online|site|xyz|me|co|ai|app|"
    "tech|store|pro|top|live|shop|blog|name|mobi|us|uk|de|pl|eu"
)
INTERNAL_TLDS = "local|lan|corp|internal|home|test"
FQDN_RE = re.compile(
    rf"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{PUBLIC_TLDS}|{INTERNAL_TLDS})\b"
)
INTERNAL_HOST_RE = re.compile(
    rf"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{INTERNAL_TLDS})\b"
)
MACHINE_HOST_RE = re.compile(
    r"(?i)\b(?:srv|dc|pc|ws|wks|host|web|db|mail|vpn|fw|nas|app|sql|ad|proxy|jump|"
    r"backup|fileserver|print|win)[-_](?=[a-z0-9-]*\d)[a-z0-9-]{1,24}\b"
)
SHORT_HOST_RE = re.compile(r"(?i)(?<![a-z0-9-])(?:srv|pc|ws|dc)\d{2,}\b")

MULTI_LABEL_SUFFIXES = {
    "com.ua", "co.uk", "org.ua", "net.ua", "gov.ua", "edu.ua", "in.ua",
    "com.pl", "co.de", "com.de", "org.uk", "ac.uk",
}


def _add_entity(
    bucket: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    entity_type: str,
    value: str,
    start: int,
    end: int,
    *,
    subtype: str | None = None,
    source: str = "regex",
    extra: dict[str, Any] | None = None,
) -> None:
    cleaned = value.strip().strip(".,;:!?)]}\"'")
    if not cleaned:
        return
    key = (entity_type, cleaned.lower())
    if key in seen:
        return
    seen.add(key)
    entity: dict[str, Any] = {
        "type": entity_type,
        "label": ENTITY_TYPE_LABELS[entity_type],
        "value": cleaned,
        "start": start,
        "end": end,
        "subtype": subtype,
        "source": source,
    }
    if extra:
        entity.update(extra)
    bucket.append(entity)


def _masked_spans(text: str, spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _inside_spans(position: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= position < end for start, end in spans)


def _registrable_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return host.lower()
    suffix2 = ".".join(labels[-2:])
    if suffix2 in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix2


def _add_host_entity(
    bucket: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    host: str,
    start: int,
    end: int,
    *,
    source: str = "regex",
) -> None:
    normalized = host.lower().strip().strip(".")
    if not normalized or "." not in normalized:
        return
    tld = normalized.rsplit(".", 1)[-1]
    if tld in INTERNAL_TLDS.split("|"):
        _add_entity(bucket, seen, "hostname", normalized, start, end, source=source)
        return
    domain = _registrable_domain(normalized)
    domain_start = end - len(domain)
    _add_entity(bucket, seen, "domain", domain, domain_start, end, source=source)
    if normalized != domain:
        _add_entity(bucket, seen, "hostname", normalized, start, end, source=source)


def _url_host_entities(
    bucket: list[dict[str, Any]], seen: set[tuple[str, str]], url_value: str, start: int
) -> None:
    try:
        parsed = urlsplit(url_value if "://" in url_value else f"http://{url_value}")
        host = parsed.hostname or ""
    except ValueError:
        return
    if not host:
        return
    host_offset = url_value.lower().find(host.lower())
    if host_offset < 0:
        host_offset = 0
    host_start = start + host_offset
    host_end = host_start + len(host)
    if IP_RE.fullmatch(host):
        _add_entity(bucket, seen, "ip_address", host, host_start, host_end, source="url_parser")
    elif "." in host:
        _add_host_entity(bucket, seen, host, host_start, host_end, source="url_parser")
    if parsed.port:
        marker = f":{parsed.port}"
        port_offset = url_value.rfind(marker)
        if port_offset >= 0:
            _add_entity(
                bucket,
                seen,
                "port",
                str(parsed.port),
                start + port_offset + 1,
                start + port_offset + 1 + len(str(parsed.port)),
                source="url_parser",
            )
        else:
            _add_entity(
                bucket, seen, "port", str(parsed.port), start, start + len(url_value), source="url_parser"
            )


def extract_entities(text: str) -> list[dict[str, Any]]:
    """Витягує всі сутності з тексту, повертає відсортований список."""
    if not text or not text.strip():
        return []

    bucket: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    occupied: list[tuple[int, int]] = []

    # URL (найдовші збіги — першими, щоб не розривати посилання).
    for match in URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?)]}\"'")
        end = match.start() + len(value)
        _add_entity(bucket, seen, "url", value, match.start(), end)
        occupied.append((match.start(), end))
        _url_host_entities(bucket, seen, value, match.start())

    # Email (+ домен поштового сервера)
    for match in EMAIL_RE.finditer(text):
        value = match.group(0)
        _add_entity(bucket, seen, "email", value, match.start(), match.end())
        occupied.append((match.start(), match.end()))
        host = value.rsplit("@", 1)[-1].lower()
        if "." in host:
            domain = _registrable_domain(host)
            offset = value.lower().rfind(domain)
            if offset >= 0:
                _add_entity(
                    bucket,
                    seen,
                    "domain",
                    domain,
                    match.start() + offset,
                    match.start() + offset + len(domain),
                    source="email_parser",
                )

    # IP-адреси
    for match in IP_RE.finditer(text):
        value = match.group(0)
        octets = value.split(".")
        if len(octets) == 4 and all(octet.isdigit() and 0 <= int(octet) <= 255 for octet in octets):
            _add_entity(bucket, seen, "ip_address", value, match.start(), match.end())
            occupied.append((match.start(), match.end()))

    # CVE
    for match in CVE_RE.finditer(text):
        _add_entity(bucket, seen, "cve", match.group(0).upper(), match.start(), match.end())
        occupied.append((match.start(), match.end()))

    # Хеші: тип визначається довжиною.
    for match in HASH_RE.finditer(text):
        value = match.group(0)
        subtype = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value), "unknown")
        _add_entity(
            bucket, seen, "hash", value, match.start(), match.end(), subtype=subtype
        )
        occupied.append((match.start(), match.end()))

    # Порты
    port_positions: set[int] = set()
    for pattern in PORT_PATTERNS:
        for match in pattern.finditer(text):
            port = int(match.group(1))
            if 1 <= port <= 65535 and match.start(1) not in port_positions:
                port_positions.add(match.start(1))
                _add_entity(
                    bucket, seen, "port", str(port), match.start(1), match.end(1), source="regex"
                )

    # Протоколи
    for match in PROTOCOL_RE.finditer(text):
        _add_entity(
            bucket, seen, "protocol", match.group(1).upper(), match.start(), match.end()
        )

    # Слова критичності
    for pattern, level, _score in SEVERITY_PATTERNS:
        for match in pattern.finditer(text):
            _add_entity(
                bucket,
                seen,
                "severity_market",
                match.group(0),
                match.start(),
                match.end(),
                extra={"level": level},
            )

    # Часові маркери: спершу збираємо всі збіги, потім лишаємо найдовші,
    # щоб «о 03:15» не дублювалося з «03:15».
    time_candidates: list[tuple[int, int, str]] = []
    for pattern in TIME_PATTERNS:
        for match in pattern.finditer(text):
            time_candidates.append((match.start(), match.end(), match.group(0)))
    for match in TIME_KEYWORDS.finditer(text):
        time_candidates.append((match.start(), match.end(), match.group(0)))
    time_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))

    selected_times: list[tuple[int, int]] = []
    for start, end, value in time_candidates:
        if any(start >= chosen_start and end <= chosen_end for chosen_start, chosen_end in selected_times):
            continue
        selected_times.append((start, end))
        _add_entity(bucket, seen, "time_market", value, start, end)

    # Домени та хости (не всередині URL/email/IP/хешів)
    masked = _masked_spans(text, occupied)
    fqdn_spans: list[tuple[int, int]] = []
    for match in FQDN_RE.finditer(text):
        if _inside_spans(match.start(), masked):
            continue
        _add_host_entity(
            bucket, seen, match.group(0), match.start(), match.end(), source="regex"
        )
        fqdn_spans.append((match.start(), match.end()))
    host_mask = _masked_spans(text, [*masked, *fqdn_spans])
    for pattern in (INTERNAL_HOST_RE, MACHINE_HOST_RE, SHORT_HOST_RE):
        for match in pattern.finditer(text):
            if _inside_spans(match.start(), host_mask):
                continue
            _add_entity(
                bucket, seen, "hostname", match.group(0), match.start(), match.end()
            )

    bucket.sort(key=lambda item: (item["start"], ENTITY_TYPE_ORDER.index(item["type"])))
    return bucket


def summarize_entities(entities: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Групує значення сутностей за типом (без дублікатів)."""
    summary: dict[str, list[str]] = {}
    for entity in entities:
        values = summary.setdefault(entity["type"], [])
        if entity["value"] not in values:
            values.append(entity["value"])
    return summary


def format_entities_short(entities: list[dict[str, Any]], limit: int = 6) -> str:
    """Компактний рядок для відповіді бота, наприклад: IP: 1.2.3.4; URL: ..."""
    if not entities:
        return "не виявлено"
    parts: list[str] = []
    for entity in entities[:limit]:
        label = ENTITY_TYPE_LABELS.get(entity["type"], entity["type"])
        parts.append(f"{label}: {entity['value']}")
    if len(entities) > limit:
        parts.append(f"ще {len(entities) - limit}")
    return "; ".join(parts)


def entity_stats(entities: list[dict[str, Any]]) -> dict[str, int]:
    stats: dict[str, int] = {entity_type: 0 for entity_type in ENTITY_TYPE_ORDER}
    for entity in entities:
        if entity["type"] in stats:
            stats[entity["type"]] += 1
    return stats
