"""Діалоговий рушій SOC-бота.

Поєднує:
* ML-класифікацію намірів (TF-IDF + cosine);
* rule-based виділення сутностей;
* оцінювання критичності;
* базу знань;
* короткострокову пам'ять діалогу.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .classifier import IntentClassifier
from .entities import (
    ENTITY_TYPE_LABELS,
    entity_stats,
    extract_entities,
    format_entities_short,
    summarize_entities,
)
from .knowledge import KnowledgeBase
from .memory import DialogMemory
from .severity import compute_severity

PRIORITY_BY_LEVEL = {
    "критичний": "P1",
    "високий": "P2",
    "середній": "P3",
    "низький": "P4",
}


class SOCEngine:
    """Ядро бота, незалежне від HTTP-сервера."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parent.parent
        self.data_dir = self.base_dir / "data"
        self.classifier = IntentClassifier(self.data_dir / "intents.json")
        self.knowledge = KnowledgeBase(self.data_dir / "knowledge_base.json")

        missing = set(self.classifier.examples) - set(self.knowledge.intents)
        if missing:
            raise ValueError(f"У базі знань відсутні наміри: {sorted(missing)}")

        self.memory = DialogMemory(max_turns=5)
        self._default_memory = self.memory
        self._counter_lock = threading.Lock()
        self._ticket_counter = 0
        self._request_count = 0
        self.started_at = datetime.now(timezone.utc)

    # ------------------------------------------------------------------ chat
    def chat(
        self, message: str, memory: DialogMemory | None = None
    ) -> dict[str, Any]:
        """Обробляє одне повідомлення та повертає структурований результат."""
        started = time.perf_counter()
        if not isinstance(message, str):
            raise TypeError("Повідомлення має бути рядком")
        text = message.strip()
        if not text:
            raise ValueError("Порожнє повідомлення")
        if len(text) > 2000:
            raise ValueError("Повідомлення задовге (максимум 2000 символів)")

        session_memory = memory if memory is not None else self._default_memory
        previous = session_memory.last_turn()
        followup_kind = (
            session_memory.followup_kind(text) if previous is not None else None
        )
        new_entities = extract_entities(text)
        context_used = False
        context_kind: str | None = None
        prior_level: str | None = None
        summary_source = text
        classification_info: dict[str, Any] = {}
        scores: dict[str, float] = {}

        if followup_kind and previous is not None:
            # Коротке уточнення: зберігаємо попередній намір і сутності.
            context_used = True
            context_kind = followup_kind
            intent = previous["intent"]
            label = self.knowledge.label(intent)
            confidence = previous["confidence"]
            entities = session_memory.merge_entities(previous["entities"], new_entities)
            prior_level = previous["severity"].get("level")
            top_intents = previous.get("top_intents") or [
                {
                    "intent": intent,
                    "label": label,
                    "confidence": confidence,
                    "similarity": round(confidence, 4),
                }
            ]
            classification_info = {
                "matched_example": previous.get("matched_example", ""),
                "matched_similarity": 0.0,
                "fallback": False,
                "note": f"Використано контекст діалогу ({followup_kind}).",
            }
        else:
            classification = self.classifier.classify(text)
            intent = classification["intent"]
            label = classification["label"]
            confidence = classification["confidence"]
            top_intents = classification["top_intents"]
            scores = classification["scores"]
            classification_info = {
                "matched_example": classification["matched_example"],
                "matched_similarity": classification["matched_similarity"],
                "fallback": classification["fallback"],
                "note": classification["note"],
            }

            # «Створи тікет для цієї події» — окремий намір, але сутності та
            # критичність попереднього інциденту слід перенести в тікет.
            incident_turn = session_memory.last_incident_turn()
            if (
                intent == "create_incident_ticket"
                and incident_turn is not None
                and previous is not None
                and previous["intent"] not in {"create_incident_ticket", "greeting", "unknown"}
            ):
                context_used = True
                context_kind = "ticket_link"
                entities = session_memory.merge_entities(incident_turn["entities"], new_entities)
                prior_level = incident_turn["severity"].get("level")
                summary_source = incident_turn["user_text"]
            else:
                entities = new_entities

        severity = compute_severity(
            base_level=self.knowledge.base_severity(intent),
            intent=intent,
            intent_label=label,
            entities=entities,
            text=summary_source if context_kind == "ticket_link" else text,
            prior_level=prior_level,
        )

        if followup_kind and previous is not None:
            reply = self._context_reply(
                kind=followup_kind,
                intent=intent,
                label=label,
                confidence=confidence,
                entities=entities,
                severity=severity,
                previous=previous,
            )
        else:
            reply = self._base_reply(intent, label, entities, severity)

        ticket = None
        if intent == "create_incident_ticket":
            ticket = self._create_ticket(
                summary_source=summary_source,
                intent=intent,
                label=label,
                entities=entities,
                severity=severity,
                context_used=context_used,
            )
            reply = (
                f"{reply.rstrip()} Тікет {ticket['id']} створено, "
                f"пріоритет {ticket['priority']}, статус — відкритий."
            )

        recommendations = self.knowledge.recommendations(intent)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

        with self._counter_lock:
            self._request_count += 1
            request_number = self._request_count

        result: dict[str, Any] = {
            "reply": reply,
            "intent": intent,
            "intent_label": label,
            "confidence": round(float(confidence), 4),
            "confidence_percent": round(float(confidence) * 100, 1),
            "top_intents": top_intents,
            "scores": scores,
            "entities": summarize_entities(entities),
            "entities_list": entities,
            "entity_stats": entity_stats(entities),
            "entity_types": ENTITY_TYPE_LABELS,
            "severity": severity,
            "recommendations": recommendations,
            "explanation": self.knowledge.explanation(intent),
            "context": {
                "used": context_used,
                "kind": context_kind,
                "previous_intent": previous["intent"] if context_used and previous else None,
                "previous_intent_label": self.knowledge.label(previous["intent"])
                if context_used and previous
                else None,
                "turn": session_memory.total_turns + 1,
                "history_size": session_memory.turn_count,
            },
            "classification": classification_info,
            "ticket": ticket,
            "dialog": {
                "turn": session_memory.total_turns + 1,
                "history_size": session_memory.turn_count,
                "max_history": session_memory.max_turns,
            },
            "request_number": request_number,
            "elapsed_ms": elapsed_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

        session_memory.add_turn(
            user_text=text,
            intent=intent,
            intent_label=label,
            confidence=confidence,
            entities=entities,
            severity=severity,
            reply=reply,
            context_used=context_used,
            top_intents=top_intents,
            matched_example=classification_info.get("matched_example", ""),
        )
        return result

    # -------------------------------------------------------------- replies
    def _base_reply(
        self,
        intent: str,
        label: str,
        entities: list[dict[str, Any]],
        severity: dict[str, Any],
    ) -> str:
        parts = [self.knowledge.response(intent).strip()]
        indicators = [entity for entity in entities if entity["type"] != "severity_market"]
        if indicators:
            parts.append(f"Індикатори: {format_entities_short(indicators, 5)}.")
        if intent not in {"greeting", "unknown"}:
            parts.append(f"Критичність: {severity['level']}.")
            recommendations = self.knowledge.recommendations(intent)
            if recommendations:
                parts.append(f"Першочергово: {recommendations[0].rstrip('.')}.")
        return " ".join(part for part in parts if part)

    def _context_reply(
        self,
        *,
        kind: str,
        intent: str,
        label: str,
        confidence: float,
        entities: list[dict[str, Any]],
        severity: dict[str, Any],
        previous: dict[str, Any],
    ) -> str:
        recommendations = self.knowledge.recommendations(intent)
        explanation = self.knowledge.explanation(intent)
        percent = f"{confidence * 100:.0f}%"

        if intent == "unknown":
            return (
                "Попереднє повідомлення не дало змоги визначити намір. "
                "Опишіть подію конкретніше або додайте індикатори: IP, домен, URL, "
                "хеш, CVE чи порт."
            )

        if kind == "confirm":
            first_step = recommendations[0].rstrip(".") if recommendations else "уточніть деталі події"
            return (
                f"Так, висновок «{label}» підтверджую. {explanation} "
                f"Впевненість класифікатора — {percent}, критичність — {severity['level']}. "
                f"Наступний крок: {first_step}."
            )

        if kind == "next_steps":
            numbered = "\n".join(
                f"{index}. {item}" for index, item in enumerate(recommendations, start=1)
            )
            return (
                f"Для наміру «{label}» рекомендую такий план дій:\n{numbered}\n"
                f"Поточний рівень критичності — {severity['level']}."
            )

        if kind == "explain":
            matched = previous.get("matched_example") or ""
            indicators = [entity for entity in entities if entity["type"] != "severity_market"]
            indicator_text = (
                f"Виявлені індикатори: {format_entities_short(indicators, 5)}."
                if indicators
                else "Індикаторів у тексті не виявлено."
            )
            basis = (
                f"Найближчий навчальний приклад: «{matched}». "
                if matched
                else ""
            )
            return (
                f"Висновок «{label}» зроблено за TF-IDF-подібністю до прикладів датасету. "
                f"{basis}{explanation} {indicator_text} "
                f"Критичність — {severity['level']}: {severity['reasons'][-1]}."
            )

        if kind == "thanks":
            tail = (
                "Подія має високий рівень критичності — не забудьте зафіксувати інцидент."
                if severity["score"] >= 3
                else "Якщо потрібно, можу створити інцидент-тікет."
            )
            return f"Будь ласка! {tail}"

        # more
        first_steps = " ".join(f"{index}) {item}" for index, item in enumerate(recommendations[:3], start=1))
        return f"Деталізація для «{label}»: {explanation} Ключові кроки: {first_steps}"

    # --------------------------------------------------------------- tickets
    def _create_ticket(
        self,
        *,
        summary_source: str,
        intent: str,
        label: str,
        entities: list[dict[str, Any]],
        severity: dict[str, Any],
        context_used: bool,
    ) -> dict[str, Any]:
        with self._counter_lock:
            self._ticket_counter += 1
            number = self._ticket_counter
        now = datetime.now(timezone.utc)
        ticket_id = f"INC-{now.strftime('%Y%m%d')}-{number:04d}"
        summary = " ".join(summary_source.split())
        if len(summary) > 240:
            summary = summary[:237] + "..."
        return {
            "id": ticket_id,
            "created_at": now.isoformat(timespec="seconds"),
            "title": f"{label}: {summary[:80]}",
            "summary": summary,
            "intent": intent,
            "severity": severity["level"],
            "priority": PRIORITY_BY_LEVEL.get(severity["level"], "P3"),
            "status": "open",
            "entities": summarize_entities(entities),
            "context_linked": context_used,
        }

    # ------------------------------------------------------------------ misc
    def reset(self, memory: DialogMemory | None = None) -> None:
        (memory or self._default_memory).clear()

    def health(self) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        return {
            "status": "ok",
            "service": "SOC AI Bot",
            "version": "1.0.0",
            "uptime_seconds": round((now - self.started_at).total_seconds(), 1),
            "requests": self._request_count,
            "tickets_created": self._ticket_counter,
            "classifier": {
                "algorithm": "TF-IDF + cosine similarity",
                "intents": len(self.classifier.examples),
                "examples": sum(len(items) for items in self.classifier.examples.values()),
                "vocabulary": self.classifier.vocabulary_size,
            },
            "timestamp": now.isoformat(timespec="seconds"),
        }

    def intents_catalog(self) -> dict[str, Any]:
        catalog = []
        for intent, examples in self.classifier.examples.items():
            body = self.knowledge.get(intent)
            catalog.append(
                {
                    "intent": intent,
                    "label": body["label"],
                    "base_severity": body["base_severity"],
                    "description": body["explanation"],
                    "recommendations": body["recommendations"],
                    "examples_count": len(examples),
                    "sample_examples": examples[:3],
                }
            )
        return {
            "version": "1.0",
            "language": "uk",
            "intent_count": len(catalog),
            "entity_types": ENTITY_TYPE_LABELS,
            "intents": catalog,
            "classifier": self.classifier.describe(),
        }
