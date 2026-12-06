"""Короткострокова пам'ять діалогу (DialogMemory).

Зберігає останні 5 реплік користувача разом із результатом аналізу та
розпізнає короткі уточнення («так», «це точно?», «що робити далі»), щоб
бот міг відповідати з урахуванням контексту.
"""

from __future__ import annotations

import copy
import re
import threading
from datetime import datetime, timezone
from typing import Any

CONFIRM_RE = re.compile(
    r"^(?:так|ага|ок|окей|добре|зрозуміло|точно|це точно|правда|впевнений|впевнена|"
    r"серйозно|дійсно|yes|ok)[\s.!?]*$",
    re.IGNORECASE,
)
NEXT_STEPS_RE = re.compile(
    r"(?:що|які)\s+(?:мені\s+)?(?:робити|діяти|дії|кроки|далі|рекомендації)|"
    r"що\s+далі|наступні\s+кроки|план\s+дій|як\s+(?:діяти|реагувати)|"
    r"куди\s+звертатися|що\s+робити\s+далі",
    re.IGNORECASE,
)
EXPLAIN_RE = re.compile(
    r"^(?:чому|навіщо|поясни|поясніть|детальніше|розкажи\s+детальніше|"
    r"як\s+ти\s+(?:це\s+)?визначив|звідки|що\s+це\s+означає)[\s.!?]*$|"
    r"чому\s+ти\s+так\s+вирішив|поясни\s+детальніше",
    re.IGNORECASE,
)
THANKS_RE = re.compile(
    r"^(?:дякую|спасибі|thanks|thank\s+you|вдячний|вдячна)[\s.!?]*$",
    re.IGNORECASE,
)
MORE_RE = re.compile(
    r"^(?:дай\s+більше|більше\s+деталей|розшир|продовж|і\s+що|а\s+далі)[\s.!?]*$",
    re.IGNORECASE,
)


class DialogMemory:
    """Пам'ять на 5 останніх звернень; потокобезпечна."""

    def __init__(self, max_turns: int = 5) -> None:
        self.max_turns = max_turns
        self._turns: list[dict[str, Any]] = []
        self._total_turns = 0
        self._lock = threading.RLock()

    # ---------------------------------------------------------------- writes
    def add_turn(
        self,
        *,
        user_text: str,
        intent: str,
        intent_label: str,
        confidence: float,
        entities: list[dict[str, Any]],
        severity: dict[str, Any],
        reply: str,
        context_used: bool = False,
        top_intents: list[dict[str, Any]] | None = None,
        matched_example: str = "",
    ) -> dict[str, Any]:
        turn = {
            "user_text": user_text,
            "intent": intent,
            "intent_label": intent_label,
            "confidence": round(float(confidence), 4),
            "top_intents": copy.deepcopy(top_intents or []),
            "matched_example": matched_example,
            "entities": copy.deepcopy(entities),
            "severity": copy.deepcopy(severity),
            "reply": reply,
            "context_used": bool(context_used),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        with self._lock:
            self._turns.append(turn)
            self._total_turns += 1
            if len(self._turns) > self.max_turns:
                self._turns = self._turns[-self.max_turns :]
        return copy.deepcopy(turn)

    def clear(self) -> None:
        with self._lock:
            self._turns.clear()
            self._total_turns = 0

    # ---------------------------------------------------------------- reads
    @property
    def turn_count(self) -> int:
        """Скільки реплік зараз у пам'яті (не більше max_turns)."""
        with self._lock:
            return len(self._turns)

    @property
    def total_turns(self) -> int:
        """Загальна кількість реплік у діалозі з моменту створення сесії."""
        with self._lock:
            return self._total_turns

    def has_context(self) -> bool:
        return self.turn_count > 0

    def last_turn(self) -> dict[str, Any] | None:
        with self._lock:
            return copy.deepcopy(self._turns[-1]) if self._turns else None

    def last_incident_turn(self) -> dict[str, Any] | None:
        """Останній змістовний хід (не привітання, не unknown і не уточнення)."""
        with self._lock:
            for turn in reversed(self._turns):
                if turn["intent"] not in {"greeting", "unknown", "create_incident_ticket"} and not turn.get(
                    "context_used"
                ):
                    return copy.deepcopy(turn)
        return None

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._turns)

    # ------------------------------------------------------------ follow-ups
    @staticmethod
    def followup_kind(text: str) -> str | None:
        """Визначає тип короткого уточнення або None."""
        normalized = (text or "").strip()
        if not normalized:
            return None
        if CONFIRM_RE.match(normalized):
            return "confirm"
        if THANKS_RE.match(normalized):
            return "thanks"
        if NEXT_STEPS_RE.search(normalized):
            return "next_steps"
        if EXPLAIN_RE.search(normalized):
            return "explain"
        if MORE_RE.match(normalized):
            return "more"
        return None

    def is_followup(self, text: str) -> bool:
        return self.has_context() and self.followup_kind(text) is not None

    # --------------------------------------------------------------- helpers
    @staticmethod
    def merge_entities(
        previous: list[dict[str, Any]], current: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        merged: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for entity in list(previous) + list(current):
            key = (entity["type"], str(entity["value"]).lower())
            if key in seen:
                continue
            seen.add(key)
            merged.append(copy.deepcopy(entity))
        merged.sort(key=lambda item: (item.get("start", 0), item["type"]))
        return merged

    def context_summary(self) -> dict[str, Any]:
        last = self.last_turn()
        if last is None:
            return {"has_context": False, "turns": 0}
        return {
            "has_context": True,
            "turns": self.turn_count,
            "last_intent": last["intent"],
            "last_intent_label": last["intent_label"],
            "last_severity": last["severity"].get("level"),
            "last_timestamp": last["timestamp"],
        }
