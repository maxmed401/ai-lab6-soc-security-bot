"""База знань SOC-бота: відповіді, рекомендації та базовий рівень критичності."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .severity import LEVEL_SCORES


class KnowledgeBase:
    """Завантажує knowledge_base.json і надає доступ до шаблонів відповідей."""

    REQUIRED_FIELDS = ("label", "base_severity", "response", "recommendations", "explanation")

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        self.version: str = payload.get("version", "1.0")
        self.language: str = payload.get("language", "uk")
        self.intents: dict[str, dict[str, Any]] = payload.get("intents", {})
        if not self.intents:
            raise ValueError("База знань порожня")
        self._validate()

    def _validate(self) -> None:
        for intent, body in self.intents.items():
            missing = [field for field in self.REQUIRED_FIELDS if field not in body]
            if missing:
                raise ValueError(f"У базі знань для '{intent}' відсутні поля: {missing}")
            if body["base_severity"] not in LEVEL_SCORES:
                raise ValueError(f"Невідомий рівень критичності для '{intent}': {body['base_severity']}")
            if not isinstance(body["recommendations"], list) or not body["recommendations"]:
                raise ValueError(f"Для '{intent}' немає рекомендацій")

    def get(self, intent: str) -> dict[str, Any]:
        return self.intents.get(intent, self.intents["unknown"])

    def label(self, intent: str) -> str:
        return self.get(intent)["label"]

    def base_severity(self, intent: str) -> str:
        return self.get(intent)["base_severity"]

    def recommendations(self, intent: str) -> list[str]:
        return list(self.get(intent)["recommendations"])

    def response(self, intent: str) -> str:
        return self.get(intent)["response"]

    def explanation(self, intent: str) -> str:
        return self.get(intent)["explanation"]

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "intent": intent,
                "label": body["label"],
                "base_severity": body["base_severity"],
                "recommendations": len(body["recommendations"]),
            }
            for intent, body in self.intents.items()
        ]
