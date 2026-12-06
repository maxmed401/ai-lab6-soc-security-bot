"""Класифікатор намірів на основі TF-IDF та косинусної подібності.

Реалізація без зовнішніх залежностей:
1. Токенізація: нижній регістр, слова + біграми (для кращого врахування фраз).
2. IDF обчислюється по навчальному датасету (15 прикладів на кожен намір).
3. Кожен приклад і запит подаються як розріджений TF-IDF вектор.
4. Подібність наміру = максимум косинусної подібності з його прикладами.
5. Впевненість = суміш softmax-розподілу та абсолютної подібності.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

TOKEN_RE = re.compile(r"[a-zа-яіїєґ0-9]+(?:['’\-][a-zа-яіїєґ0-9]+)*", re.IGNORECASE)

# Мінімальна абсолютна подібність, нижче якої намір вважається ненадійним.
UNKNOWN_THRESHOLD = 0.12
# Температура softmax: менше значення — різкіший розподіл впевненості.
SOFTMAX_TEMPERATURE = 0.10


def tokenize(text: str) -> list[str]:
    """Токенізація українського/англійського тексту з збереженням дефісів."""
    normalized = (
        text.lower()
        .replace("’", "'")
        .replace("`", "'")
        .replace("ʼ", "'")
    )
    return TOKEN_RE.findall(normalized)


def extract_features(text: str) -> list[str]:
    """Слова та біграми; префікси w:/b: не дають змішати типи ознак."""
    tokens = tokenize(text)
    features = [f"w:{token}" for token in tokens]
    features.extend(f"b:{left}_{right}" for left, right in zip(tokens, tokens[1:]))
    return features


def _l2_normalize(vector: dict[str, float]) -> dict[str, float]:
    norm = math.sqrt(sum(value * value for value in vector.values()))
    if norm == 0.0:
        return {}
    return {term: value / norm for term, value in vector.items()}


def _cosine(left: dict[str, float], right: dict[str, float]) -> float:
    """Косинус двох L2-нормованих розріджених векторів."""
    if len(left) > len(right):
        left, right = right, left
    return sum(value * right.get(term, 0.0) for term, value in left.items())


def _softmax(scores: dict[str, float], temperature: float = SOFTMAX_TEMPERATURE) -> dict[str, float]:
    if not scores:
        return {}
    top = max(scores.values())
    exponents = {key: math.exp((value - top) / temperature) for key, value in scores.items()}
    total = sum(exponents.values())
    return {key: value / total for key, value in exponents.items()}


class IntentClassifier:
    """Мультикласовий класифікатор намірів на TF-IDF + cosine."""

    def __init__(self, intents_path: str | Path) -> None:
        self.intents_path = Path(intents_path)
        payload = json.loads(self.intents_path.read_text(encoding="utf-8"))
        self.version: str = payload.get("version", "1.0")
        self.language: str = payload.get("language", "uk")

        self.labels: dict[str, str] = {}
        self.examples: dict[str, list[str]] = {}
        for intent, body in payload["intents"].items():
            self.labels[intent] = body.get("label", intent)
            examples = [str(item).strip() for item in body.get("examples", []) if str(item).strip()]
            if not examples:
                raise ValueError(f"Намір '{intent}' не має навчальних прикладів")
            self.examples[intent] = examples

        self._build_index()

    # ------------------------------------------------------------------ index
    def _build_index(self) -> None:
        self.documents: list[tuple[str, str, dict[str, float]]] = []
        raw_features: list[list[str]] = []

        for intent, examples in self.examples.items():
            for example in examples:
                features = extract_features(example)
                if not features:
                    continue
                raw_features.append(features)
                self.documents.append((intent, example, {}))  # вектор заповнимо нижче

        if not self.documents:
            raise ValueError("Порожній навчальний датасет")

        document_frequency: Counter[str] = Counter()
        for features in raw_features:
            document_frequency.update(set(features))

        total_documents = len(raw_features)
        self.idf: dict[str, float] = {
            term: math.log((1 + total_documents) / (1 + frequency)) + 1.0
            for term, frequency in document_frequency.items()
        }
        self.vocabulary_size = len(self.idf)

        enriched: list[tuple[str, str, dict[str, float]]] = []
        for (intent, example, _), features in zip(self.documents, raw_features):
            enriched.append((intent, example, self._vectorize(features)))
        self.documents = enriched

        # Групуємо вектори за намірами для швидкого максимуму.
        self.vectors_by_intent: dict[str, list[tuple[str, dict[str, float]]]] = {
            intent: [] for intent in self.examples
        }
        for intent, example, vector in self.documents:
            self.vectors_by_intent[intent].append((example, vector))

    def _vectorize(self, features: list[str]) -> dict[str, float]:
        """Sublinear TF * IDF з L2-нормалізацією; невідомі терміни ігноруються."""
        counts = Counter(features)
        vector: dict[str, float] = {}
        for term, count in counts.items():
            idf = self.idf.get(term)
            if idf is not None:
                vector[term] = (1.0 + math.log(count)) * idf
        return _l2_normalize(vector)

    # -------------------------------------------------------------- classify
    def classify(self, text: str) -> dict[str, Any]:
        """Повертає intent, confidence (0..1), top-3 та пояснювальні дані."""
        cleaned = (text or "").strip()
        if not cleaned:
            return self._empty_result()

        query_vector = self._vectorize(extract_features(cleaned))
        if not query_vector:
            return self._unknown_result("У запиті немає відомих класифікатору слів.")

        similarities: dict[str, float] = {}
        best_example: dict[str, tuple[str, float]] = {}
        for intent, vectors in self.vectors_by_intent.items():
            best_score = 0.0
            best_text = ""
            for example, vector in vectors:
                score = _cosine(query_vector, vector)
                if score > best_score:
                    best_score = score
                    best_text = example
            similarities[intent] = best_score
            best_example[intent] = (best_text, best_score)

        probabilities = _softmax(similarities)
        ranked = sorted(similarities.items(), key=lambda item: item[1], reverse=True)
        best_intent, best_score = ranked[0]

        def confidence_for(intent: str, similarity: float) -> float:
            probability = probabilities.get(intent, 0.0)
            return min(0.99, max(0.0, 0.55 * probability + 0.45 * similarity))

        # Якщо жоден намір не має достатньої абсолютної подібності —
        # вважаємо повідомлення нерозпізнаним, навіть якщо формально
        # лідером виявився конкретний намір.
        low_confidence_fallback = best_intent != "unknown" and best_score < UNKNOWN_THRESHOLD

        if low_confidence_fallback:
            unknown_similarity = similarities.get("unknown", 0.0)
            confidence = min(0.55, max(0.25, 0.30 + 0.45 * unknown_similarity))
            top_intents = [
                {
                    "intent": "unknown",
                    "label": self.labels["unknown"],
                    "confidence": round(confidence, 4),
                    "similarity": round(unknown_similarity, 4),
                }
            ]
            for intent, similarity in ranked[:2]:
                top_intents.append(
                    {
                        "intent": intent,
                        "label": self.labels[intent],
                        "confidence": round(confidence_for(intent, similarity), 4),
                        "similarity": round(similarity, 4),
                    }
                )
            matched_intent = ranked[0][0]
            matched_text = best_example.get(matched_intent, ("", 0.0))[0]
            matched_score = best_example.get(matched_intent, ("", 0.0))[1]
            final_intent = "unknown"
            final_confidence = round(confidence, 4)
            note = "Низька подібність до всіх намірів — повідомлення віднесено до unknown."
        else:
            final_intent = best_intent
            final_confidence = round(confidence_for(best_intent, best_score), 4)
            # Для unknown не показуємо надмірну впевненість: це радше відсутність збігу.
            if final_intent == "unknown":
                final_confidence = min(final_confidence, 0.80)
            top_intents = [
                {
                    "intent": intent,
                    "label": self.labels[intent],
                    "confidence": round(confidence_for(intent, similarity), 4),
                    "similarity": round(similarity, 4),
                }
                for intent, similarity in ranked[:3]
            ]
            matched_text, matched_score = best_example.get(best_intent, ("", 0.0))
            note = ""

        return {
            "intent": final_intent,
            "label": self.labels.get(final_intent, final_intent),
            "confidence": final_confidence,
            "top_intents": top_intents,
            "scores": {intent: round(score, 4) for intent, score in ranked},
            "matched_example": matched_text,
            "matched_similarity": round(matched_score, 4),
            "fallback": low_confidence_fallback,
            "query_terms": len(query_vector),
            "note": note,
        }

    def _unknown_result(self, note: str) -> dict[str, Any]:
        top = [
            {
                "intent": "unknown",
                "label": self.labels.get("unknown", "Невідомий намір"),
                "confidence": 0.0,
                "similarity": 0.0,
            }
        ]
        return {
            "intent": "unknown",
            "label": self.labels.get("unknown", "Невідомий намір"),
            "confidence": 0.0,
            "top_intents": top,
            "scores": {intent: 0.0 for intent in self.examples},
            "matched_example": "",
            "matched_similarity": 0.0,
            "fallback": True,
            "query_terms": 0,
            "note": note,
        }

    def _empty_result(self) -> dict[str, Any]:
        return self._unknown_result("Порожнє повідомлення.")

    # ------------------------------------------------------------------ info
    def describe(self) -> dict[str, Any]:
        """Метадані класифікатора для /api/intents та README."""
        return {
            "version": self.version,
            "language": self.language,
            "intent_count": len(self.examples),
            "example_count": sum(len(items) for items in self.examples.values()),
            "vocabulary_size": self.vocabulary_size,
            "vectorizer": "TF-IDF (words + bigrams), cosine similarity",
            "idf_formula": "ln((1+N)/(1+df)) + 1",
            "intents": [
                {
                    "intent": intent,
                    "label": self.labels[intent],
                    "examples": len(examples),
                }
                for intent, examples in self.examples.items()
            ],
        }
