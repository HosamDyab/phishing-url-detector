"""Inference for the exported tree ensemble.

The model is plain JSON. Loading a pickle can execute code, which is a poor
property for a security tool, and JSON also removes the scikit-learn dependency.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path

from .features import extract


@dataclass(frozen=True)
class Verdict:
    url: str
    score: float
    phishing: bool
    reasons: list[tuple[str, float]]


class Model:
    def __init__(self, data: dict) -> None:
        self.features: list[str] = data["features"]
        self.bias: float = data["bias"]
        self.threshold: float = data["threshold"]
        self.trees: list[list[list[float]]] = data["trees"]

    @classmethod
    def load(cls, path: Path | None = None) -> Model:
        source = path or files("phishing_detector").joinpath("model.json")
        return cls(json.loads(source.read_text(encoding="utf-8")))

    def explain(self, row: list[float]) -> tuple[float, dict[str, float]]:
        """Return the probability and how far each feature moved the log-odds."""
        total, contributions = self.bias, dict.fromkeys(self.features, 0.0)
        for tree in self.trees:
            # Node layout: feature, threshold, left, right, value. Leaves use feature -1.
            node = tree[0]
            total += node[4]
            while node[0] >= 0:
                child = tree[int(node[2] if row[int(node[0])] <= node[1] else node[3])]
                contributions[self.features[int(node[0])]] += child[4] - node[4]
                total += child[4] - node[4]
                node = child
        return 1 / (1 + math.exp(-total)), contributions

    def predict(self, url: str, top: int = 3) -> Verdict:
        values = extract(url)
        score, contributions = self.explain([values[name] for name in self.features])
        sign = 1 if score >= self.threshold else -1
        ranked = sorted(contributions, key=lambda n: -sign * contributions[n])[:top]
        reasons = [(name, values[name]) for name in ranked if sign * contributions[name] > 0]
        return Verdict(url, score, score >= self.threshold, reasons)


@cache
def default_model() -> Model:
    return Model.load()
