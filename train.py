"""Train the model, evaluate it on held-out data and export it to JSON."""

import csv
import json
import urllib.request
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

from phishing_detector.features import FEATURES

URL = "https://raw.githubusercontent.com/GregaVrbancic/Phishing-Dataset/master/dataset_small.csv"
DATA = Path("data/dataset_small.csv")
MODEL = Path("phishing_detector/model.json")
MAX_FALSE_POSITIVES = 0.05


def load():
    if not DATA.exists():
        DATA.parent.mkdir(exist_ok=True)
        urllib.request.urlretrieve(URL, DATA)
    with DATA.open(newline="") as handle:
        rows = [[float(r[f]) for f in [*FEATURES, "phishing"]] for r in csv.DictReader(handle)]
    data = np.array(rows)
    # The dataset uses -1 for "this URL part does not exist"; our extractor uses 0.
    data[:, :-1] = np.maximum(data[:, :-1], 0)
    # Identical rows on both sides of the split would let the model memorise the test set.
    unique = np.unique(data, axis=0)
    print(f"{len(data)} rows, {len(unique)} after removing duplicates")
    return unique[:, :-1], unique[:, -1]


def pick_threshold(model, x, y):
    """Lowest threshold that flags at most 5% of the legitimate validation URLs."""
    return round(float(np.quantile(model.predict_proba(x[y == 0])[:, 1], 1 - MAX_FALSE_POSITIVES)), 4)


def evaluate(model, x, y, threshold):
    score = model.predict_proba(x)[:, 1]
    guess = score >= threshold
    return {"threshold": threshold, "roc_auc": roc_auc_score(y, score), "recall": recall_score(y, guess),
            "false_positive_rate": float(guess[y == 0].mean()), "precision": precision_score(y, guess)}


def export(model, threshold):
    trees = []
    for (tree,) in model.estimators_:
        t = tree.tree_
        rate = model.learning_rate
        trees.append([[int(max(f, -1)), round(float(th), 4), int(left), int(right),
                       round(float(v) * rate, 6)]
                      for f, th, left, right, v in zip(
                          t.feature, t.threshold, t.children_left, t.children_right,
                          t.value.ravel(), strict=True)])
    prior = float(model.init_.class_prior_[1])
    MODEL.write_text(json.dumps({"features": FEATURES, "bias": float(np.log(prior / (1 - prior))),
                                 "threshold": threshold, "trees": trees}, separators=(",", ":")))


def main():
    x, y = load()
    x_rest, x_test, y_rest, y_test = train_test_split(x, y, test_size=0.2, random_state=42, stratify=y)
    x_train, x_val, y_train, y_val = train_test_split(
        x_rest, y_rest, test_size=0.2, random_state=42, stratify=y_rest)
    # Phishing dominates the unique rows, so weight both classes equally.
    weights = compute_sample_weight("balanced", y_train)
    metrics = {"train": len(x_train), "validation": len(x_val), "test": len(x_test)}

    baseline = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000))
    baseline.fit(x_train, y_train, logisticregression__sample_weight=weights)
    boosted = GradientBoostingClassifier(n_estimators=150, max_depth=5, learning_rate=0.15,
                                         subsample=0.8, random_state=42)
    boosted.fit(x_train, y_train, sample_weight=weights)
    for name, model in (("logistic_regression", baseline), ("gradient_boosting", boosted)):
        metrics[name] = evaluate(model, x_test, y_test, pick_threshold(model, x_val, y_val))
    Path("metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))
    export(boosted, metrics["gradient_boosting"]["threshold"])


if __name__ == "__main__":
    main()
