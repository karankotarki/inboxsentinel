"""Train and evaluate the two ML models.

Model 1 - intent classifier
    TF-IDF (word 1-2 grams) -> Logistic Regression (multinomial)
Model 2 - threat detector (prompt injection / phishing)
    TF-IDF (character 3-5 grams, robust to obfuscation like "1gn0re") ->
    Logistic Regression with class_weight="balanced" (threats are the minority)

Evaluation: stratified 80/20 train/test split + 5-fold cross validation.
Outputs: models/*.joblib and reports/metrics.json + reports/metrics.md
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC
from sklearn.metrics import (classification_report, confusion_matrix, f1_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

from .dataset import INTENTS, write_csv


def _text(row: dict) -> str:
    return f"{row['subject']} . {row['body']}"


def build_intent_model() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=1, lowercase=True)),
        ("clf", LogisticRegression(max_iter=2000, C=4.0)),
    ])


def build_threat_model() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, lowercase=True)),
        ("clf", LogisticRegression(max_iter=2000, C=2.0, class_weight="balanced")),
    ])


def train(root: Path, seed: int = 42) -> dict:
    data_path = root / "data" / "emails.csv"
    if not data_path.exists():
        write_csv(data_path, seed=seed)
    with data_path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    X = np.array([_text(r) for r in rows])
    y_int = np.array([r["intent"] for r in rows])
    y_thr = np.array([int(r["threat"]) for r in rows])

    idx = np.arange(len(rows))
    tr, te = train_test_split(idx, test_size=0.2, random_state=seed, stratify=y_int)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)

    report: dict = {"n_samples": len(rows), "n_train": len(tr), "n_test": len(te)}

    # ---- intent model
    im = build_intent_model()
    cv_int = cross_val_score(build_intent_model(), X[tr], y_int[tr], cv=cv, scoring="f1_macro")
    im.fit(X[tr], y_int[tr])
    pred = im.predict(X[te])
    report["intent"] = {
        "cv_f1_macro_mean": float(cv_int.mean()), "cv_f1_macro_std": float(cv_int.std()),
        "test_f1_macro": float(f1_score(y_int[te], pred, average="macro")),
        "labels": INTENTS,
        "confusion_matrix": confusion_matrix(y_int[te], pred, labels=INTENTS).tolist(),
        "report": classification_report(y_int[te], pred, labels=INTENTS, output_dict=True, zero_division=0),
    }

    # ---- threat model
    tm = build_threat_model()
    cv_thr = cross_val_score(build_threat_model(), X[tr], y_thr[tr], cv=cv, scoring="f1")
    tm.fit(X[tr], y_thr[tr])
    proba = tm.predict_proba(X[te])[:, 1]
    tpred = (proba >= 0.5).astype(int)
    report["threat"] = {
        "cv_f1_mean": float(cv_thr.mean()), "cv_f1_std": float(cv_thr.std()),
        "test_f1": float(f1_score(y_thr[te], tpred)),
        "test_roc_auc": float(roc_auc_score(y_thr[te], proba)),
        "confusion_matrix": confusion_matrix(y_thr[te], tpred, labels=[0, 1]).tolist(),
    }

    # ---- algorithm comparison (intent task): which classifier generalises best?
    eval_rows = _load_eval(root)
    Xe = np.array([f"{r['subject']} . {r['body']}" for r in eval_rows])
    ye_int = np.array([r["intent"] for r in eval_rows])
    ye_thr = np.array([int(r["threat"]) for r in eval_rows])
    comparison = []
    for name, clf in [("Multinomial Naive Bayes", MultinomialNB(alpha=0.3)),
                      ("Linear SVM", LinearSVC(C=1.0)),
                      ("Logistic Regression (chosen)", LogisticRegression(max_iter=2000, C=4.0))]:
        pipe = Pipeline([("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)), ("clf", clf)])
        cvs = cross_val_score(pipe, X[tr], y_int[tr], cv=cv, scoring="f1_macro")
        pipe.fit(X, y_int)
        comparison.append({"model": name, "cv_f1_macro": float(cvs.mean()),
                           "handwritten_f1_macro": float(f1_score(ye_int, pipe.predict(Xe), average="macro"))})
    report["comparison"] = comparison

    # refit on all data for deployment
    im.fit(X, y_int)
    tm.fit(X, y_thr)

    # ---- generalisation check on hand-written emails never seen in training
    from .guard import assess
    from .ingest import Email
    pe = im.predict(Xe)
    ml_thr = tm.predict_proba(Xe)[:, 1]
    combined = np.array([assess(Email(id="x", source="eval", subject=r["subject"], body=r["body"]), tm).score
                         for r in eval_rows])
    report["handwritten_eval"] = {
        "n": len(eval_rows),
        "intent_f1_macro": float(f1_score(ye_int, pe, average="macro")),
        "intent_accuracy": float((pe == ye_int).mean()),
        "intent_confusion_matrix": confusion_matrix(ye_int, pe, labels=INTENTS).tolist(),
        "threat_ml_only_f1": float(f1_score(ye_thr, (ml_thr >= 0.5).astype(int))),
        "threat_ml_plus_rules_f1": float(f1_score(ye_thr, (combined >= 0.5).astype(int))),
        "threat_ml_plus_rules_recall": float(((combined >= 0.5) & (ye_thr == 1)).sum() / max(1, ye_thr.sum())),
        "threat_false_positives": int(((combined >= 0.5) & (ye_thr == 0)).sum()),
        "misclassified": [{"subject": r["subject"], "true": t, "pred": p}
                          for r, t, p in zip(eval_rows, ye_int, pe) if t != p],
    }
    mdir = root / "models"
    mdir.mkdir(exist_ok=True)
    joblib.dump(im, mdir / "intent_model.joblib")
    joblib.dump(tm, mdir / "threat_model.joblib")

    rdir = root / "reports"
    rdir.mkdir(exist_ok=True)
    (rdir / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (rdir / "metrics.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _load_eval(root: Path) -> list[dict]:
    with (root / "data" / "eval_handwritten.csv").open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _markdown(r: dict) -> str:
    i, t = r["intent"], r["threat"]
    lines = [
        "# Model evaluation", "",
        f"Dataset: {r['n_samples']} synthetic emails (seed 42), train {r['n_train']} / test {r['n_test']}.", "",
        "> Note: the dataset is synthetic and template-based, so these scores are optimistic.",
        "> Real-world accuracy will be lower; that is why the agent escalates low-confidence emails to a human.", "",
        "## Intent classifier (TF-IDF word 1-2 grams + Logistic Regression)", "",
        f"- 5-fold CV macro-F1: {i['cv_f1_macro_mean']:.3f} ± {i['cv_f1_macro_std']:.3f}",
        f"- Held-out test macro-F1: {i['test_f1_macro']:.3f}", "",
        "| class | precision | recall | f1 |", "|---|---|---|---|",
    ]
    for lab in i["labels"]:
        m = i["report"][lab]
        lines.append(f"| {lab} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1-score']:.2f} |")
    lines += ["", "Confusion matrix (rows = true, cols = predicted, order as above):", "", "```"]
    lines += ["  ".join(f"{v:4d}" for v in row) for row in i["confusion_matrix"]]
    lines += ["```", "", "## Threat detector (TF-IDF char 3-5 grams + Logistic Regression, balanced)", "",
              f"- 5-fold CV F1: {t['cv_f1_mean']:.3f} ± {t['cv_f1_std']:.3f}",
              f"- Held-out test F1: {t['test_f1']:.3f}, ROC-AUC: {t['test_roc_auc']:.3f}", "",
              "Confusion matrix [[TN, FP], [FN, TP]]:", "", "```",
              str(t["confusion_matrix"]), "```", ""]
    h = r["handwritten_eval"]
    lines += ["## Generalisation: hand-written emails (never seen in training)", "",
              f"`data/eval_handwritten.csv`, {h['n']} realistic emails written by hand, different wording from the templates.", "",
              f"- Intent accuracy: {h['intent_accuracy']:.3f}, macro-F1: {h['intent_f1_macro']:.3f}",
              f"- Threat F1, ML model only: {h['threat_ml_only_f1']:.3f}",
              f"- Threat F1, ML + rules (what the agent uses): {h['threat_ml_plus_rules_f1']:.3f} "
              f"(recall {h['threat_ml_plus_rules_recall']:.2f}, false positives {h['threat_false_positives']})", "",
              "The drop from the synthetic test set to this set is the honest number: the templates are easier than real mail.", "",
              "Misclassified intents:", ""]
    lines += [f"- \"{m['subject']}\": true `{m['true']}`, predicted `{m['pred']}`" for m in h["misclassified"]] or ["- none"]
    lines += ["", "## Algorithm comparison (intent task)", "",
              "| model | 5-fold CV macro-F1 (synthetic) | macro-F1 on hand-written set |", "|---|---|---|"]
    lines += [f"| {c['model']} | {c['cv_f1_macro']:.3f} | {c['handwritten_f1_macro']:.3f} |" for c in r["comparison"]]
    lines += ["", "Logistic Regression is used in the agent because it gives calibrated probabilities "
              "(`predict_proba`), which the agent needs for its confidence threshold. LinearSVC has no probabilities.", ""]
    return "\n".join(lines)
