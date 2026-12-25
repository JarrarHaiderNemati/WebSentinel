"""Reproducible evaluation for the report.

Compares three detectors:
  A. Rule-only baseline      - block if any strong regex indicator matches
  B. LR, indicators only     - logistic regression on the 27 indicators
  C. LR, indicators + n-grams (the deployed WebSentinel model)

on: 5-fold cross-validation of the generated corpus, the held-out 20 % test
split, the hand-written review (development) set and the blind challenge set.

Run:  python3 evaluate.py          (takes a few seconds)
      python3 evaluate.py --errors  (also list misclassified challenge samples)
"""
import sys
import time

import dataset
from classifier import Model, rule_flag

summarise = Model.summarise


def rule_scores(data):
    return [(y, 1.0 if rule_flag(t) else 0.0) for y, t in data]


def model_scores(model, data):
    return [(y, model.score(t)) for y, t in data]


def cross_validate(full, k=5):
    folds = [full[i::k] for i in range(k)]
    out = {"A": [], "B": [], "C": []}
    for i in range(k):
        test = folds[i]
        train = [s for j, f in enumerate(folds) if j != i for s in f]
        out["A"] += rule_scores(test)
        out["B"] += model_scores(Model(train, use_ngrams=False), test)
        out["C"] += model_scores(Model(train, use_ngrams=True), test)
    return {k: summarise(v) for k, v in out.items()}


def row(name, m):
    return (f"| {name:<34} | {m['accuracy']*100:6.1f}% | {m['precision']*100:6.1f}% | "
            f"{m['recall']*100:6.1f}% | {m['f1']*100:6.1f}% | {m['tp']:>4} | {m['tn']:>4} | {m['fp']:>4} | {m['fn']:>4} |")


def table(title, results):
    print(f"\n### {title}\n")
    print("| Detector                           | Accuracy | Precision | Recall |   F1   |  TP  |  TN  |  FP  |  FN  |")
    print("|---|---|---|---|---|---|---|---|---|")
    for name, m in results:
        print(row(name, m))


def main():
    t0 = time.time()
    full = dataset.generate()
    cut = int(len(full) * .8)
    train, test = full[:cut], full[cut:]
    n_att = sum(y for y, _ in full)
    print(f"Generated corpus: {len(full)} samples ({len(full)-n_att} benign, {n_att} attacks); "
          f"train {len(train)}, held-out test {len(test)}")
    print(f"Review set: {len(dataset.REVIEW)}  |  Blind challenge set: {len(dataset.CHALLENGE)}")

    names = {"A": "A. Rule-only baseline", "B": "B. LR, indicators only",
             "C": "C. LR, indicators + char n-grams"}
    cv = cross_validate(full)
    table("5-fold cross-validation (generated corpus)", [(names[k], cv[k]) for k in "ABC"])

    b = Model(train, use_ngrams=False)
    c = Model(train, use_ngrams=True)
    for title, data in (("Held-out 20 % test split (generated)", test),
                        ("Review / development set (hand-written)", dataset.REVIEW),
                        ("Blind challenge set (hand-written, never tuned on)", dataset.CHALLENGE)):
        table(title, [(names["A"], summarise(rule_scores(data))),
                      (names["B"], summarise(model_scores(b, data))),
                      (names["C"], summarise(model_scores(c, data)))])

    if "--errors" in sys.argv:
        for label, data in (("review", dataset.REVIEW), ("challenge", dataset.CHALLENGE)):
            print(f"\nMisclassified by model C ({label}):")
            for y, t in data:
                s = c.score(t)
                if (s >= .5) != bool(y):
                    print(f"  {'FN' if y else 'FP'}  {s:.2f}  {t}")
    print(f"\n(took {time.time()-t0:.0f}s)")


if __name__ == "__main__":
    main()
