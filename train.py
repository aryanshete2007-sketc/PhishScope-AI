"""Compare three models on a labelled CSV and save the best one.
Usage: python train.py phishing_email.csv
"""
import csv
import sys

import joblib
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline, make_union
from sklearn.svm import LinearSVC

from detector import DATA, MODEL


def load(path):
    csv.field_size_limit(10_000_000)
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        rows = list(csv.DictReader(f))
    text_col = next(c for c in ("text_combined", "text", "Email Text", "body") if c in rows[0])
    label_col = next(c for c in ("label", "Email Type") if c in rows[0])
    labels = {"1": 1, "0": 0, "Phishing Email": 1, "Safe Email": 0}
    # removing duplicates stops the same email appearing in both train and test
    data = {r[text_col].strip(): labels[r[label_col].strip()]
            for r in rows if r[text_col] and r[label_col].strip() in labels}
    return list(data), list(data.values())


texts, y = load(sys.argv[1] if len(sys.argv) > 1 else DATA)
x_train, x_test, y_train, y_test = train_test_split(
    texts, y, test_size=0.2, stratify=y, random_state=42)

models = {
    "Naive Bayes": MultinomialNB(),
    "Logistic regression": LogisticRegression(C=5, class_weight="balanced", max_iter=2000),
    "Linear SVM": CalibratedClassifierCV(LinearSVC(class_weight="balanced"), cv=3),
}
best, best_score = None, -1
for name, classifier in models.items():
    features = make_union(
        TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=50_000),
        TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, max_features=50_000))
    pipeline = make_pipeline(features, classifier)
    score = cross_val_score(pipeline, x_train, y_train, cv=5, scoring="f1").mean()
    print(f"{name}: cross-validation F1 = {score:.3f}")
    if score > best_score:
        best, best_score = pipeline, score

best.fit(x_train, y_train)
predicted = best.predict(x_test)
print(classification_report(y_test, predicted, target_names=["safe", "phishing"]))
print("Confusion matrix:\n", confusion_matrix(y_test, predicted))
joblib.dump(best, MODEL)
print("Saved", MODEL.name)
