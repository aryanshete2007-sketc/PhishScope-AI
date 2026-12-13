"""AI phishing email detector: machine learning plus explainable security rules."""
import argparse
import joblib
import csv
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

DATA = Path(__file__).with_name("emails.csv")
MODEL = Path(__file__).with_name("model.joblib")
BRANDS = {
    "paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com",
    "amazon": "amazon.", "netflix": "netflix.com", "apple": "apple.com",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"}
PATTERNS = [
    (r"\b(urgent|immediately|within 24 hours|final notice|expires today)\b", 15, "Creates urgency"),
    (r"\b(suspended|blocked|disconnected|legal action|terminated)\b", 15, "Threatens a penalty"),
    (r"\b(password|otp|pin|cvv|card number|bank details)\b", 20, "Mentions sensitive credentials"),
    (r"\b(won|lottery|prize|refund|free gift)\b", 15, "Offers money or a reward"),
    (r"\b(gift cards?|wire transfer|registration fee)\b", 25, "Asks for unusual payment"),
    (r"\b(click here|log ?in|verify your|confirm your)\b", 10, "Pushes you to act on a link"),
]


def load_data(path=DATA):
    with open(path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    return [r["text"] for r in rows], [int(r["label"]) for r in rows]


def build_model():
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), stop_words="english"),
        LogisticRegression(C=5, class_weight="balanced", max_iter=1000),
    )


def is_official(domain, official):
    if official == "amazon.":
        return bool(re.search(r"(^|\.)amazon\.(com|in|co\.uk)$", domain))
    return domain == official or domain.endswith("." + official)


def check_domain(domain):
    findings = []
    normalised = domain.replace("0", "o").replace("1", "l").replace("rn", "m")
    for brand, official in BRANDS.items():
        if brand in normalised and not is_official(domain, official):
            findings.append((35, f"'{domain}' looks like it is imitating {brand}"))
    if "xn--" in domain:
        findings.append((30, f"'{domain}' uses punycode (possible lookalike characters)"))
    return findings


def check_url(url):
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return [(20, f"Malformed link: {url}")]
    findings = check_domain(host)
    try:
        ipaddress.ip_address(host)
        findings.append((35, f"Link uses a raw IP address: {host}"))
    except ValueError:
        if host.count(".") >= 4:
            findings.append((15, f"Too many subdomains: {host}"))
    if "@" in parsed.netloc:
        findings.append((30, "Link hides its real destination with '@'"))
    if host in SHORTENERS:
        findings.append((20, f"Shortened link hides the destination: {host}"))
    if parsed.scheme == "http":
        findings.append((10, f"Link is not encrypted (http): {host}"))
    return findings


def rule_check(text, sender=""):
    findings = []
    for pattern, points, reason in PATTERNS:
        if re.search(pattern, text, re.I):
            findings.append((points, reason))
    for url in set(re.findall(r"https?://[^\s<>\"')\]]+", text, re.I)):
        findings += check_url(url)
    if "@" in sender:
        findings += check_domain(sender.rsplit("@", 1)[1].strip(" >").lower())
    return list(dict.fromkeys(findings))


class Detector:
    def __init__(self, data=DATA):
        # use the model saved by train.py, if there is one (only load files you created)
        if data == DATA and MODEL.exists():
            self.model = joblib.load(MODEL)
        else:
            self.model = build_model().fit(*load_data(data))

    def analyse(self, text, sender="", extra=(), links=""):
        ml = float(self.model.predict_proba([text])[0][1]) * 100
        findings = list(dict.fromkeys([*extra, *rule_check(text + " " + links, sender)]))
        rules = min(sum(points for points, _ in findings), 100)
        score = 0.5 * ml + 0.5 * rules
        if rules >= 60:  # strong technical evidence must not be diluted by the model
            score = max(score, rules)
        verdict = "Phishing" if score >= 60 else "Suspicious" if score >= 30 else "Likely safe"
        return {"verdict": verdict, "score": round(score), "ml": round(ml),
                "rules": rules, "reasons": sorted(findings, reverse=True)}


def evaluate(path):
    texts, labels = load_data(path)
    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, stratify=labels, random_state=42)
    model = build_model().fit(x_train, y_train)
    print(classification_report(y_test, model.predict(x_test), target_names=["safe", "phishing"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phishing email detector")
    parser.add_argument("file", nargs="?", help="text file containing the email")
    parser.add_argument("--sender", default="", help="sender's email address")
    parser.add_argument("--data", default=DATA, help="CSV with columns text,label")
    parser.add_argument("--evaluate", action="store_true", help="show accuracy report")
    args = parser.parse_args()
    if args.evaluate:
        evaluate(args.data)
    else:
        if args.file:
            email = Path(args.file).read_text(encoding="utf-8", errors="replace")
        else:
            email = input("Paste the email text (one line): ")
        result = Detector(args.data).analyse(email, args.sender)
        print(f"\nVerdict: {result['verdict']}  (risk {result['score']}/100)")
        print(f"Model: {result['ml']}/100   Rules: {result['rules']}/100")
        for points, reason in result["reasons"]:
            print(f" - (+{points}) {reason}")
