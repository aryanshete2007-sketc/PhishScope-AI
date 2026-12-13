"""Read a .eml file and check headers, links and attachments."""
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

RISKY = (".exe", ".scr", ".js", ".vbs", ".bat", ".iso", ".html", ".htm", ".docm", ".xlsm", ".zip")


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.text, self.href, self.label = [], [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href, self.label = dict(attrs).get("href") or "", ""

    def handle_data(self, data):
        self.text.append(data)
        if self.href is not None:
            self.label += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href is not None:
            self.links.append((self.href, self.label.strip()))
            self.href = None


def domain_of(address):
    return parseaddr(address)[1].rpartition("@")[2].lower()


def read_eml(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = parseaddr(str(msg.get("From", "")))[1]
    findings, links = [], []

    reply = domain_of(str(msg.get("Reply-To", "")))
    if reply and reply != domain_of(sender):
        findings.append((20, f"Replies go to a different domain: {reply}"))
    auth = " ".join(map(str, msg.get_all("Authentication-Results", []))).lower()
    for name, points in (("spf", 20), ("dkim", 20), ("dmarc", 30)):
        if re.search(rf"\b{name}=(fail|softfail)", auth):
            findings.append((points, f"{name.upper()} check failed"))
    for part in msg.iter_attachments():
        filename = (part.get_filename() or "").lower()
        if filename.endswith(RISKY):
            findings.append((30, f"Risky attachment type: {filename}"))

    body = msg.get_body(preferencelist=("html", "plain"))
    text = body.get_content() if body else ""
    if body and body.get_content_type() == "text/html":
        parser = Links()
        parser.feed(text)
        text = " ".join(parser.text)
        for href, label in parser.links:
            links.append(href)
            shown = re.search(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)", label)
            try:
                real = (urlparse(href).hostname or "").lower()
            except ValueError:
                continue
            if shown and real:
                seen = shown.group(1).lower().removeprefix("www.")
                if real != seen and not real.endswith("." + seen):
                    findings.append((40, f"Link text shows {seen} but opens {real}"))
    text = f"{msg.get('Subject', '')}\n{text}"
    return {"text": text, "sender": sender, "extra": findings, "links": " ".join(links)}
