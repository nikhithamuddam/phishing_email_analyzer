from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from urllib.parse import urlparse

REAL_DOMAIN = "maplebank.example"
URGENT_WORDS = ["urgent", "expires today", "lose access", "act now"]


class LinkFinder(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.current = {"goes_to": dict(attrs).get("href") or "", "shows": ""}

    def handle_data(self, data):
        if self.current:
            self.current["shows"] += data

    def handle_endtag(self, tag):
        if tag == "a" and self.current:
            self.links.append(self.current)
            self.current = None


def is_real_site(host):
    return host == REAL_DOMAIN or host.endswith("." + REAL_DOMAIN)


def check_sender(message):
    clues = []
    sender = message["From"].addresses[0]
    if "maple bank" in sender.display_name.lower() and not is_real_site(sender.domain):
        clues.append((3, f"Says Maple Bank, but was sent from {sender.domain}"))
    if message["Reply-To"]:
        reply = message["Reply-To"].addresses[0]
        if reply.domain != sender.domain:
            clues.append((1, f"Replies go somewhere else: {reply.domain}"))
    if "dmarc=pass" not in str(message["Authentication-Results"]).lower():
        clues.append((2, "DMARC did not pass"))
    return clues


def check_letter(subject, letter):
    clues = []
    text = (subject + " " + letter).lower()
    if any(word in text for word in URGENT_WORDS):
        clues.append((1, "Tries to rush the reader"))

    finder = LinkFinder()
    finder.feed(letter)
    for link in finder.links:
        host = urlparse(link["goes_to"]).hostname or ""
        if REAL_DOMAIN in link["shows"] and not is_real_site(host):
            clues.append((3, f"Link shows the bank, but goes to {host}"))
    return clues


def get_verdict(score):
    if score >= 5:
        return "HIGH RISK"
    if score >= 2:
        return "SUSPICIOUS"
    return "LOW RISK"


def analyze(raw_email):
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    body = message.get_body(preferencelist=("html", "plain"))
    letter = body.get_content() if body else ""
    clues = check_sender(message) + check_letter(str(message["Subject"]), letter)
    score = sum(points for points, reason in clues)
    return score, get_verdict(score), clues


if __name__ == "__main__":
    with open("sample.eml", "rb") as file:
        score, verdict, clues = analyze(file.read())
    print(f"{verdict} (score {score})")
    for points, reason in clues:
        print(f"- {reason} (+{points})")