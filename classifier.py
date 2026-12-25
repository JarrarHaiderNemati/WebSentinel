"""WebSentinel classifier: logistic regression over two kinds of features.

* Engineered security indicators (regular expressions), and
* hashed character 3-grams of the normalised request, which let the model learn
  patterns nobody wrote a rule for (e.g. "' o", "=(", "/**", "../").

Pure Python, no third-party packages. Training is deterministic.
"""
import html
import math
import random
import re
import zlib
from urllib.parse import unquote, unquote_plus

import dataset

FEATURES = {
    # SQL injection
    "sql_union_select": r"\bunion\s+(?:all\s+|distinct\s+)?select\b",
    "sql_select_from": r"\bselect\b.{1,80}?\bfrom\b",
    "sql_tautology": r"(?:['\"`)]\s*(?:or|and|xor|\|\||&&)\s*['\"(]?\w*['\"]?\s*(?:=|<|>|\blike\b))"
                     r"|(?:\b(?:or|and)\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\1\b)",
    "sql_quote_logic": r"['\"`)]\s*(?:or|and|xor|\|\||&&)\s",
    "sql_comment": r"(?:--(?:[\s+\-]|$)|['\"]\s*#|#\s*$|/\*)",
    "sql_time_delay": r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b",
    "sql_stacked_query": r";\s*(?:drop|delete|insert|update|truncate|shutdown|exec(?:ute)?|declare|create|alter|select)\b",
    "sql_functions": r"\b(?:xp_cmdshell|information_schema|extractvalue|updatexml|load_file|into\s+outfile)\b"
                     r"|@@version|\bconcat\s*\(\s*0x|\bconvert\s*\(\s*int",
    # Cross-site scripting
    "xss_script_tag": r"<\s*/?\s*script\b",
    "xss_tag_with_handler": r"<\s*[a-z][\w-]*\b[^>]*?[\s/\"']on[a-z]{3,}\s*=",
    "xss_dangerous_tag": r"<\s*(?:iframe|svg|object|embed|frameset|math|base|meta)\b",
    "event_handler_attr": r"\bon[a-z]{3,15}\s*=",
    "script_scheme": r"\b(?:javascript|vbscript)\s*:|\bdata\s*:\s*text/html",
    "js_sink": r"\b(?:alert|prompt|confirm|eval)\s*(?:\(|`)|document\s*\.\s*(?:cookie|domain|location)",
    "attribute_breakout": r"['\"]\s*>\s*<?",
    # Path traversal / sensitive files
    "traversal_multi": r"(?:\.\.+[/\\;]+){2,}",
    "traversal_single": r"\.\.[/\\]",
    "sensitive_file": r"etc/(?:passwd|shadow)|proc/self|boot\.ini|win\.ini|windows[/\\]system32|"
                      r"/\.env\b|\.git/|\.htaccess|\.htpasswd|wp-config\.php|id_rsa|\.ssh/|web\.config|"
                      r"phpinfo\.php|server-status|\.ds_store|web-inf|\.aws/",
    # OS command injection
    "shell_command": r"(?:[;|&`\n]|\$\()\s*(?:cat|whoami|id|uname|ls|dir|ping|sleep|nc|ncat|netcat|curl|wget|"
                     r"bash|sh|zsh|rm|chmod|python\d?|perl|php|powershell|cmd|net|type)\b",
    "shell_substitution": r"`[^`]{1,80}`|\$\([^)]{1,80}\)",
    # Phishing-style URLs (host-based, so a brand name in a search query does not trigger)
    "brand_lure_host": r"https?://[^/\s?#]*(?:paypal|apple(?:id)?|microsoft|office365|google|amazon|netflix|"
                       r"bank|chase|hbl|meezan|dropbox|outlook)[^/\s?#]*?[-.](?:verify|secure|login|signin|"
                       r"support|account|update|confirm|billing|unlock|auth|alert)",
    "lure_host_brand": r"https?://[^/\s?#]*(?:verify|secure|login|signin|account|update|confirm|support|"
                       r"unlock|billing|auth)[^/\s?#]*?-(?:paypal|apple|microsoft|google|amazon|netflix|bank)",
    "credential_lure_path": r"(?:verify|confirm|update|unlock|secure)[-_ ]?(?:account|password|identity|"
                            r"billing|wallet|login|signin)|reset[-_ ]?password|login\.php|webscr|session-expired",
    "ip_host": r"https?://(?:\d{1,3}\.){3}\d{1,3}(?=[:/?#]|$)",
    "userinfo_host": r"https?://[^/\s?#]*@",
}
RAW_FEATURES = {  # evaluated on the raw (un-decoded) text
    "encoded_symbols": r"%(?:3c|3e|27|22|2e|2f|5c|3b|60)",
    "double_encoding": r"%25[0-9a-f]{2}",
}
PATTERNS = [(k, re.compile(v, re.I | re.S)) for k, v in FEATURES.items()]
RAW_PATTERNS = [(k, re.compile(v, re.I)) for k, v in RAW_FEATURES.items()]
SIGNAL_NAMES = [k for k, _ in PATTERNS] + [k for k, _ in RAW_PATTERNS]
N_SIGNALS = len(SIGNAL_NAMES)
NGRAM = 3
BUCKETS = 4096  # hashed n-gram dimensions


def decode(text):
    """Undo URL encoding (up to 4 layers) and HTML entities, as a browser/app might."""
    text = unquote_plus(text)
    for _ in range(4):
        newer = html.unescape(unquote(text))
        if newer == text:
            break
        text = newer
    return text


def normalise(text):
    t = decode(text).lower()
    t = re.sub(r"/\*.*?\*/", " ", t)       # SQL inline comments used as spaces
    t = re.sub(r"\d+", "0", t)             # numbers are not informative
    return re.sub(r"\s+", " ", t)


def ngrams(norm):
    padded = f"^{norm}$"
    return {padded[i:i + NGRAM] for i in range(len(padded) - NGRAM + 1)}


def bucket(gram):
    return N_SIGNALS + zlib.crc32(gram.encode("utf-8")) % BUCKETS


def featurise(text, use_ngrams=True):
    """Sparse feature vector: {index: value}, plus the n-grams for explanations."""
    decoded = decode(text)
    compact = re.sub(r"/\*.*?\*/", " ", decoded)
    x = {}
    for i, (_, p) in enumerate(PATTERNS):
        if p.search(compact) or p.search(decoded):
            x[i] = 1.0
    for j, (_, p) in enumerate(RAW_PATTERNS):
        if p.search(text):
            x[len(PATTERNS) + j] = 1.0
    grams = set()
    if use_ngrams:
        grams = ngrams(normalise(text))
        scale = 1.0 / math.sqrt(max(1, len(grams)))
        for g in grams:
            k = bucket(g)
            x[k] = x.get(k, 0.0) + scale
    return x, grams


WEAK_SIGNALS = {"event_handler_attr", "traversal_single", "encoded_symbols", "sql_select_from",
                "attribute_breakout", "credential_lure_path"}


def rule_flag(text):
    """Baseline: a pure rule-based filter that blocks if any strong indicator matches."""
    x, _ = featurise(text, use_ngrams=False)
    return any(SIGNAL_NAMES[i] not in WEAK_SIGNALS for i in x)


def _sigmoid(z):
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


class Model:
    def __init__(self, data=None, use_ngrams=True, epochs=25, l2=1e-4, seed=7):
        self.use_ngrams = use_ngrams
        self.w = [0.0] * (N_SIGNALS + BUCKETS)
        self.b = 0.0
        if data is None:
            full = dataset.generate()
            cut = int(len(full) * .8)
            data, self.test = full[:cut], full[cut:]
        else:
            self.test = []
        self.train_size = len(data)
        self._fit(data, epochs, l2, seed)
        self._scored = {}

    def _fit(self, data, epochs, l2, seed):
        """Stochastic gradient descent on binary cross-entropy with L2 regularisation."""
        rows = [(featurise(t, self.use_ngrams)[0], y) for y, t in data]
        r = random.Random(seed)
        w = self.w
        for epoch in range(epochs):
            r.shuffle(rows)
            lr = 0.5 / (1 + epoch * 0.3)
            for x, y in rows:
                g = _sigmoid(self.b + sum(w[i] * v for i, v in x.items())) - y
                self.b -= lr * g
                for i, v in x.items():
                    w[i] -= lr * (g * v + l2 * w[i])

    def score(self, text):
        x, _ = featurise(text, self.use_ngrams)
        return _sigmoid(self.b + sum(self.w[i] * v for i, v in x.items()))

    def analyze(self, text):
        x, grams = featurise(text, self.use_ngrams)
        score = _sigmoid(self.b + sum(self.w[i] * v for i, v in x.items()))
        reasons = [{"signal": SIGNAL_NAMES[i], "weight": round(self.w[i], 2)}
                   for i in x if i < N_SIGNALS]
        if grams:
            scale = 1.0 / math.sqrt(len(grams))
            contrib = sorted(((self.w[bucket(g)] * scale, g) for g in grams), reverse=True)
            for c, g in contrib[:3]:
                if c >= 0.25:
                    reasons.append({"signal": f'pattern "{g}"', "weight": round(c, 2)})
        reasons.sort(key=lambda s: s["weight"], reverse=True)
        return {"score": round(score, 4), "signals": reasons}

    # -- evaluation -----------------------------------------------------
    def _scores(self, name, data):
        if name not in self._scored:
            self._scored[name] = [(y, self.score(t)) for y, t in data]
        return self._scored[name]

    @staticmethod
    def summarise(pairs, threshold=.5):
        m = dict(tp=0, tn=0, fp=0, fn=0)
        for label, s in pairs:
            pred = s >= threshold
            m[("tp" if label else "fp") if pred else ("fn" if label else "tn")] += 1
        n = max(1, len(pairs))
        m["accuracy"] = round((m["tp"] + m["tn"]) / n, 4)
        m["precision"] = round(m["tp"] / max(1, m["tp"] + m["fp"]), 4)
        m["recall"] = round(m["tp"] / max(1, m["tp"] + m["fn"]), 4)
        pr, rc = m["precision"], m["recall"]
        m["f1"] = round(2 * pr * rc / (pr + rc), 4) if pr + rc else 0.0
        m["size"] = len(pairs)
        return m

    def metrics(self, threshold=.5):
        test = self.summarise(self._scores("test", self.test), threshold)
        challenge = self.summarise(self._scores("challenge", dataset.CHALLENGE), threshold)
        return {**test, "challenge": challenge, "train_size": self.train_size,
                "test_size": len(self.test), "features": N_SIGNALS, "buckets": BUCKETS}
