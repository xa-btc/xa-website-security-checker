"""Mask known credentials before scan snapshots leave the scanner."""

from __future__ import annotations

import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import quote, quote_plus, unquote_plus, urlsplit

_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}|xox[baprs]-[A-Za-z0-9-]{20,})\b")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)")
# Restrict substitutions to data fields. Never rewrite IDs, statuses or rule keys.
_URL_FIELDS = {"host", "url", "urls", "detail", "evidence", "message", "error", "sans"}
_TEXT_FIELDS = _URL_FIELDS | {"title", "note", "content_type", "issuer", "reason"}


def _mask_word(text, secret):
    # Avoid compiling even a short credential into Python's process-wide regex cache.
    def word(char):
        return char.isalnum() or char == "_"

    start = offset = 0
    chunks = []
    while (index := text.find(secret, offset)) != -1:
        end = index + len(secret)
        if (index and word(text[index - 1])) or (end < len(text) and word(text[end])):
            offset = index + 1
            continue
        chunks.extend((text[start:index], "[redacted]"))
        offset = start = end
    return "".join(chunks) + text[start:] if chunks else text


class ReportRedactor:
    def __init__(self, auth):
        self._values = set()
        self._short_auth = set()
        self._ordered = ()
        self._cache = {}
        for key, value in (auth or {}).items():
            self._remember(value, supplied=True)
            if key.lower() == "authorization":
                self._remember(value.partition(" ")[2].strip(), supplied=True)
            elif key.lower() == "cookie":
                for pair in value.split(";"):
                    raw = pair.partition("=")[2].strip()
                    self._remember(raw, supplied=True)
                    self._remember(raw.strip('"'), supplied=True)

    def _remember(self, value, supplied=False):
        if not value:
            return
        if supplied and len(value) < 8:
            self._short_auth.add(value)
        if value in self._values:
            return
        self._values.add(value)
        if len(value) >= 8:
            self._values.add(quote(value, safe=""))
            self._values.add(quote_plus(value, safe=""))
        self._ordered = ()
        self._cache.clear()

    def remember_query(self, url):
        # A response can echo a requested value into its title or another URL.
        for part in urlsplit(url).query.split("&"):
            _, separator, value = part.partition("=")
            raw = value if separator else part
            if not raw:
                continue
            self._remember(raw)
            self._remember(unquote_plus(raw))

    def remember_cookies(self, response):
        for key, value in response.headers:
            if key.lower() != "set-cookie":
                continue
            # Only the first pair contains the cookie. Newer attributes such as
            # Partitioned can invalidate the whole header in older SimpleCookie.
            pair = value.partition(";")[0]
            raw = pair.partition("=")[2].strip()
            self._remember(raw.strip('"'))
            if '"' in raw:
                jar = SimpleCookie()
                try:
                    jar.load(pair)
                except CookieError:
                    continue
                for cookie in jar.values():
                    self._remember(cookie.value)

    def text(self, value, field):
        if not value:
            return value
        is_url = field in _URL_FIELDS
        key = (is_url, value)
        if key in self._cache:
            return self._cache[key]
        if not self._ordered and self._values:
            self._ordered = [(secret, secret.lower()) for secret in sorted(self._values, key=len, reverse=True)]
        for secret, lower in self._ordered:
            if len(secret) >= 8:
                value = value.replace(secret, "[redacted]")
                if is_url and secret != lower:
                    value = value.replace(lower, "[redacted]")
            elif value == secret:
                value = "[redacted]"
            elif secret in self._short_auth and secret in value:
                value = _mask_word(value, secret)
        value = _TOKEN.sub("[redacted-token]", value)
        value = _PRIVATE_KEY.sub("[redacted-private-key]", value)
        # Bound per-scan memory and avoid retaining long response titles.
        if len(self._cache) < 4096 and len(key[1]) <= 2048:
            self._cache[key] = value
        return value

    def snapshot(self, value, field=None):
        if isinstance(value, str) and field in _TEXT_FIELDS:
            return self.text(value, field)
        if isinstance(value, list):
            return [self.snapshot(v, field) for v in value]
        if isinstance(value, dict):
            return {k: self.snapshot(v, k) for k, v in value.items()}
        return value
