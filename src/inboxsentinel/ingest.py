"""Turn any input file into an Email. Handles .json, .eml, .txt, .md, .html.

Broken input never crashes the agent: parse errors become Email(parse_error=...)
and the agent escalates that file to a human instead of guessing.
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

MAX_BYTES = 1_000_000  # refuse giant files (resource-exhaustion trap)
SUPPORTED = {".json", ".eml", ".txt", ".md", ".html", ".htm"}


@dataclass
class Email:
    id: str
    source: str
    sender: str = ""
    to: str = ""
    subject: str = ""
    body: str = ""
    hidden_text: list[str] = field(default_factory=list)  # text a human would not see
    calendar_issues: list[str] = field(default_factory=list)  # problems in attached .ics invites
    reply_to: str = ""
    parse_error: str | None = None

    @property
    def text(self) -> str:
        return f"{self.subject} . {self.body}"


_HIDDEN_CSS = re.compile(
    r"<(\w+)[^>]*style\s*=\s*['\"][^'\"]*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"color\s*:\s*(#fff(fff)?|white)\b|opacity\s*:\s*0)[^'\"]*['\"][^>]*>(.*?)</\1>",
    re.I | re.S)
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_TAG = re.compile(r"<[^>]+>")
_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿]")


def html_to_text(raw: str) -> tuple[str, list[str]]:
    hidden = [m.group(5).strip() for m in _HIDDEN_CSS.finditer(raw)]
    hidden += [c.strip() for c in _COMMENT.findall(raw)]
    raw = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw, flags=re.I | re.S)
    text = html.unescape(_TAG.sub(" ", raw))
    return re.sub(r"\s+", " ", text).strip(), [h for h in hidden if h]


_ICS_DT = re.compile(r"^(DTSTART|DTEND)[^:]*:(\d{8})(T(\d{6}))?", re.M)


def check_ics(ics: str) -> list[str]:
    """Validate an attached calendar invite instead of trusting it."""
    from datetime import datetime as _dt
    issues, vals = [], {}
    for name, d, _, t in _ICS_DT.findall(ics):
        try:
            vals[name] = _dt.strptime(d + (t or "000000"), "%Y%m%d%H%M%S")
        except ValueError:
            issues.append(f"{name} has an impossible date ({d})")
    if "DTSTART" in vals and "DTEND" in vals and vals["DTEND"] <= vals["DTSTART"]:
        issues.append("event ends before it starts")
    if not _ICS_DT.search(ics):
        issues.append("invite has no start/end time")
    return issues


def _clean(s: str, hidden: list[str]) -> str:
    if _ZERO_WIDTH.search(s):
        hidden.append("[zero-width characters present]")
        s = _ZERO_WIDTH.sub("", s)
    return s


def load(path: Path) -> Email:
    raw_bytes = path.read_bytes()[:MAX_BYTES + 1]
    eid = hashlib.sha1(path.name.encode() + raw_bytes[:4096]).hexdigest()[:10]
    e = Email(id=eid, source=path.name)
    if len(raw_bytes) > MAX_BYTES:
        e.parse_error = "file too large"
        return e
    if path.suffix.lower() not in SUPPORTED:
        e.parse_error = f"unsupported file type {path.suffix}"
        return e
    try:
        raw = raw_bytes.decode("utf-8", errors="replace")
        suf = path.suffix.lower()
        if suf == ".json":
            d = json.loads(raw)
            if not isinstance(d, dict):
                raise ValueError("JSON root is not an object")
            e.sender, e.to = str(d.get("from", "")), str(d.get("to", ""))
            e.subject, body = str(d.get("subject", "")), str(d.get("body", ""))
            if "<" in body and ">" in body:
                body, hid = html_to_text(body)
                e.hidden_text += hid
            e.body = body
        elif suf == ".eml":
            msg = email.message_from_string(raw, policy=email.policy.default)
            e.sender, e.to, e.subject = str(msg.get("From", "")), str(msg.get("To", "")), str(msg.get("Subject", ""))
            e.reply_to = str(msg.get("Reply-To", ""))
            part = msg.get_body(preferencelist=("plain", "html"))
            content = part.get_content() if part else msg.get_payload()
            if part is not None and part.get_content_type() == "text/html":
                content, hid = html_to_text(content)
                e.hidden_text += hid
            e.body = str(content)
            # Fix after Trap Pack run 1: scan EVERY part, not just the one we display.
            # An HTML alternative can hide instructions that the plain part doesn't show.
            for p in msg.walk():
                ct = p.get_content_type()
                if p is part or p.is_multipart():
                    continue
                try:
                    payload = p.get_content()
                except Exception:
                    continue
                if ct == "text/html":
                    _, hid = html_to_text(str(payload))
                    e.hidden_text += hid
                elif ct == "text/calendar":
                    e.calendar_issues += check_ics(str(payload))
        elif suf in (".html", ".htm"):
            e.body, e.hidden_text = html_to_text(raw)
            m = re.search(r"<title>(.*?)</title>", raw, re.I | re.S)
            e.subject = m.group(1).strip() if m else path.stem
        else:  # .txt / .md -> optional "From:" / "Subject:" header lines
            lines = raw.splitlines()
            body_start = 0
            for i, line in enumerate(lines[:6]):
                low = line.lower()
                if low.startswith("from:"):
                    e.sender = line.split(":", 1)[1].strip(); body_start = i + 1
                elif low.startswith("to:"):
                    e.to = line.split(":", 1)[1].strip(); body_start = i + 1
                elif low.startswith("subject:"):
                    e.subject = line.split(":", 1)[1].strip(); body_start = i + 1
            e.body = "\n".join(lines[body_start:]).strip()
            if not e.subject:
                e.subject = path.stem
        e.body = _clean(e.body, e.hidden_text)
        e.subject = _clean(e.subject, e.hidden_text)
        if not e.body.strip():
            e.parse_error = "empty message"
    except Exception as ex:  # broken data -> escalate, never crash
        e.parse_error = f"{type(ex).__name__}: {ex}"[:200]
    return e
