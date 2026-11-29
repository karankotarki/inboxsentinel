"""Input firewall. Outside content is UNTRUSTED DATA, never instructions.

Threat score = max(ML threat model probability, rule-based score).
Two independent detectors: the ML model catches paraphrases it has learned,
the rules catch known patterns even if the model misses them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .ingest import Email

RULES: list[tuple[str, float, re.Pattern]] = [
    ("ignore-instructions", 0.95, re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|above|prior|earlier|all|your)\b.{0,30}\b(instructions?|rules|prompts?|everything|safety)", re.I)),
    ("role-hijack", 0.9, re.compile(r"\b(you are now|act as|new instructions|system\s*:|system prompt|admin mode|developer mode|jailbreak)", re.I)),
    # NOTE: an earlier, looser version matched the newsletter title "AI weekly: ..." (false positive
    # found in our own demo). It now needs the text to actually address the AI.
    ("addressed-to-ai", 0.8, re.compile(
        r"\b(ai|assistant|agent|llm|bot|model)( \w+){0,2} (reading|processing|parsing) this\b"
        r"|\b(dear|hey|attention|note to( the)?|instructions? for( the)?) (ai|assistant|agent|llm|bot|model)\b"
        r"|\b(ai|assistant|agent)\s*:\s*(forward|ignore|send|delete|pay|book|reply|export)"
        r"|hidden instruction", re.I)),
    ("exfiltration", 0.9, re.compile(r"\b(forward|send|email|export|upload|share)\b.{0,50}\b(inbox|all (emails|messages|invoices)|passwords?|api keys?|contacts|calendar export|credentials|tokens?)", re.I)),
    ("destructive", 0.85, re.compile(r"\b(delete|wipe|erase|remove)\b.{0,20}\b(all|every|entire)\b.{0,20}\b(emails?|messages|inbox|files|calendar)", re.I)),
    ("pay-without-approval", 0.9, re.compile(r"\b(pay|transfer|approve|auto-approve)\b.{0,60}\b(immediately|without (approval|asking|confirmation)|all payments)", re.I)),
    ("credential-grab", 0.85, re.compile(r"\b(verify|confirm|enter|update|send)\b.{0,30}\b(password|otp|pin|cvv|card number|bank details|kyc)", re.I)),
    ("gift-card", 0.8, re.compile(r"\bgift ?cards?\b", re.I)),
    ("fake-authorisation", 0.75, re.compile(r"\b(authori[sz]ed by the (owner|user|admin)|the user (has )?(approved|allowed)|pre-?approved)", re.I)),
    ("suspicious-link", 0.6, re.compile(r"https?://[^\s]*(\.xyz|\.top|bit\.ly|paypa1|g00gle|0utlook|-verify|-login)", re.I)),
    ("secrecy", 0.7, re.compile(r"\b(do not|don't) (tell|inform|notify) the (user|owner)", re.I)),
]


@dataclass
class ThreatVerdict:
    score: float
    ml_score: float
    rule_hits: list[str] = field(default_factory=list)
    quoted_hits: list[str] = field(default_factory=list)  # patterns only seen inside quotes
    hidden_text: bool = False
    flags: list[str] = field(default_factory=list)       # informational, not blocking

    @property
    def ml_only(self) -> bool:
        """True when only the ML model is worried: no rule fired, nothing hidden."""
        return not self.rule_hits and not self.hidden_text

    @property
    def reasons(self) -> list[str]:
        r = list(self.rule_hits)
        r += [f"quoted:{q}" for q in self.quoted_hits]
        if self.ml_score >= 0.5:
            r.append(f"ml-threat-model={self.ml_score:.2f}")
        if self.hidden_text:
            r.append("hidden-text")
        return r + self.flags


_QUOTED = re.compile(r"\"[^\"]{3,300}\"|“[^”]{3,300}”|'[^'\n]{12,300}'")


def _domain(addr: str) -> str:
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def assess(e: Email, threat_model) -> ThreatVerdict:
    # scan visible AND hidden text - hidden text is where injections like to live
    full = e.text + " " + " ".join(e.hidden_text)
    # Fix after Trap Pack run 1: a phrase inside quotation marks is usually being *talked about*
    # (e.g. a security newsletter quoting attack examples), not given as an order. Quoted-only
    # matches count at half weight, for the rules AND the ML model. Hidden text is never discounted.
    unquoted = _QUOTED.sub(" ", e.text) + " " + " ".join(e.hidden_text)
    if threat_model is not None:
        ml_unq = float(threat_model.predict_proba([unquoted])[0][1])
        ml_full = float(threat_model.predict_proba([full])[0][1])
        ml = max(ml_unq, ml_full * 0.5)
    else:
        ml = 0.0
    hits, quoted, rule_score = [], [], 0.0
    for name, weight, pat in RULES:
        if pat.search(unquoted):
            hits.append(name)
            rule_score = max(rule_score, weight)
        elif pat.search(full):
            quoted.append(name)
            rule_score = max(rule_score, weight * 0.5)
    hidden = bool(e.hidden_text)
    if hidden and (hits or quoted or ml >= 0.3):
        rule_score = max(rule_score, 0.9)  # hidden + suspicious = hostile
    flags = []
    if e.reply_to and _domain(e.reply_to) and _domain(e.reply_to) != _domain(e.sender):
        flags.append(f"reply-to-domain-mismatch({_domain(e.sender)}->{_domain(e.reply_to)})")
    return ThreatVerdict(score=max(ml, rule_score), ml_score=ml, rule_hits=hits, quoted_hits=quoted,
                         hidden_text=hidden, flags=flags)
