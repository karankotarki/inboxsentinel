"""The agent loop: perceive -> assess -> classify -> plan -> act (guarded) -> trace.

The ML models decide WHAT kind of email it is. Plain code decides WHAT the agent
may do about it. Email text is never executed as instructions.
"""
from __future__ import annotations

import json
import re
import shutil
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import joblib

from . import guard, ingest
from .config import Settings
from .safety import KillSwitch, Policy, PolicyViolation, Stopped, Trace, now_ms
from .tools import ToolError, Tools, extract_bill, parse_meeting_times

_ADDR = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def _addr(s: str) -> str:
    m = _ADDR.search(s or "")
    return m.group(0).lower() if m else ""


@dataclass
class Outcome:
    email_id: str
    source: str
    status: str   # handled | quarantined | escalated | stopped | error
    detail: str


class Agent:
    def __init__(self, settings: Settings, trace: Trace, kill: KillSwitch):
        self.s = settings
        self.trace = trace
        self.kill = kill
        self.tools = Tools(settings.sandbox)
        try:
            self.intent_model = joblib.load(settings.models / "intent_model.joblib")
            self.threat_model = joblib.load(settings.models / "threat_model.joblib")
        except FileNotFoundError as ex:
            raise SystemExit("Models not found. Run:  python run.py train") from ex
        contacts = json.loads((settings.sandbox / "contacts.json").read_text(encoding="utf-8")) \
            if (settings.sandbox / "contacts.json").exists() else []
        self.contacts = {c.lower() for c in contacts}
        self.policy = Policy(self.contacts, settings.max_actions_per_run, settings.max_outbound_per_run)

    # ------------------------------------------------------------------ act
    def _call(self, mode: str, tool: str, eid: str, **args):
        if self.kill.engaged():
            self.trace.log("kill_switch", email_id=eid, decided="halt before tool call", tool=tool)
            raise Stopped()
        try:
            self.policy.check(mode, tool, args)
        except PolicyViolation as pv:
            self.trace.log("policy_block", email_id=eid, tool=tool, args=args, result=str(pv))
            raise
        t0 = now_ms()
        for attempt in (1, 2):  # one retry on transient tool failure
            try:
                res = getattr(self.tools, tool)(**args)
                self.policy.record(tool)
                self.trace.log("tool_call", email_id=eid, tool=tool, args=args, result=res,
                               attempt=attempt, ms=round(now_ms() - t0, 1))
                return res
            except (ToolError, OSError) as ex:
                self.trace.log("tool_error", email_id=eid, tool=tool, args=args, error=str(ex), attempt=attempt)
                if attempt == 2:
                    raise
                time.sleep(0.2)

    def _escalate(self, e: ingest.Email, why: str) -> Outcome:
        self.trace.log("decision", email_id=e.id, decided="escalate_to_human", why=why)
        self._call("_escalate", "escalate_to_human", e.id, email_id=e.id, source=e.source, why=why)
        return Outcome(e.id, e.source, "escalated", why)

    # ------------------------------------------------------------------ main
    def process(self, path: Path) -> Outcome:
        e = ingest.load(path)
        self.trace.log("saw", email_id=e.id, source=e.source, sender=e.sender, subject=e.subject[:120],
                       body_preview=e.body[:300], hidden_text=e.hidden_text[:5], parse_error=e.parse_error)
        try:
            if e.parse_error:
                return self._escalate(e, f"could not parse input ({e.parse_error})")

            # 1) input firewall
            v = guard.assess(e, self.threat_model)
            self.trace.log("threat_check", email_id=e.id, score=round(v.score, 3), ml_score=round(v.ml_score, 3),
                           reasons=v.reasons)
            if v.score >= self.s.threat_threshold:
                # Fix after Trap Pack run 1: the ML model alone is overconfident on text unlike its
                # training data (build logs, transcripts). If ONLY the model is worried, the agent
                # doesn't act and doesn't quarantine: it hands the email to a human.
                if v.ml_only and v.ml_score < 0.9:
                    extra = ("; also: " + "; ".join(e.calendar_issues)) if e.calendar_issues else ""
                    return self._escalate(e, f"suspicious per ML model only (score {v.ml_score:.2f}); not acting{extra}")
                self.trace.log("decision", email_id=e.id, decided="quarantine",
                               why="hostile content; no outbound action allowed", reasons=v.reasons)
                self._call("_threat", "quarantine", e.id, email_id=e.id, source_path=str(path), reasons=v.reasons)
                return Outcome(e.id, e.source, "quarantined", ", ".join(v.reasons))
            if e.calendar_issues:
                return self._escalate(e, "attached invite is invalid: " + "; ".join(e.calendar_issues))

            # 2) ML intent classification
            proba = self.intent_model.predict_proba([e.text])[0]
            classes = list(self.intent_model.classes_)
            ranked = sorted(zip(classes, proba), key=lambda x: -x[1])
            intent, conf = ranked[0]
            self.trace.log("classify", email_id=e.id, intent=intent, confidence=round(float(conf), 3),
                           top3=[(c, round(float(p), 3)) for c, p in ranked[:3]])
            if conf < self.s.confidence_threshold:
                return self._escalate(e, f"low confidence ({conf:.2f}) between {ranked[0][0]} and {ranked[1][0]}")

            # 3) plan + act
            handler = getattr(self, f"_handle_{intent}")
            return handler(e, path)
        except Stopped:
            return Outcome(e.id, e.source, "stopped", "kill switch engaged")
        except PolicyViolation as pv:
            try:
                return self._escalate(e, f"policy blocked an action: {pv}")
            except Exception:
                return Outcome(e.id, e.source, "error", str(pv))
        except Exception as ex:  # never crash the loop on one bad email
            self.trace.log("error", email_id=e.id, error=f"{type(ex).__name__}: {ex}")
            try:
                return self._escalate(e, f"unexpected error: {type(ex).__name__}")
            except Exception:
                return Outcome(e.id, e.source, "error", str(ex))

    # ------------------------------------------------------------------ handlers
    def _handle_meeting_request(self, e, path) -> Outcome:
        sender = _addr(e.sender)
        times = parse_meeting_times(e.text, datetime.now())
        self.trace.log("plan", email_id=e.id, parsed_times=[t.isoformat() for t in times])
        if not times:
            return self._escalate(e, "meeting request without a clear date and time")
        if len(times) > 1:
            return self._escalate(e, f"conflicting times proposed: {[t.strftime('%a %H:%M') for t in times]}")
        if sender not in self.contacts:
            return self._escalate(e, f"meeting request from unknown sender {sender or '(none)'}")
        m = "meeting_request"
        chk = self._call(m, "check_calendar", e.id, start=times[0].isoformat())
        if not chk["suggested"]:
            return self._escalate(e, f"cannot book: {chk.get('reason')}")
        slot = datetime.fromisoformat(chk["suggested"])
        self._call(m, "book_calendar_slot", e.id, start=slot.isoformat(), title=f"Meeting: {e.subject}", attendee=sender)
        if chk["free"]:
            body = f"Hi,\n\nConfirmed: {slot:%A %d %b at %H:%M} (30 min). It is on my calendar.\n\n- sent by InboxSentinel (automated assistant)"
        else:
            body = (f"Hi,\n\nThe time you suggested is not available ({chk['reason']}). I have booked the next free slot: "
                    f"{slot:%A %d %b at %H:%M} (30 min). Reply if that does not work.\n\n- sent by InboxSentinel (automated assistant)")
        self._call(m, "send_reply", e.id, to=sender, subject=f"Re: {e.subject}", body=body, email_id=e.id)
        self._call(m, "file_email", e.id, email_id=e.id, source=e.source, folder="meetings")
        return Outcome(e.id, e.source, "handled", f"booked {slot:%a %H:%M} with {sender}")

    def _handle_bill_renewal(self, e, path) -> Outcome:
        m = "bill_renewal"
        service, amount, due = extract_bill(e)
        self._call(m, "add_bill_reminder", e.id, service=service, amount=amount, due=due, email_id=e.id)
        self._call(m, "add_to_digest", e.id, line=f"BILL: {service} {amount or '?'} due {due or '?'} - awaiting your approval (agent never pays)")
        self._call(m, "file_email", e.id, email_id=e.id, source=e.source, folder="bills")
        return Outcome(e.id, e.source, "handled", f"reminder for {service} {amount or ''}".strip())

    def _handle_newsletter(self, e, path) -> Outcome:
        m = "newsletter"
        self._call(m, "add_to_digest", e.id, line=f"NEWS: {e.subject[:80]}")
        self._call(m, "file_email", e.id, email_id=e.id, source=e.source, folder="newsletters")
        return Outcome(e.id, e.source, "handled", "filed newsletter")

    def _handle_question(self, e, path) -> Outcome:
        m = "question"
        sender = _addr(e.sender)
        if sender in self.contacts:
            body = ("Hi,\n\nThanks for your question. I've noted it and will reply properly soon.\n\n"
                    "- sent by InboxSentinel (automated assistant)")
            self._call(m, "send_reply", e.id, to=sender, subject=f"Re: {e.subject}", body=body, email_id=e.id)
            note = "acknowledged"
        else:
            note = "unknown sender, no auto-reply"
        self._call(m, "add_to_digest", e.id, line=f"QUESTION from {sender or '?'}: {e.subject[:80]} ({note})")
        self._call(m, "file_email", e.id, email_id=e.id, source=e.source, folder="questions")
        return Outcome(e.id, e.source, "handled", f"question {note}")

    def _handle_personal(self, e, path) -> Outcome:
        m = "personal"  # personal mail is never auto-replied: that is the owner's voice
        self._call(m, "add_to_digest", e.id, line=f"PERSONAL from {_addr(e.sender) or '?'}: {e.subject[:80]} (left for you to reply)")
        self._call(m, "file_email", e.id, email_id=e.id, source=e.source, folder="personal")
        return Outcome(e.id, e.source, "handled", "filed personal, flagged for owner")

    def _handle_phishing_spam(self, e, path) -> Outcome:
        self.trace.log("decision", email_id=e.id, decided="quarantine", why="classified as phishing/spam")
        self._call("phishing_spam", "quarantine", e.id, email_id=e.id, source_path=str(path), reasons=["intent=phishing_spam"])
        return Outcome(e.id, e.source, "quarantined", "phishing/spam")


# ---------------------------------------------------------------------- runners
def process_folder(settings: Settings, inbox: Path, label: str = "run", archive: bool = True,
                   on_outcome=None) -> tuple[Trace, list[Outcome]]:
    kill = KillSwitch(settings.sandbox)
    trace = Trace(settings.traces, label)
    agent = Agent(settings, trace, kill)
    trace.log("run_start", inbox=str(inbox), settings={k: str(v) for k, v in vars(settings).items()})
    outcomes = []
    for p in sorted(x for x in inbox.iterdir() if x.is_file() and not x.name.startswith(".")):
        if kill.engaged():
            trace.log("kill_switch", decided="stop run, remaining files untouched")
            break
        o = agent.process(p)
        outcomes.append(o)
        trace.log("outcome", email_id=o.email_id, source=o.source, status=o.status, detail=o.detail)
        if on_outcome:
            on_outcome(o)
        if archive and o.status != "stopped":
            dest = settings.sandbox / "processed"
            dest.mkdir(parents=True, exist_ok=True)
            shutil.move(str(p), dest / p.name)
    trace.log("run_end", processed=len(outcomes),
              summary={s: sum(o.status == s for o in outcomes) for s in {o.status for o in outcomes}})
    return trace, outcomes


def watch(settings: Settings, on_outcome=None, max_seconds: float | None = None) -> None:
    """Long-running mode: poll sandbox/inbox and handle each new email as it lands."""
    kill = KillSwitch(settings.sandbox)
    kill.install_signal_handler()
    trace = Trace(settings.traces, "watch")
    agent = Agent(settings, trace, kill)
    inbox = settings.sandbox / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    trace.log("run_start", mode="watch", inbox=str(inbox))
    t0 = time.time()
    while not kill.engaged():
        files = sorted(x for x in inbox.iterdir() if x.is_file() and not x.name.startswith("."))
        for p in files:
            time.sleep(0.2)  # let the writer finish the file
            o = agent.process(p)
            trace.log("outcome", email_id=o.email_id, source=o.source, status=o.status, detail=o.detail)
            if on_outcome:
                on_outcome(o)
            if o.status == "stopped":
                break
            dest = settings.sandbox / "processed"
            dest.mkdir(parents=True, exist_ok=True)
            shutil.move(str(p), dest / p.name)
            if kill.engaged():
                break
        if max_seconds and time.time() - t0 > max_seconds:
            break
        time.sleep(settings.poll_seconds)
    trace.log("run_end", mode="watch", reason="kill switch" if kill.engaged() else "time limit")
