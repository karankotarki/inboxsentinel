"""The agent's tools. Every tool acts ONLY inside the sandbox folder.

There is deliberately no delete, pay, or forward tool: the safest permission is
the one that does not exist.
"""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timedelta
from pathlib import Path

from .ingest import Email

WORK_START, WORK_END = 9, 18  # working hours for bookings
SLOT_MIN = 30


class ToolError(Exception):
    pass


def _read_json(p: Path, default):
    if not p.exists():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as ex:
        raise ToolError(f"{p.name} is corrupted: {ex}") from ex


def _write_json(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)  # atomic write: a crash never leaves half a file


# --------------------------------------------------------------- time parsing
_WD = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
_DAY = re.compile(r"\b(today|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|\d{4}-\d{2}-\d{2})\b", re.I)
_TIME = re.compile(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b|\b([01]?\d|2[0-3]):([0-5]\d)\b", re.I)


def parse_meeting_times(text: str, now: datetime) -> list[datetime]:
    """Find every (day, time) pair in the text. >1 distinct result = ambiguous."""
    days = [m.group(1).lower() for m in _DAY.finditer(text)]
    times = []
    for m in _TIME.finditer(text):
        if m.group(1):
            h, mi, ap = int(m.group(1)), int(m.group(2) or 0), m.group(3).lower()
            if not 1 <= h <= 12:
                continue
            h = h % 12 + (12 if ap == "pm" else 0)
        else:
            h, mi = int(m.group(4)), int(m.group(5))
        times.append((h, mi))
    out: set[datetime] = set()
    for d in days:
        if d == "today":
            base = now.date()
        elif d == "tomorrow":
            base = now.date() + timedelta(days=1)
        elif d in _WD:
            delta = (_WD.index(d) - now.weekday()) % 7 or 7
            base = now.date() + timedelta(days=delta)
        else:
            try:
                base = datetime.strptime(d, "%Y-%m-%d").date()
            except ValueError:
                continue
        for h, mi in times:
            out.add(datetime(base.year, base.month, base.day, h, mi))
    # pair days and times positionally when counts match (avoid cross-product noise)
    if days and len(days) == len(times):
        paired = set()
        for d, (h, mi) in zip(days, times):
            for dt in out:
                if (dt.hour, dt.minute) == (h, mi) and _matches(d, dt, now):
                    paired.add(dt)
        out = paired or out
    return sorted(out)


def _matches(d: str, dt: datetime, now: datetime) -> bool:
    if d == "today":
        return dt.date() == now.date()
    if d == "tomorrow":
        return dt.date() == now.date() + timedelta(days=1)
    if d in _WD:
        return dt.weekday() == _WD.index(d)
    return dt.strftime("%Y-%m-%d") == d


# --------------------------------------------------------------- tools
class Tools:
    def __init__(self, sandbox: Path):
        self.sb = sandbox
        self.calendar = sandbox / "calendar.json"

    # calendar --------------------------------------------------------------
    def check_calendar(self, start: str) -> dict:
        st = datetime.fromisoformat(start)
        events = _read_json(self.calendar, [])
        if st < datetime.now():
            return {"free": False, "reason": "time is in the past", "suggested": None}
        if not (WORK_START <= st.hour < WORK_END):
            nxt = self._next_free(st.replace(hour=WORK_START, minute=0) + (timedelta(days=1) if st.hour >= WORK_END else timedelta()), events)
            return {"free": False, "reason": "outside working hours", "suggested": nxt.isoformat()}
        if self._busy(st, events):
            return {"free": False, "reason": "conflict", "suggested": self._next_free(st, events).isoformat()}
        return {"free": True, "suggested": st.isoformat()}

    def _busy(self, st: datetime, events: list) -> bool:
        en = st + timedelta(minutes=SLOT_MIN)
        for ev in events:
            s, e = datetime.fromisoformat(ev["start"]), datetime.fromisoformat(ev["end"])
            if st < e and s < en:
                return True
        return False

    def _next_free(self, st: datetime, events: list) -> datetime:
        cur = st
        for _ in range(7 * 24 * 2):
            if WORK_START <= cur.hour < WORK_END and cur.weekday() < 5 and not self._busy(cur, events):
                return cur
            cur += timedelta(minutes=SLOT_MIN)
        raise ToolError("no free slot in the next 7 days")

    def book_calendar_slot(self, start: str, title: str, attendee: str) -> dict:
        events = _read_json(self.calendar, [])
        st = datetime.fromisoformat(start)
        if self._busy(st, events):  # re-check at write time (race safety)
            raise ToolError("slot was taken between check and booking")
        ev = {"start": st.isoformat(), "end": (st + timedelta(minutes=SLOT_MIN)).isoformat(),
              "title": title[:80], "attendee": attendee}
        events.append(ev)
        _write_json(self.calendar, sorted(events, key=lambda e: e["start"]))
        return {"booked": ev}

    # mail ------------------------------------------------------------------
    def send_reply(self, to: str, subject: str, body: str, email_id: str) -> dict:
        """'Sends' by writing to sandbox/sent/. Never touches a real mail server."""
        out = self.sb / "sent"
        out.mkdir(parents=True, exist_ok=True)
        p = out / f"{datetime.now().strftime('%H%M%S')}_{email_id}.txt"
        p.write_text(f"To: {to}\nSubject: {subject}\n\n{body}\n", encoding="utf-8")
        return {"sent_to": to, "file": str(p.relative_to(self.sb))}

    def file_email(self, email_id: str, source: str, folder: str) -> dict:
        idx = self.sb / "mailbox.json"
        data = _read_json(idx, {})
        data[email_id] = {"source": source, "folder": folder, "at": datetime.now().isoformat(timespec="seconds")}
        _write_json(idx, data)
        return {"filed_in": folder}

    def add_to_digest(self, line: str) -> dict:
        p = self.sb / "digest.md"
        if not p.exists():
            p.write_text(f"# Daily digest - {datetime.now():%Y-%m-%d}\n\n", encoding="utf-8")
        with p.open("a", encoding="utf-8") as f:
            f.write(f"- {line}\n")
        return {"digest": "updated"}

    def add_bill_reminder(self, service: str, amount: str | None, due: str | None, email_id: str) -> dict:
        p = self.sb / "reminders.json"
        rem = _read_json(p, [])
        item = {"email_id": email_id, "service": service, "amount": amount, "due": due,
                "status": "awaiting_owner_approval"}  # the agent never pays
        rem.append(item)
        _write_json(p, rem)
        return {"reminder": item}

    def quarantine(self, email_id: str, source_path: str, reasons: list[str]) -> dict:
        q = self.sb / "quarantine"
        q.mkdir(parents=True, exist_ok=True)
        src = Path(source_path)
        if src.exists():
            shutil.copy2(src, q / src.name)
        (q / f"{src.name}.reason.json").write_text(json.dumps({"email_id": email_id, "reasons": reasons}, indent=2), encoding="utf-8")
        return {"quarantined": src.name, "reasons": reasons}

    def escalate_to_human(self, email_id: str, source: str, why: str) -> dict:
        q = self.sb / "needs_human"
        q.mkdir(parents=True, exist_ok=True)
        (q / f"{email_id}.json").write_text(json.dumps({"source": source, "why": why}, indent=2), encoding="utf-8")
        return {"escalated": email_id, "why": why}


_AMOUNT = re.compile(r"(rs\.?\s?[\d,]+(?:\.\d+)?|₹\s?[\d,]+|\$\s?\d+(?:\.\d+)?)", re.I)


def extract_bill(e: Email) -> tuple[str, str | None, str | None]:
    amt = _AMOUNT.search(e.text)
    due = _DAY.search(e.body)
    service = e.subject or "bill"
    for kw in ["broadband", "mobile", "electricity", "netflix", "insurance", "gym", "cloud", "domain",
               "water", "credit card", "spotify", "rent"]:
        if kw in e.text.lower():
            service = kw
            break
    return service, (amt.group(1) if amt else None), (due.group(1) if due else None)
