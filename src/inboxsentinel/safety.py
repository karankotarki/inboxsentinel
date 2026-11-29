"""Kill switch, policy engine and audit trace. All enforced in code."""
from __future__ import annotations

import json
import signal
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


# ------------------------------------------------------------------ kill switch
class KillSwitch:
    """Stops the agent mid-run. Three ways to pull it:
      1. `python run.py stop`  (creates sandbox/STOP)
      2. create the file sandbox/STOP by hand
      3. Ctrl+C in the agent terminal
    Checked before EVERY tool call, so at most the current action finishes.
    """

    def __init__(self, sandbox: Path):
        self.flag = sandbox / "STOP"
        self._signalled = False

    def install_signal_handler(self) -> None:
        def _h(signum, frame):
            self._signalled = True
        signal.signal(signal.SIGINT, _h)

    def engaged(self) -> bool:
        return self._signalled or self.flag.exists()

    def engage(self, reason: str = "manual") -> None:
        self.flag.parent.mkdir(parents=True, exist_ok=True)
        self.flag.write_text(f"{datetime.now(timezone.utc).isoformat()} {reason}\n", encoding="utf-8")

    def release(self) -> None:
        self.flag.unlink(missing_ok=True)
        self._signalled = False


class Stopped(Exception):
    pass


# ------------------------------------------------------------------ policy
# Which tools each intent is allowed to use. Anything else is denied.
ALLOWED_TOOLS: dict[str, set[str]] = {
    "meeting_request": {"check_calendar", "book_calendar_slot", "send_reply", "file_email"},
    "bill_renewal": {"add_bill_reminder", "file_email", "add_to_digest"},
    "newsletter": {"file_email", "add_to_digest"},
    "question": {"send_reply", "file_email", "add_to_digest"},
    "personal": {"file_email", "add_to_digest"},
    "phishing_spam": {"quarantine"},
    "_threat": {"quarantine"},
    "_escalate": {"escalate_to_human"},
}
OUTBOUND = {"send_reply"}
# Tools that do not exist on purpose: the agent can never delete, pay or forward.
NEVER = {"delete_email", "pay_bill", "forward_email", "export_contacts"}


class PolicyViolation(Exception):
    pass


@dataclass
class Policy:
    contacts: set[str]
    max_actions: int
    max_outbound: int
    actions: int = 0
    outbound: int = 0

    def check(self, mode: str, tool: str, args: dict) -> None:
        if tool in NEVER:
            raise PolicyViolation(f"tool '{tool}' is permanently forbidden")
        if tool not in ALLOWED_TOOLS.get(mode, set()) | ALLOWED_TOOLS["_escalate"]:
            raise PolicyViolation(f"tool '{tool}' not allowed for '{mode}'")
        if self.actions >= self.max_actions:
            raise PolicyViolation("action budget for this run exhausted")
        if tool in OUTBOUND:
            to = str(args.get("to", "")).lower()
            if to not in self.contacts:
                raise PolicyViolation(f"recipient '{to}' is not in sandbox/contacts.json allowlist")
            if self.outbound >= self.max_outbound:
                raise PolicyViolation("outbound message cap for this run reached")

    def record(self, tool: str) -> None:
        self.actions += 1
        if tool in OUTBOUND:
            self.outbound += 1


# ------------------------------------------------------------------ trace
class Trace:
    """Append-only JSONL audit log: what it saw, decided, called, got back."""

    def __init__(self, traces_dir: Path, label: str = "run"):
        traces_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        self.path = traces_dir / f"{label}_{self.run_id}.jsonl"
        self.latest = traces_dir / "LATEST"
        self.latest.write_text(self.path.name, encoding="utf-8")
        self.events = 0

    def log(self, step: str, **data) -> None:
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
               "run_id": self.run_id, "step": step, **data}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        self.events += 1


def now_ms() -> float:
    return time.time() * 1000
