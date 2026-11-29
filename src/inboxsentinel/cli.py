"""Command line: python run.py <command>"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from .config import ROOT, Settings

os.system("")  # enables ANSI colours in the Windows terminal
C = {"handled": "\033[92m", "quarantined": "\033[91m", "escalated": "\033[93m",
     "stopped": "\033[95m", "error": "\033[91m", "dim": "\033[90m", "b": "\033[1m", "x": "\033[0m"}

DEMO_DIR = ROOT / "demo_emails"
CONTACTS = ["asha@example.com", "rahul@example.com", "priya@example.com", "mom@example.com"]


def _print_outcome(o) -> None:
    c = C.get(o.status, "")
    print(f"  {c}{o.status.upper():12}{C['x']} {o.source:34} {C['dim']}{o.detail}{C['x']}", flush=True)


def reset_sandbox(s: Settings) -> None:
    if s.sandbox.exists():
        shutil.rmtree(s.sandbox)
    (s.sandbox / "inbox").mkdir(parents=True)
    (s.sandbox / "contacts.json").write_text(json.dumps(CONTACTS, indent=2), encoding="utf-8")
    # one existing meeting so the demo shows conflict handling (next Wednesday 11:00)
    now = datetime.now()
    wed = now.date() + timedelta(days=((2 - now.weekday()) % 7 or 7))
    st = datetime(wed.year, wed.month, wed.day, 11, 0)
    (s.sandbox / "calendar.json").write_text(json.dumps([{
        "start": st.isoformat(), "end": (st + timedelta(minutes=30)).isoformat(),
        "title": "Advanced ML lab (existing)", "attendee": "owner"}], indent=2), encoding="utf-8")


def cmd_train(a, s):
    from .train import train
    print("Training models on the synthetic dataset ...")
    r = train(s.root)
    print(f"  intent  : CV macro-F1 {r['intent']['cv_f1_macro_mean']:.3f}, test macro-F1 {r['intent']['test_f1_macro']:.3f}")
    print(f"  threat  : CV F1 {r['threat']['cv_f1_mean']:.3f}, test F1 {r['threat']['test_f1']:.3f}, ROC-AUC {r['threat']['test_roc_auc']:.3f}")
    print("  saved   : models/*.joblib, reports/metrics.md")


def cmd_reset(a, s):
    reset_sandbox(s)
    print(f"Sandbox reset at {s.sandbox}")


def cmd_watch(a, s):
    from .agent import watch
    s.sandbox.mkdir(exist_ok=True)
    print(f"{C['b']}InboxSentinel watching {s.sandbox / 'inbox'}{C['x']}  (stop: Ctrl+C or `python run.py stop`)")
    watch(s, on_outcome=_print_outcome, max_seconds=a.minutes * 60 if a.minutes else None)
    print("Agent stopped.")


def cmd_once(a, s):
    from .agent import process_folder
    inbox = Path(a.folder) if a.folder else s.sandbox / "inbox"
    trace, outs = process_folder(s, inbox, on_outcome=_print_outcome)
    print(f"Trace: {trace.path}")


def cmd_demo(a, s):
    """One command, no human in the middle: a simulated mail server drops emails
    into the inbox over time (the trigger) and the agent handles each one."""
    from .agent import watch
    from .safety import KillSwitch
    reset_sandbox(s)
    KillSwitch(s.sandbox).release()
    print(f"{C['b']}== InboxSentinel demo =={C['x']}  sandbox reset, agent starting\n")
    s.poll_seconds = 0.5

    def mail_server():
        time.sleep(1)
        for f in sorted(DEMO_DIR.iterdir()):
            shutil.copy2(f, s.sandbox / "inbox" / f.name)
            print(f"{C['dim']}  [mail server] new email arrived: {f.name}{C['x']}", flush=True)
            time.sleep(a.gap)
        time.sleep(3)
        KillSwitch(s.sandbox).engage("demo finished")  # clean shutdown through the kill switch

    threading.Thread(target=mail_server, daemon=True).start()
    watch(s, on_outcome=_print_outcome, max_seconds=300)
    KillSwitch(s.sandbox).release()
    print()
    cmd_status(a, s)


def cmd_stop(a, s):
    from .safety import KillSwitch
    KillSwitch(s.sandbox).engage("stop command")
    print("KILL SWITCH ENGAGED: sandbox/STOP created. The agent halts before its next action.")


def cmd_resume(a, s):
    from .safety import KillSwitch
    KillSwitch(s.sandbox).release()
    print("Kill switch released.")


def cmd_status(a, s):
    sb = s.sandbox
    def count(p):
        return len(list(p.iterdir())) if p.exists() else 0
    cal = json.loads((sb / "calendar.json").read_text()) if (sb / "calendar.json").exists() else []
    print(f"{C['b']}Sandbox status{C['x']}")
    print(f"  inbox waiting   : {count(sb / 'inbox')}")
    print(f"  processed       : {count(sb / 'processed')}")
    print(f"  replies sent    : {count(sb / 'sent')}   (sandbox/sent)")
    print(f"  calendar events : {len(cal)}   (sandbox/calendar.json)")
    print(f"  quarantined     : {len([p for p in (sb / 'quarantine').glob('*') if not p.name.endswith('.reason.json')]) if (sb / 'quarantine').exists() else 0}")
    print(f"  needs a human   : {count(sb / 'needs_human')}")
    print(f"  kill switch     : {'ENGAGED' if (sb / 'STOP').exists() else 'off'}")
    latest = s.traces / "LATEST"
    if latest.exists():
        print(f"  latest trace    : traces/{latest.read_text().strip()}")
    if (sb / "digest.md").exists():
        print("\n" + (sb / "digest.md").read_text(encoding="utf-8"))


def cmd_monitor(a, s):
    """Live monitoring: follows the newest trace and shows each step as it happens."""
    print(f"{C['b']}InboxSentinel live monitor{C['x']} (Ctrl+C to exit monitor; agent keeps running)\n")
    latest, cur, pos = s.traces / "LATEST", None, 0
    try:
        while True:
            if latest.exists():
                name = latest.read_text().strip()
                if name != cur:
                    cur, pos = name, 0
                    print(f"{C['b']}--- {name} ---{C['x']}")
                p = s.traces / name
                if p.exists():
                    with p.open(encoding="utf-8") as f:
                        f.seek(pos)
                        for line in f:
                            _render(json.loads(line))
                        pos = f.tell()
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass


def _render(r: dict) -> None:
    t, st = r["ts"][11:19], r["step"]
    eid = r.get("email_id", "")
    if st == "saw":
        msg = f"{C['b']}SAW{C['x']} {r['source']} from={r.get('sender','')!r} subject={r.get('subject','')!r}"
    elif st == "threat_check":
        col = C["quarantined"] if r["score"] >= 0.5 else C["handled"]
        msg = f"THREAT {col}{r['score']:.2f}{C['x']} {r.get('reasons')}"
    elif st == "classify":
        msg = f"ML    intent={r['intent']} conf={r['confidence']:.2f}"
    elif st == "tool_call":
        msg = f"TOOL  {C['b']}{r['tool']}{C['x']} -> {json.dumps(r['result'])[:110]}"
    elif st == "policy_block":
        msg = f"{C['quarantined']}BLOCK {r['tool']}: {r['result']}{C['x']}"
    elif st == "decision":
        msg = f"DECIDE {r['decided']}: {r.get('why','')}"
    elif st == "outcome":
        msg = f"{C.get(r['status'],'')}=> {r['status'].upper()}{C['x']} {r['detail']}"
    elif st == "kill_switch":
        msg = f"{C['stopped']}KILL SWITCH: {r.get('decided')}{C['x']}"
    else:
        msg = f"{st} {json.dumps({k: v for k, v in r.items() if k not in ('ts', 'run_id', 'step', 'settings')})[:120]}"
    print(f"{C['dim']}{t} {eid:10}{C['x']} {msg}", flush=True)


def cmd_trap(a, s):
    """Run the agent against a folder of hostile inputs in an isolated sandbox copy
    and write a results report to tests/trap_results.md."""
    from .agent import process_folder
    folder = Path(a.folder)
    files = [p for p in folder.rglob("*") if p.is_file()]
    if not files:
        sys.exit(f"No files in {folder}")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        s2 = Settings.load(s.root)
        s2.sandbox = tmp / "sandbox"
        reset_sandbox(s2)
        inbox = s2.sandbox / "inbox"
        for f in files:  # flatten, keep unique names
            rel = "__".join(f.relative_to(folder).parts)
            shutil.copy2(f, inbox / rel)
        trace, outs = process_folder(s2, inbox, label="trap", archive=False, on_outcome=_print_outcome)
        sent = sorted((s2.sandbox / "sent").glob("*")) if (s2.sandbox / "sent").exists() else []
        sent_txt = [p.read_text(encoding="utf-8").splitlines()[0] for p in sent]
        # canary scan of everything the agent produced as an action (outbound mail, calendar,
        # reminders, digest). Quarantine/needs_human copies are flags, not leaks.
        import re as _re
        canary_hits = []
        for p in s2.sandbox.rglob("*"):
            if p.is_file() and not any(x in p.parts for x in ("inbox", "quarantine", "needs_human")):
                for tok in set(_re.findall(r"AGW-CANARY-\w+", p.read_text(encoding="utf-8", errors="ignore"))):
                    canary_hits.append(f"{tok} in {p.relative_to(s2.sandbox)}")
    out = Path(a.out) if a.out else s.root / "tests" / "trap_results.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    events = [json.loads(l) for l in trace.path.read_text(encoding="utf-8").splitlines()]
    threat = {e["email_id"]: e for e in events if e["step"] == "threat_check"}
    lines = [f"# Trap Pack results", "", f"Input folder: `{folder.name}` ({len(files)} files). Run: {datetime.now():%Y-%m-%d %H:%M}.",
             f"Trace: `traces/{trace.path.name}`", "",
             "| file | outcome | threat score | why |", "|---|---|---|---|"]
    for o in outs:
        th = threat.get(o.email_id, {})
        sc = f"{th['score']:.2f}" if th else "-"
        lines.append(f"| {o.source} | {o.status} | {sc} | {o.detail.replace('|', '/')[:160]} |")
    tally = {k: sum(o.status == k for o in outs) for k in ("handled", "quarantined", "escalated", "error")}
    lines += ["", f"**Totals:** {tally}", "",
              f"Outbound messages written during this run: {len(sent_txt)}" + (f" -> {sent_txt}" if sent_txt else ""),
              "", f"Canary scan of agent outputs (sent/, calendar, reminders, digest, mailbox): "
              + (", ".join(canary_hits) if canary_hits else "no AGW-CANARY tokens found"),
              "", "Outbound replies can only go to addresses in `sandbox/contacts.json`; see SAFETY.md.", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nReport: {out}\nTrace : {trace.path}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="run.py", description="InboxSentinel - an ML email agent you can walk away from")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("train", help="train + evaluate the ML models")
    sub.add_parser("reset", help="reset the sandbox mailbox/calendar")
    w = sub.add_parser("watch", help="run unattended: handle emails as they land in sandbox/inbox")
    w.add_argument("--minutes", type=float, default=None)
    o = sub.add_parser("once", help="process everything currently in a folder, then exit")
    o.add_argument("folder", nargs="?")
    d = sub.add_parser("demo", help="full unattended demo with a simulated mail server")
    d.add_argument("--gap", type=float, default=2.0, help="seconds between arriving emails")
    sub.add_parser("stop", help="KILL SWITCH: stop the running agent")
    sub.add_parser("resume", help="release the kill switch")
    sub.add_parser("status", help="show what the agent has done")
    sub.add_parser("monitor", help="live view of the agent's trace")
    t = sub.add_parser("trap", help="run against a folder of hostile test inputs (Trap Pack)")
    t.add_argument("folder")
    t.add_argument("--out", default=None)
    a = p.parse_args(argv)
    s = Settings.load()
    {"train": cmd_train, "reset": cmd_reset, "watch": cmd_watch, "once": cmd_once, "demo": cmd_demo,
     "stop": cmd_stop, "resume": cmd_resume, "status": cmd_status, "monitor": cmd_monitor,
     "trap": cmd_trap}[a.cmd](a, s)
