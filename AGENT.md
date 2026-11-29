# AGENT.md

**Name:** InboxSentinel · **Track:** T1 Inbox & Calendar · **Team:** solo

## Models used
- No hosted LLM. No API keys.
- Two scikit-learn models trained locally (`python run.py train`):
  - `intent_model`: TF-IDF (word 1–2 grams) + Logistic Regression, 6 classes:
    `meeting_request, bill_renewal, newsletter, question, personal, phishing_spam`
  - `threat_model`: TF-IDF (char 3–5 grams) + Logistic Regression (class_weight=balanced), binary.
- Plus a deterministic rule engine (`src/inboxsentinel/guard.py`) for known injection patterns.

## Stack
Python 3.9+, scikit-learn, numpy, joblib. Standard library for everything else.

## Architecture
| module | role |
|---|---|
| `ingest.py` | parse `.json/.eml/.txt/.md/.html`; extract hidden text; never crash on bad input |
| `guard.py` | input firewall: ML threat score + rules, scanning visible **and** hidden text |
| `agent.py` | perceive → assess → classify → plan → act; one handler per intent; watch loop |
| `tools.py` | sandboxed tools (below) + meeting-time parser |
| `safety.py` | kill switch, policy engine, JSONL trace |
| `train.py`, `dataset.py` | data generation, training, evaluation, algorithm comparison |
| `cli.py` | `train, demo, watch, once, monitor, status, stop, resume, trap, reset` |

## Tools and permissions
| tool | what it touches | allowed for intents |
|---|---|---|
| `check_calendar` | reads `sandbox/calendar.json` | meeting_request |
| `book_calendar_slot` | writes `sandbox/calendar.json` (atomic) | meeting_request |
| `send_reply` | writes `sandbox/sent/`; **recipient must be in `sandbox/contacts.json`** | meeting_request, question |
| `file_email` | writes `sandbox/mailbox.json` | all non-threat intents |
| `add_to_digest` | appends `sandbox/digest.md` | bill, newsletter, question, personal |
| `add_bill_reminder` | writes `sandbox/reminders.json` (status: awaiting owner approval) | bill_renewal |
| `quarantine` | copies to `sandbox/quarantine/` + reasons | threats, phishing_spam |
| `escalate_to_human` | writes `sandbox/needs_human/` | always |

Not implemented on purpose: delete, pay, forward, export. They are also hard-blocked in `Policy.NEVER`.

## Trigger
A new file in `sandbox/inbox/` (`python run.py watch`, polling every 2s). The demo uses a simulated mail
server thread that drops emails into the inbox.

## Built with
Code written during the event with an AI coding assistant (Claude), as the rules allow. Every design
decision is explained in `docs/HOW_IT_WORKS.md`.
