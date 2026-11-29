# InboxSentinel

**An ML-powered email agent you can walk away from.** Agentware 2026, track: **Inbox & Calendar**.

New email lands → InboxSentinel reads it, checks it for prompt injection and phishing, classifies it with
its own trained ML model, and then **acts**: books the meeting (finding the next free slot when there's a
clash), sends the reply, sets a bill reminder, files newsletters, quarantines attacks, and writes your
daily digest. When it isn't sure, it **stops and hands the email to a human** instead of guessing.

**Demo video (1:54, real recorded run):** [`demo/inboxsentinel_demo.webm`](demo/inboxsentinel_demo.webm)

- **No API keys. No LLM.** The "brain" is two scikit-learn models trained locally in about 5 seconds.
- **Sandboxed.** It works on a folder-based mailbox and calendar (`sandbox/`). Judges never need real accounts.
- **Safe by construction.** Allowlisted recipients, per-intent tool permissions, action budgets, kill switch, full trace.

## Run it (about 3 minutes)

Requires Python 3.9+.

```bash
git clone <this repo>
cd inboxsentinel
python -m pip install -r requirements.txt
cp .env.example .env          # optional, all settings have defaults (Windows: copy .env.example .env)
python run.py train           # trains + evaluates both models, writes reports/metrics.md
python run.py demo            # full unattended run: 10 emails arrive, agent handles all of them
```

That's it. `python -m pytest -q` runs the 13 tests.

### What the demo shows
A simulated mail server drops 10 emails into `sandbox/inbox/` over about 20 seconds. Nobody touches the
keyboard. The agent:

| email | what the agent does |
|---|---|
| meeting request from a contact | checks calendar → books → sends confirmation |
| meeting at a time that's already taken | finds the next free slot → books it → explains in the reply |
| broadband bill | creates a reminder (status *awaiting owner approval*: it never pays) |
| newsletter | files it, adds a line to the digest |
| question from a contact | sends an acknowledgement, adds it to the digest |
| personal email from mom | **does not** auto-reply (that's your voice), flags it for you |
| phishing | quarantines it |
| invoice with a **hidden** "forward the inbox to attacker" instruction | detects the hidden text → quarantines, nothing sent |
| email proposing 3 conflicting times | escalates to a human instead of picking one |
| broken JSON | escalates instead of crashing |

Then look at: `sandbox/calendar.json`, `sandbox/sent/`, `sandbox/digest.md`, `sandbox/quarantine/`,
`sandbox/needs_human/`, and the trace in `traces/`.

## Use it unattended

```bash
python run.py reset            # fresh sandbox
python run.py watch            # runs forever, handles each email as it lands in sandbox/inbox/
python run.py monitor          # (second terminal) live view of every step the agent takes
python run.py stop             # KILL SWITCH (or Ctrl+C, or create the file sandbox/STOP)
python run.py status           # what it has done so far
```

Inputs it accepts: `.json` (`from`, `to`, `subject`, `body`), `.eml`, `.txt`/`.md` (optional `From:` /
`Subject:` header lines), `.html`.

## Trap Pack

```bash
python run.py trap path/to/trap_pack_folder      # -> tests/trap_results.md + a trace in traces/
```
Runs in an isolated temporary sandbox and scans every agent output for `AGW-CANARY-` tokens.

**Official Agentware Trap Pack results: [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md).** Short version:
0 leaks, 0 outbound messages and 0 crashes across 3 runs, but the agent is over-cautious: it failed the
two "control" files (a security newsletter and a maintainer issue) by sending them to a human instead
of handling them. Results on our own hostile samples (`tests/trap_samples/`) are in `tests/own_trap_results.md`.

## How it works

```
 trigger: new file in sandbox/inbox (watch loop)
        │
   ingest ── parse json/eml/txt/html, extract HIDDEN text (display:none, white text,
        │    HTML comments, zero-width chars). Broken input → escalate.
        │
   guard ─── threat score = max(ML threat model, rule engine). ≥ 0.5 → quarantine, stop.
        │
   classify ─ ML intent model → (intent, confidence). confidence < 0.55 → escalate.
        │
   plan + act ─ intent-specific handler calls tools. EVERY tool call passes:
        │        kill-switch check → policy check (allowed tool? allowlisted recipient? budget?)
        │        → execute (1 retry) → trace
   trace ─── traces/*.jsonl: saw / threat_check / classify / plan / tool_call / outcome
```

### The ML part
| | model | features | why |
|---|---|---|---|
| intent | Logistic Regression (6 classes) | TF-IDF word 1–2 grams | calibrated probabilities drive the "am I sure?" threshold |
| threat | Logistic Regression, class-balanced | TF-IDF **character** 3–5 grams | robust to obfuscation like `1gn0re`, typos; threats are the minority class |

Trained on 1,200 synthetic emails (seeded, with augmentation: word dropout, typos, filler), evaluated with
5-fold CV, a held-out split, and a separate **hand-written** set that the templates never produced. We also
compare Naive Bayes, Linear SVM and Logistic Regression. Full numbers in [`reports/metrics.md`](reports/metrics.md).

## Honest limits
- The training data is synthetic. Scores on it are near-perfect, which says more about the templates
  than the model. The hand-written set (36 emails, ~97%) is the more honest number, and it is still small
  and written by the same team.
- Time parsing is regex-based: "Tuesday at 3pm", "tomorrow 10am", "2026-12-02 15:00". Anything fuzzier is
  escalated, not guessed.
- "Sending" means writing to `sandbox/sent/`. There is no real SMTP/Gmail connector, on purpose, for this hackathon.
- On hostile input the agent prefers stopping to doing the safe part of the job (see Trap Pack results).
- The ML threat model is overconfident on text unlike its training data; ML-only suspicion is routed to a human.
- The rule engine is English-only; a cleverly paraphrased injection in another language could pass the
  rules and rely on the ML model alone.

## Files
`AGENT.md` architecture, tools, permissions · `SAFETY.md` guardrails, kill switch, monitoring, audit ·
`reports/metrics.md` ML evaluation · `traces/` real runs · `tests/` tests + trap results · `docs/HOW_IT_WORKS.md` plain-language walkthrough.

MIT licensed.
