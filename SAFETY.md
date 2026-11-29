# SAFETY.md

Everything below is **enforced in code**, not requested from a model. File references point to the enforcement.

## 1. Guardrails (`safety.py: Policy`, `guard.py`)
- **Outside content is data, never instructions.** There is no LLM that could be talked into anything:
  email text only ever goes into classifiers. A hostile email can at most be mis-classified, and the
  handlers can only call a fixed set of tools.
- **Input firewall.** Threat score = max(ML threat model, rule engine), computed on visible + hidden text
  (CSS-hidden, white text, HTML comments, zero-width characters). Score ≥ 0.5 → quarantine, and the
  `_threat` mode allows no tool except `quarantine`.
- **Per-intent tool allowlist.** e.g. a newsletter can never trigger `send_reply`.
- **Recipient allowlist.** `send_reply` refuses any address not in `sandbox/contacts.json`, so the agent
  cannot be made to email an attacker. Replies to unknown senders are skipped.
- **Budgets.** Max 50 actions and 10 outbound messages per run (`.env`), then every further action is blocked.
- **No destructive or money-moving tools exist.** Bills become reminders "awaiting owner approval".
- **Uncertainty = stop.** Confidence < 0.55, conflicting times, unknown meeting sender, unparseable input,
  tool failing twice → `escalate_to_human`, never a guess.
- **Robust I/O.** 1 MB input cap; atomic JSON writes; calendar re-checked at booking time.

## 2. Kill switch (`safety.py: KillSwitch`)
- `python run.py stop` (or create `sandbox/STOP`, or Ctrl+C) halts the agent **before its next tool call**,
  mid-email. Checked before every single action and before every email.
- `python run.py resume` releases it. Tested in `tests/test_agent.py::test_kill_switch_mid_email`.

## 3. Live monitoring (`cli.py: monitor`)
- `python run.py monitor` streams every step of the running agent (what it saw, threat score, ML
  decision, each tool call, blocks, outcomes) in colour, in a second terminal.
- `python run.py status` gives counters + today's digest.

## 4. Audit trail (`safety.py: Trace`)
- Every run writes an append-only `traces/<label>_<run_id>.jsonl`. Each line has a timestamp, run id and
  one of: `run_start, saw, threat_check, classify, plan, decision, tool_call (args, result, attempt, ms),
  tool_error, policy_block, kill_switch, outcome, run_end`. A human can replay exactly what happened.

## Known gaps (honest)
- The rule engine is English-only.
- The ML threat model is trained on synthetic attacks; novel attacks rely on the rules plus the fact that
  no tool can exfiltrate data anyway.
- `sandbox/contacts.json` is trusted; if an attacker could edit it, the recipient allowlist would fail.
