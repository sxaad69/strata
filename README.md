# ⛏️ Strata — code archaeology for agent safety

**Entry for SubQ's Contextmaxxing Competition (#BuiltWithSavant).**
Best Coding Application / Best Agent Workflow.

AI agents now run shell commands in your repo. When something goes wrong,
the question is forensic: *when was the guard weakened, which commit
introduced the bypass, and did the audit trail catch it?* Retrieval can't
answer that — the evidence is spread across every file, every commit diff,
and every audit record, and the chain only appears when all of it is in
context at once.

Strata packs **(1) every file at HEAD, line-numbered, (2) the full git
history with every commit diff, and (3) agent audit trails**
(ApproveGuard / SandboxAudit JSONL) into **one SubQ Savant request**
(`subq-savant-1.4`, 4M-token context) and asks six forensic questions:
safety-posture timeline, bypass chains across files, introduced-when per
risk, audit-vs-code cross-check, dead guards, and the three fixes that
matter most — every claim cited as `file:line` + commit hash.

## How Savant is used

Savant is the archaeologist; nothing else can substitute. A short-context
model with retrieval sees fragments and cannot trace a bypass chain that
spans a guard removed in commit A, a helper added in commit B, and an
approved command in the audit log. Strata sends the whole evidence pack in
a single streaming `/v1/chat/completions` request to
`https://api.subq.ai/v1` (temperature omitted = 1, `reasoning_effort`
configurable, `max_tokens` 32768). A deterministic local engine (risk
scan, hash-chain audit verification, timeline) builds and sanity-checks
the evidence pack with no API key, so the pack is verified before Savant
ever sees it.

Verified pack sizes (local engine, 17 Dec 2026):

| Repo | Files | Commits | Est. tokens in one pack |
|---|---|---|---|
| ApproveGuard (+ demo audit trail) | 47 | 6 | 162,989 |
| Flask (pallets/flask) | 137 | 5,566 | 807,696 |

## Live dig (18 Dec 2026)

One Savant request over ApproveGuard (47 files, 6 commits, demo audit
trail): **233,252 prompt tokens, 21,856 completion tokens** — full report
in [`examples/dig-report.md`](examples/dig-report.md). Best findings,
each cited to `file:line` + commit:

- **Default install silences the headline context detection:** the
  post-tool hook writes session state under a default home, but the
  pre-tool hook only reads it when an env var is explicitly set — so in a
  default install the "npm run" context rules never see recent edits.
- **The append-only ledger guard documents its own bypass:** the commit
  that added append-only triggers also updated tests to drop the trigger
  before tampering.
- **An unexplained metric edit:** a calibration false-escalation rate
  changed in a commit whose diff contains no rule or scorer change.
- No commit in evidence weakened a production guard — Savant said
  "not in evidence" where the pack ran out, instead of guessing.

## Run it

```bash
# Local evidence pack + risk scan (no key needed)
python3 strata.py local /path/to/repo --audit audit.jsonl
python3 strata.py pack  /path/to/repo --audit audit.jsonl

# The dig: one Savant request over everything
export SUBQ_API_KEY=...   # from https://console.subq.ai/api-keys
python3 strata.py dig /path/to/repo --audit audit.jsonl \
  --question "When was approval first bypassable, and did the audit trail catch it?"

# Verify a hash-chained audit trail
python3 strata.py verify-audit audit.jsonl
```

Python 3.10+, standard library only. Tests: `python3 test_strata.py`.

## Honesty notes

- `examples/demo-audit.jsonl` is a **synthetic** 3-record demo trail,
  labelled as such in every record.
- Local findings are pattern hits for triage, not confirmed
  vulnerabilities; Savant's report must cite evidence or say
  "not in evidence".
- Built by Saad Suri, extending his ApproveGuard (agent command risk
  scoring) and SandboxAudit (hash-chained agent audit trails) projects.

MIT licensed.
