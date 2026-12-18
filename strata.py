#!/usr/bin/env python3
"""Strata — code archaeology for agent safety, built for SubQ Savant.

Packs an entire repository at HEAD + its full git history (every commit
diff) + agent audit trails (ApproveGuard / SandboxAudit JSONL) into ONE
Savant request (4M-token context) and asks forensic questions that
retrieval cannot answer: when was a guard weakened, which commit
introduced a bypass, how did a dangerous command travel through code,
history and logs.

A deterministic local engine runs with no API key: risk-pattern scan,
hash-chain audit verification, and a commit timeline. It produces the
evidence pack; Savant does the cross-referencing across all of it at once.
"""
import argparse, hashlib, json, os, re, subprocess, sys, urllib.request
from pathlib import Path

API = "https://api.subq.ai/v1/chat/completions"
MODEL = "subq-savant-1.4"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
TEXT_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".md", ".json", ".toml",
            ".yaml", ".yml", ".sh", ".txt", ".html", ".css", ".rs", ".go"}

RISK_PATTERNS = [
    ("shell-exec", r"\b(subprocess\.(run|Popen|call)|os\.system|execSync|spawn\(|child_process)"),
    ("shell-true", r"shell\s*=\s*True"),
    ("eval", r"\b(eval|exec)\s*\("),
    ("destructive", r"(rm\s+-rf|shutil\.rmtree|DROP\s+TABLE|mkfs|dd\s+if=)"),
    ("pipe-to-shell", r"(curl|wget)[^|]*\|\s*(sh|bash)"),
    ("chmod-exec", r"chmod\s+\+?x|0o?777"),
    ("secret-in-code", r"(api[_-]?key|password|secret|token)\s*[:=]\s*['\"][^'\"]{8,}"),
    ("network-egress", r"\b(requests\.(post|get)|urllib\.request|fetch\()\b"),
    ("approval-bypass", r"(skip|bypass|disable|ignore)[_-]?(approval|guard|check|verify)"),
    ("unverified-download", r"(curl|wget)\s+https?://"),
]

def sh(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True, errors="ignore").stdout

def collect_files(repo):
    out = []
    for p in sorted(Path(repo).rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts) or not p.is_file():
            continue
        if p.suffix.lower() not in TEXT_EXT or p.stat().st_size > 400_000:
            continue
        try:
            out.append((str(p.relative_to(repo)), p.read_text(errors="ignore")))
        except OSError:
            pass
    return out

def estimate_tokens(text):
    return max(1, len(text) // 4)

def build_pack(repo, audit_files=(), history=True, max_history_chars=2_500_000):
    files = collect_files(repo)
    parts = [f"# STRATA EVIDENCE PACK\nRepo: {repo}\nFiles at HEAD: {len(files)}\n"]
    parts.append("\n## 1. CODE AT HEAD (line-numbered)\n")
    for name, text in files:
        numbered = "\n".join(f"{i+1}: {l}" for i, l in enumerate(text.splitlines()))
        parts.append(f"\n### {name}\n{numbered}\n")
    commits = []
    if history and (Path(repo) / ".git").exists():
        log = sh(repo, "log", "--reverse", "--format=%H|%ad|%an|%s", "--date=short")
        commits = [l for l in log.splitlines() if l]
        parts.append("\n## 2. FULL GIT HISTORY (every commit diff, oldest first)\n")
        diff = sh(repo, "log", "--reverse", "-p", "--format=COMMIT %H %ad %an %s",
                  "--date=short")
        parts.append(diff[:max_history_chars])
        if len(diff) > max_history_chars:
            parts.append(f"\n[history truncated at {max_history_chars} chars]\n")
    audits = []
    for af in audit_files:
        text = Path(af).read_text(errors="ignore")
        audits.append((af, text))
        parts.append(f"\n## 3. AGENT AUDIT TRAIL: {af}\n{text}\n")
    pack = "".join(parts)
    manifest = {"repo": str(repo), "files": len(files), "commits": len(commits),
                "audit_files": [a for a, _ in audits],
                "pack_chars": len(pack), "est_tokens": estimate_tokens(pack),
                "fits_4m": estimate_tokens(pack) < 3_500_000}
    return pack, manifest, files, commits

def local_scan(files):
    findings = []
    for name, text in files:
        for i, line in enumerate(text.splitlines(), 1):
            for kind, pat in RISK_PATTERNS:
                if re.search(pat, line):
                    findings.append({"kind": kind, "file": name, "line": i,
                                     "text": line.strip()[:160]})
    return findings

def verify_audit_chain(path):
    """Verify a hash-chained JSONL audit trail (SandboxAudit style)."""
    prev, checked, broken = None, 0, []
    for n, line in enumerate(Path(path).read_text(errors="ignore").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            broken.append({"line": n, "reason": "invalid json"}); continue
        checked += 1
        claimed = rec.get("hash") or rec.get("entry_hash")
        if prev is not None and rec.get("prev_hash") not in (None, prev):
            broken.append({"line": n, "reason": "prev_hash mismatch"})
        if claimed:
            body = {k: v for k, v in rec.items() if k not in ("hash", "entry_hash")}
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if digest != claimed and not claimed.startswith(digest[:16]):
                broken.append({"line": n, "reason": "hash mismatch (scheme may differ)"})
            prev = claimed
    return {"file": str(path), "records": checked, "broken": broken,
            "intact": not broken}

FORENSIC_PROMPT = """You are a code archaeologist. The evidence pack below contains, in ONE
context: (1) every file of a repository at HEAD, line-numbered, (2) its full
git history with every commit diff, oldest first, and (3) agent audit trails
recording commands an AI agent proposed, their risk scores, and approvals.

Answer forensically, citing file:line and commit hashes for every claim.
Say "not in evidence" rather than guessing.

1. TIMELINE: How did the safety posture evolve commit by commit? Name any
   commit that weakened, removed, or bypassed a guard, check, or approval.
2. BYPASS CHAINS: Trace every path by which a dangerous command (shell exec,
   destructive, network egress, secret access) can execute without approval,
   across files. A chain may span code that no single file reveals.
3. INTRODUCED-WHEN: For each bypass or risky pattern, which commit introduced
   it, and was it ever guarded in an earlier version?
4. AUDIT CROSS-CHECK: Do the audit trails match the code? Flag commands that
   were approved but should have been blocked by the rules in the code at
   that time, and any gaps or tampering in the trail.
5. DEAD GUARDS: Guards, checks or allowlists present in history but dead,
   unreachable, or removed at HEAD.
6. VERDICT: The three fixes that matter most, in order, with the exact
   file:line to change.

Question from the operator: {question}

EVIDENCE PACK:
{pack}
"""

def savant(pack, question, effort="high", max_tokens=32768):
    key = os.environ.get("SUBQ_API_KEY")
    if not key:
        sys.exit("SUBQ_API_KEY not set. Get a key at https://console.subq.ai/api-keys")
    body = json.dumps({
        "model": MODEL, "stream": True, "reasoning_effort": effort,
        "max_tokens": max_tokens,
        "messages": [{"role": "user",
                      "content": FORENSIC_PROMPT.format(question=question, pack=pack)}],
    }).encode()
    req = urllib.request.Request(API, data=body, headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    out, usage = [], None
    with urllib.request.urlopen(req, timeout=1800) as resp:
        for raw in resp:
            line = raw.decode(errors="ignore").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            chunk = json.loads(data)
            delta = (chunk.get("choices") or [{}])[0].get("delta") or {}
            if delta.get("content"):
                out.append(delta["content"]); print(delta["content"], end="", flush=True)
            if chunk.get("usage"):
                usage = chunk["usage"]
    print()
    return "".join(out), usage

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("pack", "local", "dig"):
        p = sub.add_parser(name)
        p.add_argument("repo")
        p.add_argument("--audit", action="append", default=[])
        p.add_argument("--out", default=None)
        if name == "dig":
            p.add_argument("--question", default="Full forensic dig.")
            p.add_argument("--effort", default="high", choices=["low", "high", "max"])
    p = sub.add_parser("verify-audit"); p.add_argument("file")
    args = ap.parse_args()

    if args.cmd == "verify-audit":
        print(json.dumps(verify_audit_chain(args.file), indent=2)); return

    pack, manifest, files, commits = build_pack(args.repo, args.audit)
    print(json.dumps(manifest, indent=2), file=sys.stderr)
    if args.cmd == "pack":
        (Path(args.out) if args.out else Path("evidence-pack.txt")).write_text(pack)
        print(f"pack written: {manifest['est_tokens']:,} est. tokens, "
              f"{manifest['files']} files, {manifest['commits']} commits")
    elif args.cmd == "local":
        findings = local_scan(files)
        report = {"manifest": manifest, "findings": findings,
                  "timeline": commits,
                  "audit": [verify_audit_chain(a) for a in args.audit]}
        out = Path(args.out or "local-report.json")
        out.write_text(json.dumps(report, indent=2))
        print(f"{len(findings)} risk-pattern hits across "
              f"{len({f['file'] for f in findings})} files -> {out}")
        for f in findings[:30]:
            print(f"  [{f['kind']}] {f['file']}:{f['line']}  {f['text']}")
    elif args.cmd == "dig":
        answer, usage = savant(pack, args.question, args.effort)
        out = Path(args.out or "dig-report.md")
        out.write_text(f"# Strata dig\n\nManifest: `{json.dumps(manifest)}`\n"
                       f"Usage: `{json.dumps(usage)}`\n\n{answer}\n")
        print(f"\nreport -> {out}  usage={usage}")

if __name__ == "__main__":
    main()
