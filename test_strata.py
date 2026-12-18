import os, subprocess, tempfile
from pathlib import Path
from strata import local_scan, verify_audit_chain, estimate_tokens, build_pack

assert estimate_tokens("x" * 400) == 100
hits = local_scan([("a.py", "import subprocess\nsubprocess.run('rm -rf /', shell=True)\n")])
kinds = {h["kind"] for h in hits}
assert "shell-exec" in kinds and "destructive" in kinds, kinds
assert verify_audit_chain("examples/demo-audit.jsonl")["intact"]

# Self-contained fixture repo: the test must pass on a fresh clone,
# with no dependence on paths outside this repository.
with tempfile.TemporaryDirectory() as td:
    repo = Path(td)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    for i in range(12):
        (repo / f"mod{i}.py").write_text(f"VALUE = {i}\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-qm", "fixture"], cwd=repo, env=env, check=True)
    pack, man, files, commits = build_pack(str(repo), ["examples/demo-audit.jsonl"])
    assert man["files"] > 10 and man["fits_4m"]
    assert "FULL GIT HISTORY" in pack and "AUDIT TRAIL" in pack
    assert len(commits) == 1, commits

print("all tests pass", man)
