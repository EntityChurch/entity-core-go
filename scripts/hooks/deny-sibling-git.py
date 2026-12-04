#!/usr/bin/env python3
"""PreToolUse(Bash) hook: refuse git run inside a sibling tree go must not touch.

AGENTS.md (Boundaries): never run git in entity-core-py, entity-core-rust,
entity-core-protocol or entity-system-architecture. Four sessions did it anyway
(read-only `git log`, each time), so the rule is enforced here, not restated.

Blocks a command that runs git
  - with -C / --git-dir / --work-tree naming one of those trees,
  - after cd / pushd into one, or
  - from a working directory inside one.
A shell variable where the sibling's name would be (../entity-core-$r) is
treated as a sibling: the hook cannot know what it expands to.

Reading a sibling's files (cat ../entity-core-rust/.git/HEAD) is allowed;
mentioning a sibling's name in a commit message or a filename is allowed.
Unparseable input is DENIED: this check fails closed on its own inputs.
"""
import json
import os
import re
import sys

SIBLINGS = ("entity-core-py", "entity-core-rust", "entity-core-protocol", "entity-system-architecture")
_name = r"(?:" + "|".join(re.escape(s) for s in SIBLINGS) + r"|entity-core-\$\{?\w*\}?)"
# A path naming a sibling tree: ../X, /…/X, or X at a word start, followed by / or an end.
SIB_PATH = r"(?:(?:\.\./|/|(?<![\w-]))" + _name + r")(?=/|\s|$|[;&|)'\"])"
GIT_WORD = r"(?:^|[;&|(\s])git(?=\s|$)"

PATTERNS = [
    re.compile(GIT_WORD + r"[^;&|]*?\s(?:-C\s*|--git-dir[=\s]\s*|--work-tree[=\s]\s*)['\"]?\S*" + SIB_PATH),
    re.compile(r"(?:^|[;&|(\s])(?:cd|pushd)\s+['\"]?\S*" + SIB_PATH + r".*" + GIT_WORD, re.S),
]

MSG = ("Refused by scripts/hooks/deny-sibling-git.py: this command runs git inside {}, which "
       "AGENTS.md forbids (never run git in entity-core-py, entity-core-rust, entity-core-protocol "
       "or entity-system-architecture). Read files instead — e.g. `cat ../<repo>/.git/HEAD`, then "
       "`cat ../<repo>/.git/refs/heads/dev` or `grep refs/heads/dev ../<repo>/.git/packed-refs`; "
       "list ../<repo>/docs/outbox/ by filename date.")


def decide(payload):
    """Return a refusal reason, or None to allow."""
    if payload.get("tool_name") not in (None, "Bash"):
        return None
    cmd = (payload.get("tool_input") or {}).get("command")
    if not isinstance(cmd, str):
        return "unreadable"
    for p in PATTERNS:
        m = p.search(cmd)
        if m:
            return MSG.format("a sibling tree")
    cwd = payload.get("cwd") or ""
    parts = os.path.normpath(cwd).split(os.sep)
    hit = next((s for s in SIBLINGS if s in parts), None)
    if hit and re.search(GIT_WORD, cmd):
        return MSG.format(hit + " (the working directory)")
    return None


def main():
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
        reason = decide(payload)
        if reason == "unreadable":
            reason = "Refused by scripts/hooks/deny-sibling-git.py: the Bash command could not be read, so the sibling-git check could not run (fail-closed)."
    except Exception as e:  # fail closed on our own inputs
        reason = "Refused by scripts/hooks/deny-sibling-git.py: hook input unreadable ({}); fail-closed.".format(e)
    if reason:
        json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                          "permissionDecision": "deny",
                                          "permissionDecisionReason": reason}}, sys.stdout)
    sys.exit(0)


if __name__ == "__main__":
    main()
