package hygiene

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSiblingGitHook drives scripts/hooks/deny-sibling-git.py, the PreToolUse
// hook that enforces AGENTS.md's "never run git in entity-core-py,
// entity-core-rust, entity-core-protocol or entity-system-architecture". Four
// sessions broke that rule with read-only `git log`; a note did not hold it,
// so a check does — and this test keeps the check honest: each refusal shape,
// each legitimate go command it must leave alone, and fail-closed input.
func TestSiblingGitHook(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatalf("python3 not found: the hook cannot run, and a hook that cannot run must not pass (%v)", err)
	}
	script := filepath.Join(repoRoot(t), "scripts", "hooks", "deny-sibling-git.py")
	run := func(stdin string) bool {
		cmd := exec.Command("python3", script)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("hook exited with error: %v", err)
		}
		return strings.Contains(string(out), `"permissionDecision": "deny"`)
	}
	payload := func(command, cwd string) string {
		b, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]string{"command": command}, "cwd": cwd})
		return string(b)
	}
	const goCwd = "/x/workspace/entity-core-go"
	for _, tc := range []struct {
		name, command, cwd string
		deny               bool
	}{
		{"the 2026-10-07 slip, variable form", `for r in rust py; do echo "$(git -C ../entity-core-$r log --oneline -1 dev)"; done`, goCwd, true},
		{"git -C rust", "git -C ../entity-core-rust log -1", goCwd, true},
		{"git -C absolute arch", "git -C /h/workspace/entity-system-architecture show HEAD", goCwd, true},
		{"cd protocol then git", "cd ../entity-core-protocol && git log -3", goCwd, true},
		{"subshell cd py", "(cd ../entity-core-py; git status)", goCwd, true},
		{"--git-dir", "git --git-dir=../entity-core-py/.git log", goCwd, true},
		{"cwd inside rust", "git log -1", "/x/workspace/entity-core-rust", true},
		{"the 2026-10-16 slip: git -C on a loop variable over sibling names", `cd /h/workspace && for r in entity-core-protocol entity-system-architecture entity-core-keystone; do git -C $r fetch -q; done`, goCwd, true},
		{"cd into a variable holding a sibling", `d=../entity-core-rust; cd "$d" && git status`, goCwd, true},
		{"git -C a loop variable over non-forbidden repos", `for r in entity-core-keystone; do git -C $r log -1; done`, goCwd, false},
		{"git in go", "git log --oneline -3", goCwd, false},
		{"reading a sibling's git files", "cat ../entity-core-rust/.git/HEAD", goCwd, false},
		{"sibling name in a filename and message", `git add docs/outbox/ROUTING-x-entity-core-rust-entity-core-py-y.md && git commit -m "to entity-core-rust"`, goCwd, false},
		{"listing a sibling, then git in go", "ls ../entity-core-rust/docs/outbox; git status", goCwd, false},
		{"not git", "go test ./...", goCwd, false},
	} {
		if got := run(payload(tc.command, tc.cwd)); got != tc.deny {
			t.Errorf("%s: deny=%v, want %v", tc.name, got, tc.deny)
		}
	}
	if !run("{not json") {
		t.Error("unparseable hook input must be denied (fail-closed)")
	}
}
