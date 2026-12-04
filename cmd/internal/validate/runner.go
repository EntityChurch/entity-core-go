package validate

import (
	"context"
	"fmt"
	"os"
	"time"
)

// progressOut is the stream where per-check progress lines are written. By
// default this is os.Stderr — silence during a long run is a worse UX than a
// few extra lines of output, and stderr keeps the JSON/text report on stdout
// uncontaminated. Tests may swap this to discard noise.
var progressOut = os.Stderr

// excludedSelectors mirrors the -exclude set so the progress stream can say
// which checks the report will drop. It is set before the run; Report.
// ExcludeCategories applies the same selectors to the scored output after.
// Selector forms match ExcludeCategories: a bare category ("serving_mode")
// or one check ("serving_mode.content_get_out_of_scope_404").
var excludedSelectors map[string]bool

// SetExcludedSelectors records the -exclude set for progress annotation.
func SetExcludedSelectors(sel map[string]bool) { excludedSelectors = sel }

// onlySelectors mirrors the -only set: when non-empty, every check it does not
// select is reported as excluded, so the progress stream agrees with the
// scored report.
var onlySelectors map[string]bool

// SetOnlySelectors records the -only set for progress annotation.
func SetOnlySelectors(sel map[string]bool) { onlySelectors = sel }

func isExcludedSelector(category, name string) bool {
	if len(onlySelectors) > 0 && !onlySelectors[category] && !onlySelectors[category+"."+name] {
		return true
	}
	if excludedSelectors == nil {
		return false
	}
	return excludedSelectors[category] || excludedSelectors[category+"."+name]
}

// CheckRunner implements the declare-then-run validation pattern.
// All checks are declared upfront via Declare, then executed via Run.
// Results returns all declared checks in declaration order — any that
// were declared but never run appear as FAIL automatically.
//
// This eliminates silent check skipping from early returns. Every
// declared check always produces a result in the report.
type CheckRunner struct {
	category   string
	declared   []string
	specRefs   map[string]string
	selfChecks map[string]bool
	results    map[string]CheckResult
	data       map[string]any
	gates      []string
	unscored   string // why no report holds this runner's results; "" when one does
}

// CheckOutcome is returned by check functions to indicate the result.
type CheckOutcome struct {
	severity Severity
	message  string
	details  any
}

// Severity exposes the outcome's severity so a caller that wraps a check
// can branch on the result — e.g. recording state for a later check only
// when the earlier one actually passed.
func (o CheckOutcome) Severity() Severity { return o.severity }

// NewCheckRunner creates a runner for the given validation category.
// unscoredKey carries, on a context, why the checks run under it are not
// scored: a connectivity run that only gates something else.
type unscoredKey struct{}

// unscored marks the checks run under ctx as streamed and never scored, with
// the reason. G-F-4: the -category preflight and the connectivity runs nested
// in other checks streamed PASS/FAIL lines that no report carries, so a peer
// without the NETWORK extension printed `FAIL connectivity.keepalive_ping_pong`
// above a summary with no such row (keystone K-29 §7).
func unscored(ctx context.Context, why string) context.Context {
	return context.WithValue(ctx, unscoredKey{}, why)
}

// newCheckRunnerCtx is NewCheckRunner for a category whose runs may be
// unscored: it labels each streamed line with the context's reason.
func newCheckRunnerCtx(ctx context.Context, category string) *CheckRunner {
	r := NewCheckRunner(category)
	if why, ok := ctx.Value(unscoredKey{}).(string); ok {
		r.unscored = why
	}
	return r
}

func NewCheckRunner(category string) *CheckRunner {
	return &CheckRunner{
		category:   category,
		specRefs:   make(map[string]string),
		selfChecks: make(map[string]bool),
		results:    make(map[string]CheckResult),
		data:       make(map[string]any),
	}
}

// Declare registers a check that must produce a result. Call this for
// every check before calling Run. Checks declared but never run appear
// as FAIL in Results().
func (r *CheckRunner) Declare(name, specRef string) {
	if _, exists := r.specRefs[name]; exists {
		panic(fmt.Sprintf("CheckRunner: check %q declared twice", name))
	}
	r.declared = append(r.declared, name)
	r.specRefs[name] = specRef
}

// DeclareSelf registers a check that never contacts the peer under test —
// an offline KAT, a pure ordering rule, a round-trip through our own codec.
//
// Use it for any check whose function does not take the peer client. The
// result still counts exactly as before; what changes is that the report can
// say whose code it measured. A self-check PASS in a run against rust is a
// statement about core-go, and until it is labelled, nothing in the output
// distinguishes it from a probe that actually reached the peer.
func (r *CheckRunner) DeclareSelf(name, specRef string) {
	r.Declare(name, specRef)
	r.selfChecks[name] = true
}

// Run executes a named check. The check must have been declared.
// Panics in fn are recovered and recorded as FAIL.
func (r *CheckRunner) Run(name string, fn func() CheckOutcome) {
	specRef, ok := r.specRefs[name]
	if !ok {
		panic(fmt.Sprintf("CheckRunner: Run(%q) but check was not declared", name))
	}
	if _, already := r.results[name]; already {
		panic(fmt.Sprintf("CheckRunner: Run(%q) called twice", name))
	}

	// Gate: a category may declare (via Gate) prerequisites that ALL
	// subsequent checks implicitly depend on. When a gate is unmet the
	// body is NOT invoked; the check records the propagated outcome —
	// Skip if a gate prerequisite was skipped (e.g. an optional handler is
	// absent), Block/Fail otherwise — the same semantics as an explicit
	// Require, applied to a whole trailing section so a category with many
	// independent behavioral roots skips uniformly instead of FAILing each
	// one against a handler that isn't there (S1).
	if len(r.gates) > 0 {
		if out, ok := r.Require(r.gates...); !ok {
			fmt.Fprintf(progressOut, "%-4s %s.%s (gated)%s\n", out.severity, r.category, name, r.unscoredMarker())
			r.results[name] = CheckResult{
				Category:  r.category,
				Name:      name,
				Severity:  out.severity,
				Message:   out.message,
				SpecRef:   specRef,
				Details:   out.details,
				SelfCheck: r.selfChecks[name],
			}
			return
		}
	}

	fmt.Fprintf(progressOut, "RUN  %s.%s\n", r.category, name)
	start := time.Now()

	var outcome CheckOutcome
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				outcome = FailCheck(fmt.Sprintf("panic: %v", rec))
			}
		}()
		outcome = fn()
	}()

	elapsed := time.Since(start)
	// A check the report will EXCLUDE still runs, and its progress line
	// still streams. That is how `FAIL serving_mode.content_get_out_of_scope_404`
	// scrolls past during a run that then reports 0 failures and exits 0 —
	// which reads as the report hiding a failure rather than as the check
	// being deliberately out of scope. It cost core-py a cycle and was
	// reported to us; annotate the line rather than suppressing it, since a
	// dropped line would hide a genuine failure whenever someone excludes a
	// whole category.
	marker := r.unscoredMarker()
	if isExcludedSelector(r.category, name) {
		marker = "  [excluded from scoring]"
	}
	fmt.Fprintf(progressOut, "%-4s %s.%s %s%s\n", outcome.severity, r.category, name, elapsed.Truncate(time.Millisecond), marker)

	r.results[name] = CheckResult{
		Category:  r.category,
		Name:      name,
		Severity:  outcome.severity,
		Message:   outcome.message,
		SpecRef:   specRef,
		Details:   outcome.details,
		ElapsedMs: elapsed.Milliseconds(),
		SelfCheck: r.selfChecks[name],
	}
}

// Passed returns true if the named check completed with Pass severity.
func (r *CheckRunner) Passed(name string) bool {
	result, ok := r.results[name]
	return ok && result.Severity == Pass
}

// OK returns true if the named check completed with Pass or Warn severity.
func (r *CheckRunner) OK(name string) bool {
	result, ok := r.results[name]
	return ok && (result.Severity == Pass || result.Severity == Warn)
}

// Require checks that all named dependencies succeeded (Pass or Warn).
// Returns a blocking outcome if any dependency failed or hasn't run.
// Usage: if out, ok := r.Require("dep1", "dep2"); !ok { return out }
func (r *CheckRunner) Require(deps ...string) (CheckOutcome, bool) {
	for _, dep := range deps {
		if r.OK(dep) {
			continue
		}
		// A dependency that was intentionally SKIPped (e.g. a hop-2 test
		// needing more peers than this run provides) makes the dependent
		// un-runnable too — that is the same skip propagating, NOT a
		// failure. Only a dependency that actually FAILed (or never ran)
		// blocks as Fail.
		if result, ok := r.results[dep]; ok && result.Severity == Skip {
			return CheckOutcome{
				severity: Skip,
				message:  fmt.Sprintf("skipped: prerequisite %s was skipped", dep),
			}, false
		}
		return BlockCheck(dep), false
	}
	return CheckOutcome{}, true
}

// Gate sets prerequisite checks that every SUBSEQUENT Run implicitly
// depends on, until changed or cleared (Gate() with no args). Use it for an
// optional-extension category (S1): run the handler-present check(s) first,
// then Gate on them — an absent handler makes the presence check SKIP, and
// every behavioral check Run afterward inherits that skip without invoking
// its body, so the whole category SKIPs instead of FAILing every
// independent behavioral root against a handler that isn't there. Checks
// that must run regardless belong before the Gate call.
func (r *CheckRunner) Gate(deps ...string) {
	r.gates = deps
}

// Store saves a value for retrieval by later checks.
func (r *CheckRunner) Store(key string, v any) {
	r.data[key] = v
}

// Load retrieves a stored value. Returns nil if the key was never stored.
func (r *CheckRunner) Load(key string) any {
	return r.data[key]
}

// Results returns all declared checks in declaration order. Checks that
// were declared but never run are included as FAIL.
func (r *CheckRunner) Results() []CheckResult {
	out := make([]CheckResult, 0, len(r.declared))
	for _, name := range r.declared {
		if result, ok := r.results[name]; ok {
			out = append(out, result)
		} else {
			out = append(out, CheckResult{
				Category:  r.category,
				Name:      name,
				Severity:  Fail,
				SpecRef:   r.specRefs[name],
				SelfCheck: r.selfChecks[name],
				Message:   "not reached (check was declared but never run)",
			})
		}
	}
	return out
}

// --- Outcome constructors ---

func PassCheck(msg string) CheckOutcome {
	return CheckOutcome{severity: Pass, message: msg}
}

func FailCheck(msg string) CheckOutcome {
	return CheckOutcome{severity: Fail, message: msg}
}

func WarnCheck(msg string) CheckOutcome {
	return CheckOutcome{severity: Warn, message: msg}
}

func SkipCheck(msg string) CheckOutcome {
	return CheckOutcome{severity: Skip, message: msg}
}

// BlockCheck indicates a check could not run because a dependency failed.
func BlockCheck(dep string) CheckOutcome {
	return CheckOutcome{severity: Fail, message: fmt.Sprintf("blocked: depends on %s", dep)}
}

// WithDetails attaches structured data to an outcome.
func (o CheckOutcome) WithDetails(d any) CheckOutcome {
	o.details = d
	return o
}

// unscoredMarker is the label a streamed line carries when no report will
// hold its result, so the line cannot be read as one the summary hides.
func (r *CheckRunner) unscoredMarker() string {
	if r.unscored == "" {
		return ""
	}
	return "  [not scored: " + r.unscored + "]"
}
