package hostprocess

import (
	"os"
	"sort"
)

// hostEnv is what a process takes from the host account (§4.4): PATH, HOME,
// USER, LANG, and TERM when it has a terminal. The bridge runs as the host
// account, so its own values for these four are the account's.
var hostEnv = []string{"PATH", "HOME", "USER", "LANG"}

// buildEnv is a process's whole environment: the host account's four, then
// every variable the request names (§4.4). The peer's own environment is never
// inherited. It returns the environment and the names the request gave, sorted.
func buildEnv(requested map[string]string, terminal *Terminal) (env, names []string) {
	vals := map[string]string{}
	for _, k := range hostEnv {
		if v, ok := os.LookupEnv(k); ok {
			vals[k] = v
		}
	}
	if terminal != nil && terminal.Term != "" {
		vals["TERM"] = terminal.Term
	}
	for k, v := range requested {
		vals[k] = v
		names = append(names, k)
	}
	sort.Strings(names)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+vals[k])
	}
	if names == nil {
		names = []string{}
	}
	return env, names
}

// osRefusal is an OS refusal to start a program (§4.2): the bridge's own
// domain error, carrying the OS's reason, never a capability denial.
type osRefusal struct{ err error }

func (e osRefusal) Error() string { return e.err.Error() }
