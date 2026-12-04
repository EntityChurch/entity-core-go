package session

import "testing"

func TestSecureNamesExactlyTheSecureBindings(t *testing.T) {
	for name, want := range map[string]bool{
		ChannelECS:   true,
		ChannelTLS13: true,
		ChannelPlain: false,
		"":           false,
		"tls12":      false,
	} {
		if got := Secure(name); got != want {
			t.Errorf("Secure(%q) = %v, want %v", name, got, want)
		}
	}
}
