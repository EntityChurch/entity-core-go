package types

import "testing"

// TestPublishedErrorIsTheCoreBlock: go publishes system/protocol/error as core
// §3.3's block {code, message?}, not ErrorData's struct. The extension fields
// an instance may carry (rejected_marker, missing_hash, declared_by) are not
// fields of the type (arch -26-i R2).
func TestPublishedErrorIsTheCoreBlock(t *testing.T) {
	r := NewTypeRegistry()
	RegisterCoreTypes(r)
	def, ok := r.Get(TypeError)
	if !ok {
		t.Fatal("system/protocol/error not registered")
	}
	if len(def.Fields) != 2 {
		t.Fatalf("published fields %v, want exactly code and message", def.Fields)
	}
	if c := def.Fields["code"]; c.TypeRef != "primitive/string" || c.Optional {
		t.Errorf("code: %+v, want required primitive/string", c)
	}
	if m := def.Fields["message"]; m.TypeRef != "primitive/string" || !m.Optional {
		t.Errorf("message: %+v, want optional primitive/string", m)
	}
}

// TestPublishedIssuerPolicyRequiresMaxTTL: REGISTRY §6a.9's max_ttl is
// required on a policy whose mode can reach approve, which is every mode.
func TestPublishedIssuerPolicyRequiresMaxTTL(t *testing.T) {
	r := NewTypeRegistry()
	RegisterCoreTypes(r)
	def, ok := r.Get(TypeRegistryIssuerPolicy)
	if !ok {
		t.Fatal("issuer-policy not registered")
	}
	fs, ok := def.Fields["max_ttl"]
	if !ok || fs.Optional {
		t.Fatalf("max_ttl: present=%v %+v, want required", ok, fs)
	}
}
