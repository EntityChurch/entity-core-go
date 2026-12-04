package types

import "testing"

// TestMaxScopePresentEmptySurvivesStorage pins -41-A Z6 at the storage layer: a
// declared max_scope: [] (a ceiling that admits nothing) round-trips as a
// present, empty value through the manifest and the stored handler, and an
// absent one stays absent. Until 2026-11-30 both fields were omitempty, so a
// registered [] was dropped and read back as "undeclared".
func TestMaxScopePresentEmptySurvivesStorage(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []GrantEntry
	}{{"declared empty", []GrantEntry{}}, {"absent", nil}} {
		m, err := HandlerManifestData{Pattern: "app/x", MaxScope: tc.in}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		md, err := HandlerManifestDataFromEntity(m)
		if err != nil {
			t.Fatal(err)
		}
		h, err := HandlerData{Interface: "app/x", MaxScope: md.MaxScope}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hd, err := HandlerDataFromEntity(h)
		if err != nil {
			t.Fatal(err)
		}
		if (tc.in == nil) != (hd.MaxScope == nil) || len(hd.MaxScope) != 0 {
			t.Errorf("%s: stored max_scope = %#v (nil=%v), want nil=%v", tc.name, hd.MaxScope, hd.MaxScope == nil, tc.in == nil)
		}
	}
}
