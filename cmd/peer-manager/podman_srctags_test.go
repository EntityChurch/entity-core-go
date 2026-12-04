package main

import (
	"reflect"
	"testing"
)

func TestSupersededSrcTags(t *testing.T) {
	listed := []string{
		"localhost/entity-core-py:src-aaa",
		"localhost/entity-core-py:src-bbb",
		"localhost/entity-core-py:latest",
		"localhost/entity-core-py:<none>",
	}
	got := supersededSrcTags(listed, "bbb")
	want := []string{"localhost/entity-core-py:src-aaa"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("drop = %v, want %v (HEAD's tag and non-src tags stay)", got, want)
	}
	if got := supersededSrcTags(listed, ""); got != nil {
		t.Errorf("with no HEAD sha nothing may be dropped, got %v", got)
	}
}
