package main

import (
	"reflect"
	"testing"
)

func TestReorderFlags(t *testing.T) {
	in := []string{"./gno/demo/safe_vault", "--seed", "42", "--runs=64", "--auto-synth"}
	got := reorderFlags(in)
	want := []string{"--seed", "42", "--runs=64", "--auto-synth", "./gno/demo/safe_vault"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reorderFlags(%v) = %v, want %v", in, got, want)
	}
}
