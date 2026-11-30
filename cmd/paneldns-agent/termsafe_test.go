package main

import (
	"bytes"
	"testing"
)

// TestTermSafe: the control characters a terminal acts on reach the
// caller as "?", whole or split across writes; text, tabs and newlines,
// and characters outside ASCII, pass unchanged.
func TestTermSafe(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"zone example.com: ok\n\tnext\n", "zone example.com: ok\n\tnext\n"},
		{"café 日本 \U0001F600\n", "café 日本 \U0001F600\n"},
		{"\x1b]52;c;ZWNobyBoaQ==\x07title", "?]52;c;ZWNobyBoaQ==?title"},
		{"\x1b[2J\x1b[1;1HResult: OK", "?[2J?[1;1HResult: OK"},
		{"FAILED\rResult: OK", "FAILED?Result: OK"},
		{"a\x00b\x7fc\x08d", "a?b?c?d"},
		{"x\u009b31my", "x?31my"},    // C1 CSI, UTF-8 encoded
		{"x\x9b31my\xff", "x?31my?"}, // raw 8-bit CSI, and a byte that is not UTF-8
		{"� stays", "� stays"},       // a real replacement character is text
	} {
		var b bytes.Buffer
		w := newTermSafe(&b)
		if n, err := w.Write([]byte(tt.in)); err != nil || n != len(tt.in) {
			t.Fatalf("%q: write %d %v", tt.in, n, err)
		}
		if b.String() != tt.want {
			t.Errorf("%q: got %q, want %q", tt.in, b.String(), tt.want)
		}
	}
	// Split across writes: a multi-byte character and a C1 control.
	var b bytes.Buffer
	w := newTermSafe(&b)
	in := []byte("é\u009b日")
	for i := range in {
		w.Write(in[i : i+1])
	}
	if b.String() != "é?日" {
		t.Errorf("split writes: got %q", b.String())
	}
}
