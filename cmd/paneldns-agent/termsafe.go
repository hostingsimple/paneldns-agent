package main

import (
	"io"
	"unicode/utf8"
)

// termSafe passes on what a child run as the agent user prints (--check as
// root, enrol's self-check) with every control character a terminal acts
// on shown as "?": C0 controls but tab and newline (ESC starts the escape
// sequences that move the cursor, rewrite lines, set the window title or
// the clipboard), DEL, C1 controls (U+0080 to U+009F, CSI among them) and
// bytes that are not UTF-8 (a raw 0x9B is CSI on an 8-bit terminal). The
// child runs as a user that may be compromised, and what it prints lands in
// root's terminal; the text it reports (zone names, PanelDNS's reasons,
// file errors) comes from places root doesn't control either.
type termSafe struct {
	w    io.Writer
	rest []byte // an incomplete UTF-8 sequence at the end of the last write
}

func newTermSafe(w io.Writer) *termSafe { return &termSafe{w: w} }

// Write implements io.Writer. It reports len(p) written when the
// underlying writer took the cleaned text.
func (t *termSafe) Write(p []byte) (int, error) {
	buf := append(t.rest, p...)
	out := make([]byte, 0, len(buf))
	for len(buf) > 0 {
		if !utf8.FullRune(buf) {
			break // the rest of the sequence comes with the next write
		}
		r, n := utf8.DecodeRune(buf)
		switch {
		case r == utf8.RuneError && n == 1:
			out = append(out, '?')
		case r == '\n' || r == '\t':
			out = append(out, byte(r))
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			out = append(out, '?')
		default:
			out = append(out, buf[:n]...)
		}
		buf = buf[n:]
	}
	t.rest = append(t.rest[:0:0], buf...)
	if _, err := t.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
