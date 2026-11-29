package main

import (
	"regexp"
	"strings"
)

// plainArg needs no quoting in a POSIX shell.
var plainArg = regexp.MustCompile(`^[A-Za-z0-9@%_+=:,./-]+$`)

// shellJoin joins argv as a POSIX shell command line an admin can paste:
// every argument that isn't plain is single-quoted, so a file name with
// $(...), ";" or a newline stays one argument (review I-5).
func shellJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if plainArg.MatchString(a) {
			out[i] = a
		} else {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}
