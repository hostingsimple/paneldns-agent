package accounts

import "testing"

// Review L-12: a contact address is printable ASCII only; control
// characters and non-ASCII in the local part are refused.
func TestCleanEmailPrintableASCII(t *testing.T) {
	for _, bad := range []string{
		"a\x1b[31m@example.com", "a\x00b@example.com", "a\x7f@example.com", "a\vb@example.com",
		"\u00e9t\u00e9@example.com", "a\u200bb@example.com",
	} {
		if got := CleanEmail(bad); got != "" {
			t.Errorf("CleanEmail(%q) = %q, want refused", bad, got)
		}
	}
	for _, good := range []string{"john.doe@example.com", "a+tag@example.org", "o'brien@example.ie", "x_y-z@example.co.uk", "!#$%&*/=?^`{|}~@example.com"} {
		if got := CleanEmail(good); got != good {
			t.Errorf("CleanEmail(%q) = %q", good, got)
		}
	}
}
