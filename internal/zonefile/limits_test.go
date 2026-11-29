package zonefile

import (
	"strings"
	"testing"
)

// Review L-10: $INCLUDE of the same file many times at each level is
// bounded by MaxIncludes per parse, not only by depth.
func TestParseCapsIncludes(t *testing.T) {
	files := map[string]string{
		"/z/a.db": strings.Repeat("$INCLUDE b.db\n", 20),
		"/z/b.db": strings.Repeat("$INCLUDE c.db\n", 20),
		"/z/c.db": "www 300 IN A 192.0.2.1\n",
	}
	read := func(name string) ([]byte, error) { return []byte(files[name]), nil }
	_, err := Parse([]byte("$INCLUDE a.db\n"), Options{Origin: "example.com", IncludeDir: "/z", ReadFile: read})
	if err == nil || !strings.Contains(err.Error(), "includes") {
		t.Fatalf("421 includes parsed: %v", err)
	}
	if _, err := Parse([]byte("$INCLUDE c.db\n$INCLUDE c.db\n"), Options{Origin: "example.com", IncludeDir: "/z", ReadFile: read}); err != nil {
		t.Fatal(err)
	}
}
