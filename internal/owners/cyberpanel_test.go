package owners

import (
	"reflect"
	"strings"
	"testing"
)

// D-47: CyberPanel's database answers zones with the account they were
// created for (Z), websites with their owner (W) and child domains with
// their website's owner (C). A website's current owner wins: CyberPanel's
// "modify website" changes the website's owner, not its zone's admin_id.
func TestParseCyberPanel(t *testing.T) {
	out := strings.Join([]string{
		"Z\texample.net\tadmin",           // the zone was made by admin ...
		"W\texample.net\tpdnslabowner",    // ... the website now belongs to pdnslabowner
		"Z\texample.org\tpdnslabowner",    // a child domain's own zone
		"C\texample.org\tpdnslabowner",    //
		"Z\thostingsimple.com\tadmin",     // a zone with no website
		"W\tsub.hostingsimple.com\talice", // a subdomain website (its records are in the parent zone)
		"C\tExample.COM.\tbob",            // case and trailing dot
		"Z\tbad name.example\tadmin",      // skipped: not a domain
		"Z\tbad.example\tuser with space", // skipped: not a user the agent passes on
		"",
	}, "\n")
	m, st, err := ParseCyberPanel([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"example.net": "pdnslabowner", "example.org": "pdnslabowner", "hostingsimple.com": "admin",
		"sub.hostingsimple.com": "alice", "example.com": "bob",
	}
	if !reflect.DeepEqual(m, want) || st.Skipped != 2 || st.Entries != 5 {
		t.Fatalf("got %v %+v", m, st)
	}
	// What the export holds, the owner file parser reads back.
	text := Format(m)
	back, bst := Parse(text)
	if !reflect.DeepEqual(back, want) || bst.Skipped != 0 {
		t.Fatalf("round trip %v %+v:\n%s", back, bst, text)
	}
	if !strings.HasPrefix(string(text), "# ") {
		t.Fatal("no header line")
	}
}

func TestParseCyberPanelRefusesOtherOutput(t *testing.T) {
	for _, out := range []string{"ERROR 1045 (28000): Access denied\n", "Z\texample.net\n", "X\texample.net\tadmin\n"} {
		if _, _, err := ParseCyberPanel([]byte(out)); err == nil {
			t.Errorf("accepted %q", out)
		}
	}
	if m, _, err := ParseCyberPanel(nil); err != nil || len(m) != 0 {
		t.Fatalf("empty: %v %v", m, err)
	}
}

func TestDetectCyberPanel(t *testing.T) {
	if got := Detect("cyberpanel", t.TempDir()); got != "/var/lib/paneldns-agent/owners/domainowners" {
		t.Fatalf("Detect = %q", got)
	}
}
