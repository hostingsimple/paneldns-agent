package main

import "testing"

// Review I-5: the --no-acl commands are pasted into a root shell, so a
// file name never becomes shell syntax.
func TestShellJoin(t *testing.T) {
	for _, tt := range []struct {
		argv []string
		want string
	}{
		{[]string{"/usr/bin/setfacl", "-m", "u:paneldns-agent:r", "/var/named/example.com.db"},
			"/usr/bin/setfacl -m u:paneldns-agent:r /var/named/example.com.db"},
		{[]string{"setfacl", "/var/named/$(reboot).db"}, "setfacl '/var/named/$(reboot).db'"},
		{[]string{"setfacl", "/var/named/a;b"}, "setfacl '/var/named/a;b'"},
		{[]string{"setfacl", "/var/named/it's\nx"}, "setfacl '/var/named/it'\\''s\nx'"},
		{[]string{"setfacl", ""}, "setfacl ''"},
	} {
		if got := shellJoin(tt.argv); got != tt.want {
			t.Errorf("shellJoin(%q) = %q, want %q", tt.argv, got, tt.want)
		}
	}
}
