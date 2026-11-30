package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// The write-back helper's zone read (D-44, the second review's R2-4).
// apply-writebacks runs as root, and re-reading the zone for its conflict
// check meant root parsing zone files, $INCLUDEs and named-compilezone's
// output, with the include allow-list checked by name. It now starts
// `paneldns-agent read-zone` as the agent user inside the agent service's
// own sandbox (agentCommand, as --check as root does, D-34), which reads
// the zone exactly as a push does and prints its canonical lines. Root
// only parses that JSON, capped, and compares one record set's hash.

// readZoneOutput is what read-zone prints: the zone's canonical lines.
type readZoneOutput struct {
	Lines []string `json:"lines"`
}

// changingMarker starts read-zone's error when the zone's files kept
// changing for the whole wait (writeback.ErrZoneChanging, D-46).
const changingMarker = "changing:"

// Caps on what the helper takes from the child.
const (
	maxReadZoneOutput = 4 * protocol.MaxZoneTextBytes
	maxReadZoneError  = 200
)

// zoneArgRe is the zone name the helper passes on: lower-case labels of
// letters, digits, "-" and "_" (a zone the panel's owner file lists).
var zoneArgRe = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// cmdReadZone is `paneldns-agent read-zone [--config FILE] ZONE`: the
// zone's canonical lines as JSON on stdout. Never as root: the helper
// starts it as the agent user, in the agent's sandbox.
func cmdReadZone(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("read-zone", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory (its zone list, D-45)")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: paneldns-agent read-zone [--config FILE] [--state-dir DIR] ZONE")
		return 2
	}
	if geteuid() == 0 {
		fmt.Fprintln(stderr, "read-zone runs as the agent user (apply-writebacks starts it in the agent's sandbox), never as root")
		return 1
	}
	zone := fs.Arg(0)
	if !zoneArgRe.MatchString(zone) || len(zone) > 253 {
		fmt.Fprintln(stderr, "read-zone: not a zone name")
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "read-zone:", err)
		return 1
	}
	src, err := newSource(cfg, *stateDir)
	if err != nil {
		fmt.Fprintln(stderr, "read-zone:", err)
		return 1
	}
	c, err := zoneReader(src)(context.Background(), zone)
	if errors.Is(err, writeback.ErrZoneChanging) {
		// The helper answers the edit conflict on this marker (D-46).
		fmt.Fprintln(stderr, "read-zone:", changingMarker, err)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "read-zone:", err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(readZoneOutput{Lines: c.Lines}); err != nil {
		fmt.Fprintln(stderr, "read-zone:", err)
		return 1
	}
	return 0
}

// parseReadZone turns the child's output into the zone the conflict check
// compares. Its error is the child's message, made safe and short: it
// reaches the edit's result (PanelDNS) and the helper's journal.
func parseReadZone(stdout, stderr []byte, runErr error) (*zonefile.Canonical, error) {
	if runErr != nil {
		msg := childMessage(stderr)
		if msg == "" {
			msg = childMessage([]byte(runErr.Error()))
		}
		if rest, ok := strings.CutPrefix(msg, changingMarker); ok {
			return nil, fmt.Errorf("%w (%s)", writeback.ErrZoneChanging, strings.TrimSpace(rest))
		}
		return nil, errors.New(msg)
	}
	var out readZoneOutput
	dec := json.NewDecoder(bytes.NewReader(stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, errors.New("the agent's zone read gave no zone")
	}
	return &zonefile.Canonical{Lines: out.Lines}, nil
}

// childMessage is the first line of b without its "read-zone: " prefix,
// control characters and invalid UTF-8 shown as "?", at most
// maxReadZoneError bytes.
func childMessage(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "read-zone:"))
	var out strings.Builder
	for i, r := range s {
		if out.Len() >= maxReadZoneError {
			out.WriteString("…")
			break
		}
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "�"):
			out.WriteByte('?')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			out.WriteByte('?')
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

// cappedBuffer keeps at most limit bytes and reports when there was more.
type cappedBuffer struct {
	bytes.Buffer
	limit int
	over  bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.Len()+len(p) > c.limit {
		c.over = true
		return 0, errors.New("output too large")
	}
	return c.Buffer.Write(p)
}
