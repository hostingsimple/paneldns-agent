package state

import (
	"encoding/json"
	"fmt"
	"os"
)

// Identity is identity.json, written at enrolment. It holds no secret.
type Identity struct {
	URL         string `json:"url"`
	SourceID    string `json:"source_id"`
	KeyID       string `json:"key_id"`
	ClusterName string `json:"cluster_name,omitempty"`
	SourceName  string `json:"source_name,omitempty"`
	EnrolledAt  int64  `json:"enrolled_at"`
	// NextKeyID is set while a confirmed rotation is being committed: the
	// server holds agent.key.next under this key id. A start that finds it
	// finishes the commit (cmd/paneldns-agent rotate.go).
	NextKeyID string `json:"next_key_id,omitempty"`
	// MLDSA is true once PanelDNS holds the ML-DSA-65 key in
	// agent-mldsa.key (D-50): from then on PanelDNS needs both signatures,
	// and a rotation replaces both keys.
	MLDSA bool `json:"mldsa,omitempty"`
}

// LoadIdentity reads identity.json.
func LoadIdentity(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	if err := json.Unmarshal(b, id); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if id.SourceID == "" || id.KeyID == "" {
		return nil, fmt.Errorf("%s: source or key id missing", path)
	}
	return id, nil
}

// Save writes identity.json (0600).
func (id *Identity) Save(path string) error {
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(b, '\n'), 0o600)
}
