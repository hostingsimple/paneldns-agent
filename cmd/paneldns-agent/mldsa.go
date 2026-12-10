package main

import (
	"context"
	"os"

	"github.com/hostingsimple/paneldns-agent/internal/state"
)

// Hybrid signatures (D-50): every request is signed with Ed25519 and with
// ML-DSA-65 over the same bytes. A server enrolled with an agent before
// 1.1.0 has only the Ed25519 key; the updated agent adds the ML-DSA key
// itself, so nobody has to touch the server.

// geteuidMLDSA is os.Geteuid, replaced in tests.
var geteuidMLDSA = os.Geteuid

// ensureMLDSAKey creates agent-mldsa.key at the first start after an update
// from an agent that had none. Only the service user writes it: a key file
// written by root would be unreadable to the service, so a manual run as
// root leaves it to the service. Failures are logged; the agent keeps
// signing with Ed25519 alone until PanelDNS's cut-off.
func (a *agent) ensureMLDSAKey() {
	if a.pqKey != nil {
		return
	}
	if geteuidMLDSA() == 0 {
		a.log.Info("no ML-DSA-65 key yet; the paneldns-agent service creates it at its next start")
		return
	}
	key, err := state.GenerateMLDSAKey()
	if err == nil {
		err = state.WriteMLDSAKey(a.path(state.MLDSAKeyFile), key)
	}
	if err != nil {
		a.log.Warn("could not create the ML-DSA-65 key; requests are signed with Ed25519 only", "err", err)
		return
	}
	a.pqKey = key
	a.client.SetMLDSAKey(key)
	a.log.Info("created the ML-DSA-65 key; it is sent to PanelDNS after the next heartbeat", "file", a.path(state.MLDSAKeyFile))
}

// mldsaHeld is the engine's MLDSA hook, called after a heartbeat whose
// answer says whether PanelDNS holds this server's ML-DSA key. When it
// doesn't, the key is registered with POST /mldsa-key (signed with the
// Ed25519 key PanelDNS holds and with the new key, which proves the agent
// holds it). identity.json records the answer, so a rotation knows to
// replace both keys.
func (a *agent) mldsaHeld(ctx context.Context, held bool) {
	if held || a.pqKey == nil {
		a.setMLDSA(held)
		return
	}
	a.setMLDSA(false)
	if err := a.client.AddMLDSAKey(ctx, a.pqKey.PublicKey()); err != nil {
		a.log.Warn("could not add the ML-DSA-65 key; requests stay Ed25519-only for now, retried after the next heartbeat", "err", err)
		return
	}
	a.setMLDSA(true)
	a.log.Info("PanelDNS now holds this server's ML-DSA-65 key; every request carries both signatures")
}

func (a *agent) setMLDSA(held bool) {
	if a.id.MLDSA == held {
		return
	}
	a.id.MLDSA = held
	if err := a.id.Save(a.path(state.IdentityFile)); err != nil {
		a.log.Warn("could not save identity.json", "err", err)
	}
}
