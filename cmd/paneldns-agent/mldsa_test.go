package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/state"
)

// hybridPanel answers like PanelDNS 3.184 (PSYNC-PQ-SIG-01): a key pair is
// an Ed25519 key and, once registered, an ML-DSA-65 key; a request signed
// with a pair that has an ML-DSA key must carry its ML-DSA signature too;
// /mldsa-key adds the first ML-DSA key with a proof of possession; /rotate
// of a hybrid server replaces both keys.
type hybridPanel struct {
	mu                sync.Mutex
	cur, prev         ed25519.PublicKey
	curPQ, prevPQ     *mldsa.PublicKey
	curID, prevID     int
	requested         bool
	lose              string
	srv               *httptest.Server
	got               []string
	sawPQ, sawPQValid int
}

func newHybridPanel(t *testing.T, pub ed25519.PublicKey, pq *mldsa.PublicKey) *hybridPanel {
	f := &hybridPanel{cur: pub, curPQ: pq, curID: 3}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *hybridPanel) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	_, kid, _ := strings.Cut(r.Header.Get(protocol.HeaderKey), ".")
	id, _ := strconv.Atoi(kid)
	ts, _ := strconv.ParseInt(r.Header.Get(protocol.HeaderTimestamp), 10, 64)
	epoch, _ := strconv.ParseUint(r.Header.Get(protocol.HeaderEpoch), 10, 64)
	seq, _ := strconv.ParseUint(r.Header.Get(protocol.HeaderSeq), 10, 64)
	nonce := r.Header.Get(protocol.HeaderNonce)
	pqHeader := r.Header.Get(protocol.HeaderSignatureMLDSA)
	verifyPQ := func(pq *mldsa.PublicKey) bool {
		return protocol.VerifyMLDSA(pq, pqHeader, r.Method, r.URL.Path, ts, nonce, epoch, seq, body)
	}
	verify := func(pub ed25519.PublicKey, pq *mldsa.PublicKey) bool {
		if pub == nil || !protocol.Verify(pub, r.Header.Get(protocol.HeaderSignature), r.Method, r.URL.Path, ts, nonce, epoch, seq, body) {
			return false
		}
		return pq == nil || verifyPQ(pq)
	}
	answer := func(status int, v string) {
		f.got = append(f.got, r.URL.Path+" "+kid+" "+strconv.Itoa(status))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, v)
	}
	if pqHeader != "" {
		f.sawPQ++
	}
	switch {
	case id == f.curID && verify(f.cur, f.curPQ):
		f.prev, f.prevPQ = nil, nil
	case id == f.prevID && verify(f.prev, f.prevPQ):
	default:
		answer(401, `{"error":"unauthorized"}`)
		return
	}
	zr, _ := gzip.NewReader(bytes.NewReader(body))
	raw, _ := io.ReadAll(zr)
	switch r.URL.Path {
	case protocol.PathMLDSAKey:
		var req protocol.MLDSAKeyRequest
		json.Unmarshal(raw, &req)
		b, _ := base64.StdEncoding.DecodeString(req.MLDSAPublicKey)
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
		switch {
		case err != nil:
			answer(400, `{"error":"bad_request"}`)
		case f.curPQ != nil && f.curPQ.Equal(pk):
			answer(200, `{"mldsa":true}`)
		case f.curPQ != nil:
			answer(409, `{"error":"mldsa_key_exists"}`)
		case !verifyPQ(pk): // proof of possession
			answer(400, `{"error":"bad_request"}`)
		default:
			f.sawPQValid++
			f.curPQ = pk
			answer(200, `{"mldsa":true,"key_id":"`+strconv.Itoa(f.curID)+`"}`)
		}
	case protocol.PathRotate:
		if !f.requested {
			answer(409, `{"error":"rotation_not_requested"}`)
			return
		}
		var req protocol.RotateRequest
		json.Unmarshal(raw, &req)
		pk, _ := base64.StdEncoding.DecodeString(req.PublicKey)
		var newPQ *mldsa.PublicKey
		if req.MLDSAPublicKey != "" {
			b, _ := base64.StdEncoding.DecodeString(req.MLDSAPublicKey)
			newPQ, _ = mldsa.NewPublicKey(mldsa.MLDSA65(), b)
		}
		if len(pk) != ed25519.PublicKeySize || bytes.Equal(pk, f.cur) || (f.curPQ != nil && (newPQ == nil || newPQ.Equal(f.curPQ))) {
			answer(400, `{"error":"bad_request"}`)
			return
		}
		if f.curPQ == nil && newPQ != nil {
			answer(409, `{"error":"mldsa_not_registered"}`)
			return
		}
		f.prev, f.prevPQ, f.prevID = f.cur, f.curPQ, f.curID
		f.cur, f.curPQ, f.curID, f.requested = ed25519.PublicKey(pk), newPQ, f.curID+1, false
		if f.lose == "drop" {
			f.got = append(f.got, r.URL.Path+" "+kid+" dropped")
			hj, _ := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			c.Close()
			return
		}
		answer(200, `{"key_id":"`+strconv.Itoa(f.curID)+`"}`)
	default:
		held := "false"
		if f.curPQ != nil {
			held = "true"
		}
		answer(200, `{"mldsa":`+held+`}`)
	}
}

// newHybridAgent is an enrolled agent; pq nil is an agent enrolled before
// 1.1.0 (Ed25519 only, no ML-DSA key file).
func newHybridAgent(t *testing.T, withPQ bool) (*agent, *hybridPanel) {
	t.Helper()
	dir := t.TempDir()
	key, _ := state.GenerateKey(nil)
	if err := state.WriteKey(filepath.Join(dir, state.KeyFile), key); err != nil {
		t.Fatal(err)
	}
	a := &agent{stateDir: dir, key: key, log: slog.New(slog.DiscardHandler), id: &state.Identity{SourceID: "7", KeyID: "3"}}
	var pqPub *mldsa.PublicKey
	if withPQ {
		pq, _ := state.GenerateMLDSAKey()
		if err := state.WriteMLDSAKey(filepath.Join(dir, state.MLDSAKeyFile), pq); err != nil {
			t.Fatal(err)
		}
		a.pqKey, pqPub, a.id.MLDSA = pq, pq.PublicKey(), true
	}
	a.id.Save(filepath.Join(dir, state.IdentityFile))
	f := newHybridPanel(t, key.Public().(ed25519.PublicKey), pqPub)
	a.client = &protocol.Client{BaseURL: f.srv.URL, HTTP: f.srv.Client(), Seq: &fakeSeq{}}
	a.client.SetKey(key, "7", "3")
	if a.pqKey != nil {
		a.client.SetMLDSAKey(a.pqKey)
	}
	return a, f
}

func asUser(t *testing.T, euid int) {
	old := geteuidMLDSA
	geteuidMLDSA = func() int { return euid }
	t.Cleanup(func() { geteuidMLDSA = old })
}

func runtimeHasModes() bool { return runtime.GOOS != "windows" }

func savedIdentity(t *testing.T, a *agent) *state.Identity {
	t.Helper()
	id, err := state.LoadIdentity(a.path(state.IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMLDSAKeyAddedByAnUpdatedAgent(t *testing.T) {
	ctx := context.Background()
	a, f := newHybridAgent(t, false)
	asUser(t, 1000)

	// Before the update: Ed25519 only, as before.
	resp, err := a.client.Heartbeat(ctx, &protocol.HeartbeatRequest{})
	if err != nil || resp.MLDSA == nil || *resp.MLDSA {
		t.Fatalf("heartbeat before: %v %+v", err, resp)
	}

	// First start of the updated agent: the key file is made, mode 0600.
	a.ensureMLDSAKey()
	if a.pqKey == nil {
		t.Fatal("no ML-DSA key created")
	}
	fi, err := os.Stat(a.path(state.MLDSAKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtimeHasModes() && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o", fi.Mode().Perm())
	}
	onFile, err := state.LoadMLDSAKey(a.path(state.MLDSAKeyFile))
	if err != nil || !onFile.Equal(a.pqKey) {
		t.Fatalf("key file: %v", err)
	}
	// A second start keeps the key.
	before := a.pqKey
	a.ensureMLDSAKey()
	if a.pqKey != before {
		t.Fatal("key replaced at a second start")
	}

	// The heartbeat says PanelDNS has no ML-DSA key: the hook registers it.
	resp, _ = a.client.Heartbeat(ctx, &protocol.HeartbeatRequest{})
	a.mldsaHeld(ctx, *resp.MLDSA)
	if f.curPQ == nil || !f.curPQ.Equal(a.pqKey.PublicKey()) || f.sawPQValid != 1 {
		t.Fatalf("PanelDNS does not hold the key: %v", f.got)
	}
	if !a.id.MLDSA || !savedIdentity(t, a).MLDSA {
		t.Fatal("identity.json does not record the registered key")
	}
	// From now on both signatures go out and are required.
	resp, err = a.client.Heartbeat(ctx, &protocol.HeartbeatRequest{})
	if err != nil || !*resp.MLDSA {
		t.Fatalf("hybrid heartbeat: %v", err)
	}
	edOnly := &protocol.Client{BaseURL: f.srv.URL, HTTP: f.srv.Client(), Seq: &fakeSeq{seq: 100}}
	edOnly.SetKey(a.key, "7", "3")
	if _, err := edOnly.Heartbeat(ctx, &protocol.HeartbeatRequest{}); err == nil {
		t.Fatal("PanelDNS accepted Ed25519 alone for a hybrid server")
	}
	// The hook's answer to "held" is idempotent; "not held" again re-sends
	// the same key, which PanelDNS takes as already registered.
	a.mldsaHeld(ctx, true)
	a.mldsaHeld(ctx, false)
	if !a.id.MLDSA || f.sawPQValid != 1 {
		t.Fatalf("re-sent key: %v", f.got)
	}
}

func TestMLDSAKeyNotWrittenAsRoot(t *testing.T) {
	a, _ := newHybridAgent(t, false)
	asUser(t, 0)
	a.ensureMLDSAKey()
	if a.pqKey != nil {
		t.Fatal("key created as root")
	}
	if _, err := os.Stat(a.path(state.MLDSAKeyFile)); err == nil {
		t.Fatal("key file written as root")
	}
	// Without a key the hook only records the answer.
	a.mldsaHeld(context.Background(), false)
	if a.id.MLDSA {
		t.Fatal("recorded as held")
	}
}

func TestRotateHybrid(t *testing.T) {
	ctx := context.Background()
	for _, lose := range []string{"", "drop"} {
		t.Run("lose="+lose, func(t *testing.T) {
			a, f := newHybridAgent(t, true)
			oldPQ := a.pqKey
			f.requested, f.lose = true, lose
			if err := a.rotate(ctx); lose == "" && err != nil {
				t.Fatal(err)
			}
			if lose == "drop" {
				// The answer was lost: both new keys wait in .next files,
				// and the next cycle finds PanelDNS holds them.
				if _, err := os.Stat(a.path(state.NextMLDSAKeyFile)); err != nil {
					t.Fatal("new ML-DSA key not kept while the rotation is pending")
				}
				if err := a.rotate(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if a.id.KeyID != "4" || a.pqKey.Equal(oldPQ) || !f.curPQ.Equal(a.pqKey.PublicKey()) {
				t.Fatalf("rotation: key id %s, panel %v", a.id.KeyID, f.got)
			}
			onFile, err := state.LoadMLDSAKey(a.path(state.MLDSAKeyFile))
			if err != nil || !onFile.Equal(a.pqKey) {
				t.Fatal("agent-mldsa.key is not the new key")
			}
			for _, n := range []string{state.NextKeyFile, state.NextMLDSAKeyFile} {
				if _, err := os.Stat(a.path(n)); err == nil {
					t.Fatalf("%s left behind", n)
				}
			}
			if _, err := a.client.Heartbeat(ctx, &protocol.HeartbeatRequest{}); err != nil {
				t.Fatalf("heartbeat with the new pair: %v", err)
			}
		})
	}
}

func TestRotateEd25519OnlyKeepsTheMLDSAKey(t *testing.T) {
	// An updated agent whose key PanelDNS doesn't hold yet rotates Ed25519
	// only, as PanelDNS asks (409 mldsa_not_registered otherwise).
	a, f := newHybridAgent(t, false)
	asUser(t, 1000)
	a.ensureMLDSAKey()
	pq := a.pqKey
	f.requested = true
	if err := a.rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.id.KeyID != "4" || f.curPQ != nil || !a.pqKey.Equal(pq) {
		t.Fatalf("rotation: %v", f.got)
	}
}

func TestRecoverRotationRenamesTheMLDSAKey(t *testing.T) {
	a, _ := newHybridAgent(t, true)
	newKey, _ := state.GenerateKey(nil)
	newPQ, _ := state.GenerateMLDSAKey()
	state.WriteKey(a.path(state.NextKeyFile), newKey)
	state.WriteMLDSAKey(a.path(state.NextMLDSAKeyFile), newPQ)
	a.id.NextKeyID = "4"
	if _, err := a.recoverRotation(); err != nil {
		t.Fatal(err)
	}
	onFile, err := state.LoadMLDSAKey(a.path(state.MLDSAKeyFile))
	if err != nil || !onFile.Equal(newPQ) || !a.pqKey.Equal(newPQ) || a.id.KeyID != "4" {
		t.Fatalf("recovered: %v", err)
	}

	// A stray new ML-DSA key with no agent.key.next was never sent.
	b, _ := newHybridAgent(t, true)
	state.WriteMLDSAKey(b.path(state.NextMLDSAKeyFile), newPQ)
	if pending, err := b.recoverRotation(); err != nil || pending {
		t.Fatalf("pending %v err %v", pending, err)
	}
	if _, err := os.Stat(b.path(state.NextMLDSAKeyFile)); err == nil {
		t.Fatal("stray agent-mldsa.key.next kept")
	}
}
