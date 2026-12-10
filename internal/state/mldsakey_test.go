package state

import (
	"bytes"
	"crypto/mldsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMLDSAKeyFile(t *testing.T) {
	k, err := GenerateMLDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(k.PublicKey().Bytes()); got != mldsa.MLDSA65PublicKeySize || mldsa.MLDSA65PublicKeySize != 1952 {
		t.Fatalf("public key %d bytes", got)
	}
	path := filepath.Join(t.TempDir(), MLDSAKeyFile)
	if err := WriteMLDSAKey(path, k); err != nil {
		t.Fatal(err)
	}
	back, err := LoadMLDSAKey(path)
	if err != nil || !back.Equal(k) {
		t.Fatalf("round trip: %v", err)
	}
	// PKCS #8 in the seed form OpenSSL 3.5 reads: the prefix, then the seed.
	blk, _ := pem.Decode(EncodeMLDSAKey(k))
	if blk.Type != "PRIVATE KEY" || !bytes.Equal(blk.Bytes[len(pkcs8MLDSA65Seed):], k.Bytes()) || len(blk.Bytes) != 54 {
		t.Fatalf("encoding: %x", blk.Bytes)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(path, 0o640)
		if _, err := LoadMLDSAKey(path); err == nil {
			t.Fatal("a group-readable key file was accepted")
		}
	}
	// Anything else is refused: an Ed25519 key, a truncated seed, another PEM type.
	ed, _ := GenerateKey(nil)
	edPEM, _ := EncodeKey(ed)
	for name, b := range map[string][]byte{
		"ed25519":   edPEM,
		"truncated": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: blk.Bytes[:50]}),
		"type":      pem.EncodeToMemory(&pem.Block{Type: "ML-DSA KEY", Bytes: blk.Bytes}),
		"garbage":   []byte("not a key"),
	} {
		if _, err := DecodeMLDSAKey(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
