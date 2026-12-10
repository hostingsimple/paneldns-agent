package state

import (
	"bytes"
	"crypto/mldsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"runtime"
)

// ML-DSA-65 key files (D-50, hybrid signatures). The post-quantum half of
// the agent's request signature sits beside agent.key and rotates with it.
const (
	MLDSAKeyFile     = "agent-mldsa.key"
	NextMLDSAKeyFile = "agent-mldsa.key.next" // written before /rotate, renamed after
)

// pkcs8MLDSA65Seed is the DER prefix of a PKCS #8 ML-DSA-65 private key held
// as its 32-byte seed (RFC 9881 section 6, the "seed" choice):
//
//	SEQUENCE { INTEGER 0, SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, OCTET STRING { [0] seed } }
//
// The file is the format `openssl pkey -in agent-mldsa.key -pubout` reads
// (OpenSSL 3.5+).
var pkcs8MLDSA65Seed = []byte{
	0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
	0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
}

// GenerateMLDSAKey creates a new random ML-DSA-65 private key.
func GenerateMLDSAKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// EncodeMLDSAKey returns the private key as a PKCS #8 PEM block (seed form).
func EncodeMLDSAKey(k *mldsa.PrivateKey) []byte {
	der := append(append([]byte{}, pkcs8MLDSA65Seed...), k.Bytes()...)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// WriteMLDSAKey stores the private key with mode 0600.
func WriteMLDSAKey(path string, k *mldsa.PrivateKey) error {
	return WriteAtomic(path, EncodeMLDSAKey(k), 0o600)
}

// LoadMLDSAKey reads the ML-DSA-65 private key and refuses a file readable
// by group or others.
func LoadMLDSAKey(path string) (*mldsa.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o: %w", path, fi.Mode().Perm(), ErrKeyMode)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeMLDSAKey(b)
}

// DecodeMLDSAKey parses a PKCS #8 PEM ML-DSA-65 private key in seed form.
func DecodeMLDSAKey(b []byte) (*mldsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("ML-DSA key file is not a PEM PRIVATE KEY")
	}
	if len(blk.Bytes) != len(pkcs8MLDSA65Seed)+mldsa.PrivateKeySize || !bytes.HasPrefix(blk.Bytes, pkcs8MLDSA65Seed) {
		return nil, errors.New("ML-DSA key file does not hold an ML-DSA-65 seed")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), blk.Bytes[len(pkcs8MLDSA65Seed):])
}
