package protocol

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// Request headers (spec 8.2).
const (
	HeaderKey       = "X-PanelDNS-Key"
	HeaderTimestamp = "X-PanelDNS-Timestamp"
	HeaderNonce     = "X-PanelDNS-Nonce"
	HeaderEpoch     = "X-PanelDNS-Epoch"
	HeaderSeq       = "X-PanelDNS-Seq"
	HeaderSignature = "X-PanelDNS-Signature"
	// HeaderSignatureMLDSA is the ML-DSA-65 half of the hybrid signature
	// (D-50): the same signing string, signed with the agent's ML-DSA key.
	HeaderSignatureMLDSA = "X-PanelDNS-Signature-MLDSA"
	HeaderAgentVersion   = "X-PanelDNS-Agent-Version"
)

// BodyHash is the lower-case hex SHA-256 of the body bytes as sent on the
// wire (gzip-compressed).
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// SigningString is the message signed for a request (spec 8.2,
// docs/PROTOCOL.md section 3):
//
//	METHOD "\n" PATH "\n" TIMESTAMP "\n" NONCE "\n" EPOCH "\n" SEQ "\n" HEX(SHA-256(BODY))
//
// with no trailing newline. METHOD is upper case, PATH is the request
// path without scheme, host or query, numbers are decimal.
func SigningString(method, path string, timestamp int64, nonce string, epoch, seq uint64, body []byte) string {
	return strings.Join([]string{
		strings.ToUpper(method),
		path,
		strconv.FormatInt(timestamp, 10),
		nonce,
		strconv.FormatUint(epoch, 10),
		strconv.FormatUint(seq, 10),
		BodyHash(body),
	}, "\n")
}

// Sign returns the standard (padded) base64 Ed25519 signature of the
// signing string.
func Sign(key ed25519.PrivateKey, method, path string, timestamp int64, nonce string, epoch, seq uint64, body []byte) string {
	msg := SigningString(method, path, timestamp, nonce, epoch, seq, body)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(msg)))
}

// Verify checks a signature the way the server does.
func Verify(pub ed25519.PublicKey, sig, method, path string, timestamp int64, nonce string, epoch, seq uint64, body []byte) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, []byte(SigningString(method, path, timestamp, nonce, epoch, seq, body)), raw)
}

// EncodePublicKey is the public key as sent at enrolment and rotation:
// standard base64 of the 32 raw bytes.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// SignMLDSA returns the standard (padded) base64 ML-DSA-65 signature of the
// same signing string Sign signs (D-50): FIPS 204 pure mode, empty context
// (PHP's OpenSSL binding can't pass one), hedged (randomised) as FIPS 204
// recommends. The signature is MLDSA65SignatureSize (3309) bytes.
func SignMLDSA(key *mldsa.PrivateKey, method, path string, timestamp int64, nonce string, epoch, seq uint64, body []byte) (string, error) {
	msg := SigningString(method, path, timestamp, nonce, epoch, seq, body)
	sig, err := key.Sign(nil, []byte(msg), nil)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyMLDSA checks an ML-DSA-65 signature the way the server does.
func VerifyMLDSA(pub *mldsa.PublicKey, sig, method, path string, timestamp int64, nonce string, epoch, seq uint64, body []byte) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || pub == nil || len(raw) != mldsa.MLDSA65SignatureSize {
		return false
	}
	return mldsa.Verify(pub, []byte(SigningString(method, path, timestamp, nonce, epoch, seq, body)), raw, nil) == nil
}

// EncodeMLDSAPublicKey is the ML-DSA-65 public key as sent at enrolment, by
// /mldsa-key and at rotation: standard base64 of the 1952-byte encoding.
func EncodeMLDSAPublicKey(pub *mldsa.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub.Bytes())
}
