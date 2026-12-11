// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package minisign verifies minisign signatures (https://jedisct1.github.io/minisign/).
// Both the legacy "Ed" (pure Ed25519) and the default "ED" (Ed25519 over a
// BLAKE2b-512 prehash) algorithms are supported. The trusted comment is
// verified with the global signature.
package minisign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// PublicKey is a minisign public key.
type PublicKey struct {
	KeyID [8]byte
	Key   ed25519.PublicKey
}

// KeyIDString returns the key ID as minisign prints it (upper case hex,
// little endian as a 64 bit number).
func (p PublicKey) KeyIDString() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(p.KeyID[:]))
}

// Signature is a parsed .minisig file.
type Signature struct {
	Algorithm        [2]byte
	KeyID            [8]byte
	Signature        [64]byte
	UntrustedComment string
	TrustedComment   string
	GlobalSignature  [64]byte
}

// ParsePublicKey parses a public key from its base64 form ("RWQ...") or the
// content of a .pub file (comment line plus key line).
func ParsePublicKey(s string) (PublicKey, error) {
	var pk PublicKey
	line := ""
	for l := range strings.SplitSeq(strings.TrimSpace(s), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "untrusted comment:") {
			continue
		}
		line = l
		break
	}
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		return pk, fmt.Errorf("minisign: invalid public key encoding: %w", err)
	}
	if len(raw) != 42 || raw[0] != 'E' || raw[1] != 'd' {
		return pk, errors.New("minisign: invalid public key (want 42 bytes starting with Ed)")
	}
	copy(pk.KeyID[:], raw[2:10])
	pk.Key = ed25519.PublicKey(bytes.Clone(raw[10:42]))
	return pk, nil
}

// ReadPublicKey reads a public key file.
func ReadPublicKey(path string) (PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return PublicKey{}, err
	}
	return ParsePublicKey(string(b))
}

// ParseSignature parses the content of a .minisig file.
func ParseSignature(data []byte) (Signature, error) {
	var sig Signature
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) < 4 {
		return sig, errors.New("minisign: signature file is incomplete")
	}
	uc, ok := strings.CutPrefix(lines[0], "untrusted comment: ")
	if !ok {
		return sig, errors.New("minisign: missing untrusted comment")
	}
	sig.UntrustedComment = uc
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(raw) != 74 {
		return sig, errors.New("minisign: invalid signature line")
	}
	copy(sig.Algorithm[:], raw[0:2])
	copy(sig.KeyID[:], raw[2:10])
	copy(sig.Signature[:], raw[10:74])
	if string(sig.Algorithm[:]) != "Ed" && string(sig.Algorithm[:]) != "ED" {
		return sig, fmt.Errorf("minisign: unsupported algorithm %q", sig.Algorithm[:])
	}
	tc, ok := strings.CutPrefix(lines[2], "trusted comment: ")
	if !ok {
		return sig, errors.New("minisign: missing trusted comment")
	}
	sig.TrustedComment = tc
	gs, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(gs) != 64 {
		return sig, errors.New("minisign: invalid global signature")
	}
	copy(sig.GlobalSignature[:], gs)
	return sig, nil
}

// Verify checks that sig is a valid signature of message by pk, including
// the trusted comment.
func Verify(pk PublicKey, message []byte, sig Signature) error {
	if sig.KeyID != pk.KeyID {
		return fmt.Errorf("minisign: signature key ID %016X does not match public key %s",
			binary.LittleEndian.Uint64(sig.KeyID[:]), pk.KeyIDString())
	}
	msg := message
	if string(sig.Algorithm[:]) == "ED" {
		h := blake2b.Sum512(message)
		msg = h[:]
	}
	if !ed25519.Verify(pk.Key, msg, sig.Signature[:]) {
		return errors.New("minisign: signature verification failed")
	}
	global := append(bytes.Clone(sig.Signature[:]), []byte(sig.TrustedComment)...)
	if !ed25519.Verify(pk.Key, global, sig.GlobalSignature[:]) {
		return errors.New("minisign: trusted comment verification failed")
	}
	return nil
}

// VerifyBytes parses the signature file content and verifies message.
func VerifyBytes(pk PublicKey, message, sigFile []byte) (Signature, error) {
	sig, err := ParseSignature(sigFile)
	if err != nil {
		return sig, err
	}
	return sig, Verify(pk, message, sig)
}
