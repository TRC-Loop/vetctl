// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package minisign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/blake2b"
)

type testKey struct {
	id   [8]byte
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := testKey{priv: priv, pub: pub}
	copy(k.id[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	return k
}

func (k testKey) pubString() string {
	raw := append([]byte("Ed"), k.id[:]...)
	raw = append(raw, k.pub...)
	return "untrusted comment: minisign public key\n" + base64.StdEncoding.EncodeToString(raw) + "\n"
}

// sign produces a .minisig file like the minisign tool does.
func (k testKey) sign(msg []byte, alg string, trusted string) []byte {
	m := msg
	if alg == "ED" {
		h := blake2b.Sum512(msg)
		m = h[:]
	}
	s := ed25519.Sign(k.priv, m)
	raw := append([]byte(alg), k.id[:]...)
	raw = append(raw, s...)
	g := ed25519.Sign(k.priv, append(append([]byte{}, s...), []byte(trusted)...))
	return []byte("untrusted comment: signature from minisign secret key\n" +
		base64.StdEncoding.EncodeToString(raw) + "\n" +
		"trusted comment: " + trusted + "\n" +
		base64.StdEncoding.EncodeToString(g) + "\n")
}

func TestVerify(t *testing.T) {
	k := newTestKey(t)
	pk, err := ParsePublicKey(k.pubString())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("vetctl binary contents")
	for _, alg := range []string{"Ed", "ED"} {
		sigFile := k.sign(msg, alg, "timestamp:1 file:vetctl")
		sig, err := VerifyBytes(pk, msg, sigFile)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if sig.TrustedComment != "timestamp:1 file:vetctl" {
			t.Errorf("trusted comment = %q", sig.TrustedComment)
		}
		if _, err := VerifyBytes(pk, []byte("tampered"), sigFile); err == nil {
			t.Errorf("%s: tampered message verified", alg)
		}
	}
}

func TestTrustedCommentTamper(t *testing.T) {
	k := newTestKey(t)
	pk, _ := ParsePublicKey(k.pubString())
	msg := []byte("x")
	sig, err := ParseSignature(k.sign(msg, "ED", "original"))
	if err != nil {
		t.Fatal(err)
	}
	sig.TrustedComment = "forged"
	if err := Verify(pk, msg, sig); err == nil {
		t.Fatal("forged trusted comment verified")
	}
}

func TestWrongKey(t *testing.T) {
	k1, k2 := newTestKey(t), newTestKey(t)
	pk2, _ := ParsePublicKey(k2.pubString())
	msg := []byte("x")
	if _, err := VerifyBytes(pk2, msg, k1.sign(msg, "ED", "c")); err == nil {
		t.Fatal("verified with wrong key")
	}
}

func TestParsePublicKeyBare(t *testing.T) {
	k := newTestKey(t)
	raw := append([]byte("Ed"), k.id[:]...)
	raw = append(raw, k.pub...)
	pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if pk.KeyIDString() != "0807060504030201" {
		t.Errorf("key id = %s", pk.KeyIDString())
	}
	if _, err := ParsePublicKey("bm90IGEga2V5"); err == nil {
		t.Error("garbage key parsed")
	}
}
