// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package minisign

import "testing"

// A key and signature made by the minisign 2.0.1 CLI with
// "minisign -G -E -W" and "minisign -S -t ...", so the verifier stays
// compatible with what the release workflow produces.
const (
	cliPubKey  = "RWRTXSOsZnwwXteNIDOf9KPtKihbsHfRnEhURoPyiaNx1CMwRZTVQNDt"
	cliMessage = "vetctl test payload\n"
	cliSig     = `untrusted comment: signature from minisign secret key
RURTXSOsZnwwXh5R0jDm48YMSIIp0jxIAB6Vg+zjcU2L425OR27WPXkYe53PSGJ/jJinZph1DDAeoaUJumYPXfhXzvmmlZhQyA0=
trusted comment: vetctl v0.0.0 test
vfRelQD7a/Yz+gOQafdjl4X2u3vhx1TrvlXk8aqzuuRLtkfSEf/u0aEAQFg36Gby+OzOD9mYKtzQtSwbuiUFAw==
`
)

func TestMinisignCLICompat(t *testing.T) {
	pk, err := ParsePublicKey(cliPubKey)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := VerifyBytes(pk, []byte(cliMessage), []byte(cliSig))
	if err != nil {
		t.Fatalf("signature from the minisign CLI rejected: %v", err)
	}
	if sig.TrustedComment != "vetctl v0.0.0 test" {
		t.Errorf("trusted comment = %q", sig.TrustedComment)
	}
	if _, err := VerifyBytes(pk, []byte(cliMessage+"x"), []byte(cliSig)); err == nil {
		t.Error("modified message accepted")
	}
}

// The real release key must parse.
func TestReleaseKeyParses(t *testing.T) {
	if _, err := ParsePublicKey("RWSzGeZE4a/T5iU9Qk9D8KOw8BzfIG0FixoQ/jm/CAxYbaOaqVVpOMap"); err != nil {
		t.Fatal(err)
	}
}
