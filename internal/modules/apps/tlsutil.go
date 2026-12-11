// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

// leafCert parses the first certificate of a PEM bundle.
func leafCert(data []byte) (*x509.Certificate, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errors.New("no certificate found")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

// certExpiry rates a certificate expiry. warnDays marks the high threshold.
// It returns None when the certificate is fine.
func certExpiry(notAfter, now time.Time, warnDays int) (finding.Severity, string) {
	left := notAfter.Sub(now)
	days := int(left.Hours() / 24)
	switch {
	case left <= 0:
		return finding.Critical, fmt.Sprintf("expired %s", notAfter.Format("2006-01-02"))
	case days < warnDays:
		return finding.High, fmt.Sprintf("expires in %d days (%s)", days, notAfter.Format("2006-01-02"))
	}
	return finding.None, fmt.Sprintf("valid until %s", notAfter.Format("2006-01-02"))
}

// weakProtocols returns legacy protocol names in a list of protocol tokens
// as used by nginx ssl_protocols.
func weakProtocols(tokens []string) []string {
	var out []string
	for _, t := range tokens {
		switch strings.ToUpper(t) {
		case "SSLV2", "SSLV3", "TLSV1", "TLSV1.1":
			out = append(out, t)
		}
	}
	return out
}

var weakCipherParts = map[string]bool{
	"RC4": true, "DES": true, "3DES": true, "MD5": true, "NULL": true,
	"ANULL": true, "ENULL": true, "EXPORT": true, "EXP": true, "RC2": true,
	"IDEA": true, "SEED": true, "ADH": true, "AECDH": true,
}

// weakCiphers returns the cipher tokens of an OpenSSL cipher string that
// enable weak algorithms. Excluded tokens ("!RC4", "-DES") are ignored.
func weakCiphers(spec string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(spec, func(r rune) bool { return r == ':' || r == ' ' || r == ',' }) {
		tok = strings.Trim(tok, `"'`)
		if tok == "" || tok[0] == '!' || tok[0] == '-' {
			continue
		}
		t := strings.TrimPrefix(tok, "+")
		for _, part := range strings.FieldsFunc(t, func(r rune) bool { return r == '-' || r == '+' || r == '_' }) {
			if weakCipherParts[strings.ToUpper(part)] && !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	return out
}
