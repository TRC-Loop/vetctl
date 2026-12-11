// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
)

// KeyKind classifies private key material.
type KeyKind int

const (
	NotKey KeyKind = iota
	KeyEncrypted
	KeyPlain
)

// ClassifyPrivateKey reports whether data holds a private key and whether
// it is protected by a passphrase. It understands the OpenSSH format
// (ciphername "none" means unencrypted), PKCS#1/SEC1 PEM with a Proc-Type
// header, PKCS#8 ("PRIVATE KEY" vs "ENCRYPTED PRIVATE KEY") and PuTTY files.
func ClassifyPrivateKey(data []byte) KeyKind {
	s := string(data)
	switch {
	case strings.Contains(s, "-----BEGIN OPENSSH PRIVATE KEY-----"):
		cipher, err := opensshCipher(s)
		if err != nil {
			return KeyPlain // cannot tell: assume the worse case
		}
		if cipher == "none" {
			return KeyPlain
		}
		return KeyEncrypted
	case strings.Contains(s, "-----BEGIN ENCRYPTED PRIVATE KEY-----"):
		return KeyEncrypted
	case strings.Contains(s, "PRIVATE KEY-----"):
		if strings.Contains(s, "Proc-Type: 4,ENCRYPTED") {
			return KeyEncrypted
		}
		return KeyPlain
	case strings.HasPrefix(s, "PuTTY-User-Key-File-"):
		if strings.Contains(s, "Encryption: none") {
			return KeyPlain
		}
		return KeyEncrypted
	}
	return NotKey
}

func opensshCipher(s string) (string, error) {
	start := strings.Index(s, "-----BEGIN OPENSSH PRIVATE KEY-----")
	end := strings.Index(s, "-----END OPENSSH PRIVATE KEY-----")
	if start < 0 || end < start {
		return "", errors.New("malformed key")
	}
	body := strings.Join(strings.Fields(s[start+len("-----BEGIN OPENSSH PRIVATE KEY-----"):end]), "")
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", err
	}
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return "", errors.New("not an openssh-key-v1 key")
	}
	name, _, err := sshString(raw[len(magic):])
	return string(name), err
}

// sshString reads one SSH wire format string (uint32 length + bytes).
func sshString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("short buffer")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("short buffer")
	}
	return b[4 : 4+n], b[4+n:], nil
}

// AuthorizedKey is one line of an authorized_keys file.
type AuthorizedKey struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Type        string `json:"type"`
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	Options     string `json:"options,omitempty"`
}

var keyTypes = []string{
	"ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
	"ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
}

func isKeyType(s string) bool {
	for _, t := range keyTypes {
		if s == t {
			return true
		}
	}
	return false
}

// ParseAuthorizedKeys parses authorized_keys content. Lines that do not
// parse are skipped.
func ParseAuthorizedKeys(file, data string) []AuthorizedKey {
	var out []AuthorizedKey
	for i, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitKeyLine(line)
		idx := -1
		for j, f := range fields {
			if isKeyType(f) {
				idx = j
				break
			}
		}
		if idx < 0 || idx+1 >= len(fields) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[idx+1])
		if err != nil {
			continue
		}
		k := AuthorizedKey{File: file, Line: i + 1, Type: fields[idx]}
		if idx > 0 {
			k.Options = strings.Join(fields[:idx], " ")
		}
		if idx+2 < len(fields) {
			k.Comment = strings.Join(fields[idx+2:], " ")
		}
		sum := sha256.Sum256(blob)
		k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		k.Bits = keyBits(k.Type, blob)
		out = append(out, k)
	}
	return out
}

// splitKeyLine splits on spaces outside double quotes (options may contain
// quoted values with spaces, e.g. command="...").
func splitKeyLine(line string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// keyBits returns the key size for RSA and DSA keys, the curve size for
// ECDSA and 256 for Ed25519.
func keyBits(typ string, blob []byte) int {
	switch {
	case typ == "ssh-rsa":
		_, rest, err := sshString(blob) // type
		if err != nil {
			return 0
		}
		_, rest, err = sshString(rest) // e
		if err != nil {
			return 0
		}
		n, _, err := sshString(rest)
		if err != nil {
			return 0
		}
		return new(big.Int).SetBytes(n).BitLen()
	case typ == "ssh-dss":
		_, rest, err := sshString(blob)
		if err != nil {
			return 0
		}
		p, _, err := sshString(rest)
		if err != nil {
			return 0
		}
		return new(big.Int).SetBytes(p).BitLen()
	case strings.Contains(typ, "nistp256"):
		return 256
	case strings.Contains(typ, "nistp384"):
		return 384
	case strings.Contains(typ, "nistp521"):
		return 521
	case strings.Contains(typ, "ed25519"):
		return 256
	}
	return 0
}
