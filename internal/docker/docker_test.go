// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package docker

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func frame(stream byte, data string) []byte {
	h := make([]byte, 8)
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(data)))
	return append(h, data...)
}

func TestDemux(t *testing.T) {
	var in bytes.Buffer
	in.Write(frame(1, "hello "))
	in.Write(frame(2, "oops"))
	in.Write(frame(1, "world"))
	var out, errOut bytes.Buffer
	if err := Demux(&in, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello world" || errOut.String() != "oops" {
		t.Fatalf("got %q / %q", out.String(), errOut.String())
	}
}
