// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

func TestLiveTaskLine(t *testing.T) {
	var buf bytes.Buffer
	l := NewLive(&buf, false, Normal, true)
	l.width = 110
	l.ModuleStart(1, 10, "vulns")

	cases := []struct {
		st   scan.Status
		want []string
	}{
		{scan.Status{Text: "OSV: loading vulnerability records", Done: 1840, Total: 6120}, []string{"[1/10] vulns", "OSV: loading", "1840/6120", "30%", "[###"}},
		{scan.Status{Text: "downloading kev", Done: 1258291, Total: 1887436, Bytes: true}, []string{"downloading kev", "1.2 MB / 1.8 MB", "67%"}},
		{scan.Status{Text: "checking kev"}, []string{"[1/10] vulns", "checking kev"}},
	}
	for _, c := range cases {
		buf.Reset()
		l.Status(c.st)
		line := buf.String()
		t.Logf("%q", line)
		for _, w := range c.want {
			if !strings.Contains(line, w) {
				t.Errorf("line %q lacks %q", line, w)
			}
		}
		if n := len([]rune(strings.TrimPrefix(line, "\r\x1b[K"))); n > l.width {
			t.Errorf("line is %d wide, terminal %d", n, l.width)
		}
	}
	l.Close()
}
