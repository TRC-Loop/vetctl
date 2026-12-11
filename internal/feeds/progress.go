// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Progress receives what the client is doing. *scan.Reporter implements it:
// Status shows next to the progress bar, Info is logged.
type Progress interface {
	Status(format string, args ...any)
	Info(format string, args ...any)
}

type nopProgress struct{}

func (nopProgress) Status(string, ...any) {}
func (nopProgress) Info(string, ...any)   {}

// For returns the scan wide client, reporting progress to r.
func For(env *scan.Env, r Progress) *Client {
	c := Shared(env)
	c.ReportTo(r)
	return c
}

// ReportTo sends progress to p (nil turns it off).
func (c *Client) ReportTo(p Progress) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prog = p
}

func (c *Client) progress() Progress {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prog == nil {
		return nopProgress{}
	}
	return c.prog
}

func (c *Client) status(format string, args ...any) { c.progress().Status(format, args...) }
func (c *Client) info(format string, args ...any)   { c.progress().Info(format, args...) }

// counter reports "done/total" at most every 150ms.
type counter struct {
	c     *Client
	label string
	total int
	done  atomic.Int64
	mu    sync.Mutex
	last  time.Time
}

func (c *Client) newCounter(label string, total int) *counter {
	k := &counter{c: c, label: label, total: total}
	c.status("%s 0/%d", label, total)
	return k
}

func (k *counter) add() {
	n := k.done.Add(1)
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Since(k.last) < 150*time.Millisecond && int(n) != k.total {
		return
	}
	k.last = time.Now()
	k.c.status("%s %d/%d", k.label, n, k.total)
}

// progressReader reports download progress of a response body.
type progressReader struct {
	r     io.Reader
	c     *Client
	label string
	total int64
	n     int64
	last  time.Time
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if time.Since(p.last) >= 150*time.Millisecond {
		p.last = time.Now()
		if p.total > 0 {
			p.c.status("downloading %s %s / %s", p.label, Size(p.n), Size(p.total))
		} else {
			p.c.status("downloading %s %s", p.label, Size(p.n))
		}
	}
	return n, err
}

// Size formats a byte count: "512 B", "1.2 KB", "3.4 MB".
func Size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// cleanErr shortens network errors: url.Error repeats the whole URL, which
// for EPSS holds a hundred CVE IDs. Keep the host and the cause.
func cleanErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		host := ue.URL
		if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
			host = u.Host
		}
		return fmt.Errorf("%s: %w", host, ue.Err)
	}
	return err
}
