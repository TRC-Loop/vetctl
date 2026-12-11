// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ui

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/cheggaaa/pb/v3"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Verbosity is -q, default or -v.
type Verbosity int

const (
	Quiet Verbosity = iota - 1
	Normal
	Verbose
)

// The bar leaves room for a status text after it (what is happening now).
const barTemplate = `{{string . "prefix"}} {{counters . }} {{bar . "[" "#" "#" "." "]"}} {{percent . }} {{etime . }}`

// statusWidth is the room kept for the status text next to the bar.
const statusWidth = 44

// Live is a scan.Sink that prints the live log and a progress bar to an
// interactive terminal (stderr). Log lines are printed above the bar.
type Live struct {
	mu      sync.Mutex
	w       io.Writer
	style   Style
	verb    Verbosity
	bar     *pb.ProgressBar
	drawn   bool
	stop    chan struct{}
	stopped chan struct{}
	width   int
	// showBar disables the bar (log lines only) when false.
	showBar bool
	status  string
}

// NewLive creates a live sink writing to w (normally stderr).
func NewLive(w io.Writer, color bool, verb Verbosity, progress bool) *Live {
	return &Live{w: w, style: Style{On: color}, verb: verb, showBar: progress, width: Width(w, 100)}
}

func (l *Live) clearBar() {
	if l.drawn {
		fmt.Fprint(l.w, "\r\x1b[K")
		l.drawn = false
	}
}

func (l *Live) drawBar() {
	if l.bar == nil || !l.showBar {
		return
	}
	s := strings.TrimRight(l.bar.String(), " ")
	if l.status != "" {
		room := l.width - 2 - visibleLen(s)
		if room > 8 {
			s += "  " + l.style.Dim(truncate(l.status, room))
		}
	}
	fmt.Fprint(l.w, "\r\x1b[K"+s)
	l.drawn = true
}

// Status sets the text shown next to the bar.
func (l *Live) Status(text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if text == l.status {
		return
	}
	l.status = text
	l.drawBar()
}

func visibleLen(s string) int { return len([]rune(s)) }

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// ModuleStart begins a new progress bar for the module.
func (l *Live) ModuleStart(index, total int, name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearBar()
	bar := pb.New(0)
	bar.SetTemplateString(barTemplate)
	bar.Set(pb.Static, true)
	bar.Set(pb.Terminal, true)
	bar.Set("prefix", fmt.Sprintf("[%d/%d] %-8s", index, total, name))
	bar.SetWidth(max(min(l.width-1-statusWidth, 100), 40))
	l.status = ""
	bar.Start()
	l.bar = bar
	l.drawBar()
	if l.showBar && l.stop == nil {
		l.stop, l.stopped = make(chan struct{}), make(chan struct{})
		go l.tick(l.stop, l.stopped)
	}
}

func (l *Live) tick(stop, stopped chan struct{}) {
	defer close(stopped)
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			l.mu.Lock()
			l.drawBar()
			l.mu.Unlock()
		}
	}
}

// Progress updates the current bar.
func (l *Live) Progress(done, total int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.bar == nil {
		return
	}
	l.bar.SetTotal(int64(total))
	l.bar.SetCurrent(int64(done))
	l.drawBar()
}

// ModuleEnd removes the bar.
func (l *Live) ModuleEnd(string, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearBar()
	l.bar = nil
}

// Close stops the redraw ticker and clears the bar.
func (l *Live) Close() {
	l.mu.Lock()
	stop, stopped := l.stop, l.stopped
	l.stop = nil
	l.mu.Unlock()
	if stop != nil {
		close(stop)
		<-stopped
	}
	l.mu.Lock()
	l.clearBar()
	l.mu.Unlock()
}

// Event prints a log line above the bar.
func (l *Live) Event(e scan.Event) {
	if l.verb == Quiet {
		return
	}
	if e.Level == scan.Debug && l.verb < Verbose {
		return
	}
	line := FormatEvent(l.style, e)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearBar()
	fmt.Fprintln(l.w, line)
	l.drawBar()
}

// FormatEvent renders one live log line:
//
//	[17:28:04] INFO     vulns    OSV feed loaded
//	===> [17:28:05] HIGH     config   sshd: PasswordAuthentication yes
func FormatEvent(s Style, e scan.Event) string {
	clock := s.Dim("[" + e.Time.Format("15:04:05") + "]")
	mod := Pad(e.Module, 8)
	var level string
	switch e.Level {
	case scan.Found:
		return s.Bold("===>") + " " + clock + " " + s.Severity(e.Finding.Severity, 8) + " " + mod + " " + e.Message
	case scan.Debug:
		level = s.Dim(Pad("DEBUG", 8))
	case scan.Info:
		level = s.Blue(Pad("INFO", 8))
	case scan.OK:
		level = s.Green(Pad("OK", 8))
	case scan.Warn:
		level = s.Yellow(Pad("WARN", 8))
	case scan.Error:
		level = s.Red(Pad("ERROR", 8))
	}
	return clock + " " + level + " " + mod + " " + e.Message
}

// Lines is a scan.Sink for non-interactive stderr with -v: plain log lines,
// no redraws, no bar.
type Lines struct {
	mu   sync.Mutex
	w    io.Writer
	verb Verbosity
}

// NewLines creates a line sink.
func NewLines(w io.Writer, verb Verbosity) *Lines { return &Lines{w: w, verb: verb} }

func (l *Lines) ModuleStart(index, total int, name string) {}
func (l *Lines) Progress(int, int)                         {}
func (l *Lines) Status(string)                             {}
func (l *Lines) ModuleEnd(string, time.Duration)           {}

func (l *Lines) Event(e scan.Event) {
	if e.Level == scan.Debug && l.verb < Verbose {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.w, FormatEvent(Style{}, e))
}
