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
	prefix  string
	status  scan.Status
	since   time.Time // when the current status text started
	frame   int
}

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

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
	var s string
	st := l.status
	spin := l.style.Accent(spinner[l.frame%len(spinner)])
	elapsed := Duration(time.Since(l.since).Truncate(time.Second))
	switch {
	case st.Total > 0:
		// A task with its own progress: replace the module bar with it.
		s = l.prefix + " " + spin + " " + l.taskLine(st, elapsed)
	case st.Text != "":
		// Waiting on one step (a request, a command): spinner and timer.
		room := max(l.width-4-visibleLen(l.prefix)-len(elapsed), 10)
		s = l.prefix + " " + spin + " " + truncate(st.Text, room) + " " + l.style.Dim(elapsed)
	default:
		s = strings.TrimRight(l.bar.String(), " ")
	}
	fmt.Fprint(l.w, "\r\x1b[K"+s)
	l.drawn = true
}

// taskLine renders "OSV: details [#####.....] 1840/6120 30% 12s".
func (l *Live) taskLine(st scan.Status, elapsed string) string {
	done, total := min(st.Done, st.Total), st.Total
	pct := float64(done) / float64(total)
	counts := fmt.Sprintf("%d/%d", done, total)
	if st.Bytes {
		counts = sizeOf(done) + " / " + sizeOf(total)
	}
	tail := fmt.Sprintf(" %s %3.0f%% %s", counts, pct*100, elapsed)
	room := l.width - 1 - visibleLen(l.prefix) - 3
	text := truncate(st.Text, max(min(room/2, 40), 12))
	barW := min(room-visibleLen(text)-visibleLen(tail)-3, 40)
	if barW < 5 {
		return truncate(text+tail, max(room, 10))
	}
	fill := int(pct * float64(barW))
	return text + " [" + l.style.Accent(strings.Repeat("#", fill)) + strings.Repeat(".", barW-fill) + "]" + tail
}

func sizeOf(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// Status sets what the module is doing now.
func (l *Live) Status(st scan.Status) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st == l.status {
		return
	}
	if st.Text != l.status.Text {
		l.since = time.Now()
	}
	l.status = st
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
	l.prefix = fmt.Sprintf("[%d/%d] %-8s", index, total, name)
	bar.Set("prefix", l.prefix)
	bar.SetWidth(max(min(l.width-1-statusWidth, 100), 40))
	l.status = scan.Status{}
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
			l.frame++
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
func (l *Lines) Status(scan.Status)                        {}
func (l *Lines) ModuleEnd(string, time.Duration)           {}

func (l *Lines) Event(e scan.Event) {
	if e.Level == scan.Debug && l.verb < Verbose {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.w, FormatEvent(Style{}, e))
}
