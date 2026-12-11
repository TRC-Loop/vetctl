// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package disk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// ataWatch are the ATA attributes whose raw value should stay at zero.
var ataWatch = map[int]string{
	5:   "reallocated sectors",
	187: "reported uncorrectable errors",
	188: "command timeouts",
	197: "pending sectors",
	198: "offline uncorrectable sectors",
}

type smartDevice struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type scanOpen struct {
	Devices []struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		Protocol  string `json:"protocol"`
		OpenError string `json:"open_error"`
	} `json:"devices"`
}

type smartMessage struct {
	String   string `json:"string"`
	Severity string `json:"severity"`
}

// smartOutput is the subset of `smartctl -a -j` vetctl reads.
type smartOutput struct {
	Smartctl struct {
		ExitStatus int            `json:"exit_status"`
		Messages   []smartMessage `json:"messages"`
	} `json:"smartctl"`
	Device struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName    string `json:"model_name"`
	SerialNumber string `json:"serial_number"`
	SmartStatus  *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	ATA *struct {
		Table []struct {
			ID     int    `json:"id"`
			Name   string `json:"name"`
			Thresh int    `json:"thresh"`
			Value  int    `json:"value"`
			Raw    struct {
				Value int64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMe *struct {
		CriticalWarning         int   `json:"critical_warning"`
		AvailableSpare          int   `json:"available_spare"`
		AvailableSpareThreshold int   `json:"available_spare_threshold"`
		PercentageUsed          int   `json:"percentage_used"`
		MediaErrors             int64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
}

// smartState is stored per device in the report for trend detection.
type smartState map[string]map[string]int64

func checkSMART(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if env.Host.IsVM() {
		r.Debug("virtual machine or container (%s): skipping S.M.A.R.T.", env.Host.Virtualization)
		return
	}
	if _, ok := env.Run.LookPath("smartctl"); !ok {
		r.Find(finding.Finding{
			Check:    "smart.missing",
			Severity: finding.Low,
			Title:    "smartctl not installed: disk health unknown",
			Detail:   "vetctl reads S.M.A.R.T. data with smartctl from smartmontools.",
			Fix:      &finding.Fix{Commands: []string{installHint(env)}},
		})
		return
	}
	devices := discoverDevices(ctx, env, r)
	if len(devices) == 0 {
		r.Debug("no S.M.A.R.T. capable devices found")
		return
	}
	r.AddTotal(len(devices))

	var prev smartState
	env.PrevState(r.StateKey("smart"), &prev)
	var history []smartState
	if env.History != nil {
		for _, rep := range env.History(10) {
			var s smartState
			if rep.GetState(r.StateKey("smart"), &s) {
				history = append(history, s)
			}
		}
	}
	cur := smartState{}
	for _, d := range devices {
		if ctx.Err() != nil {
			return
		}
		checkDevice(ctx, env, r, d, prev, history, cur)
	}
	r.SetState("smart", cur)
}

func installHint(env *scan.Env) string {
	switch env.Host.OS.Family {
	case "rhel":
		return "dnf install smartmontools"
	case "alpine":
		return "apk add smartmontools"
	case "arch":
		return "pacman -S smartmontools"
	}
	return "apt install smartmontools"
}

func discoverDevices(ctx context.Context, env *scan.Env, r *scan.Reporter) []smartDevice {
	seen := map[string]bool{}
	var out []smartDevice
	add := func(name, typ string) {
		key := name + "|" + typ
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, smartDevice{Name: name, Type: typ})
	}
	res, err := env.Run.Run(ctx, "smartctl", "--scan-open", "-j")
	if err != nil {
		r.Error(fmt.Errorf("smartctl --scan-open: %w", err))
	} else {
		var so scanOpen
		if err := json.Unmarshal(res.Stdout, &so); err != nil {
			r.Error(fmt.Errorf("smartctl --scan-open: %w", err))
		}
		for _, d := range so.Devices {
			if d.OpenError != "" {
				r.Debug("%s: %s", d.Name, d.OpenError)
			}
			add(d.Name, d.Type)
		}
	}
	for _, d := range env.Config.Disk.Devices {
		add(d.Device, d.Type)
	}
	return out
}

// deviceLabel is the stable key for history: the serial number if known.
func deviceLabel(d smartDevice, out *smartOutput) (label, key string) {
	label = d.Name
	if d.Type != "" && strings.Contains(d.Type, ",") {
		label += " (" + d.Type + ")"
	}
	key = label
	if out.SerialNumber != "" {
		key = out.SerialNumber
	}
	return label, key
}

func checkDevice(ctx context.Context, env *scan.Env, r *scan.Reporter, d smartDevice, prev smartState, history []smartState, cur smartState) {
	args := []string{"-a", "-j"}
	if d.Type != "" {
		args = append(args, "-d", d.Type)
	}
	args = append(args, d.Name)
	res, err := env.Run.Run(ctx, "smartctl", args...)
	if err != nil && !errors.Is(err, sysx.ErrNotFound) {
		r.Error(fmt.Errorf("smartctl %s: %w", d.Name, err))
		return
	}
	var out smartOutput
	if jerr := json.Unmarshal(res.Stdout, &out); jerr != nil {
		r.Error(fmt.Errorf("smartctl %s: unreadable output: %w", d.Name, jerr))
		return
	}
	label, key := deviceLabel(d, &out)
	status := out.Smartctl.ExitStatus
	if status == 0 && res.ExitCode > 0 {
		status = res.ExitCode
	}
	if status&0b11 != 0 {
		msg := smartMessages(out)
		if hint := bridgeHint(msg); hint != "" {
			r.Find(finding.Finding{
				Check:    "smart.unreadable",
				Subject:  d.Name,
				Severity: finding.Low,
				Title:    fmt.Sprintf("%s: S.M.A.R.T. not readable (%s)", d.Name, hint),
				Detail:   "smartctl could not open the device directly. Disks behind RAID controllers or USB bridges need a device type.\n" + msg,
				Fix: &finding.Fix{
					Note: "Add the device with its type to /etc/vetctl/config.toml, then check it with smartctl -a -d <type> " + d.Name,
					Diff: fmt.Sprintf("+[[disk.devices]]\n+device = %q\n+type   = %q\n", d.Name, hintType(hint)),
				},
			})
			return
		}
		r.Error(fmt.Errorf("smartctl %s: %s", d.Name, orStr(msg, "device could not be opened")))
		return
	}
	found := 0
	find := func(f finding.Finding) {
		f.Evidence = mergeEvidence(f.Evidence, map[string]any{"device": d.Name, "model": out.ModelName, "serial": out.SerialNumber})
		r.Find(f)
		found++
	}
	vals := map[string]int64{}
	cur[key] = vals
	before := prev[key]

	failed := status&(1<<3) != 0 || (out.SmartStatus != nil && !out.SmartStatus.Passed)
	if failed {
		find(finding.Finding{
			Check: "smart.failed", Subject: key, Severity: finding.Critical,
			Title:  fmt.Sprintf("%s: S.M.A.R.T. overall health FAILED", label),
			Detail: "The drive reports that it is failing. Back up its data now and replace it.",
			Fix:    &finding.Fix{Commands: []string{"smartctl -a " + d.Name}, Note: "Back up the data on this disk and replace it."},
		})
	}
	if status&(1<<4) != 0 && !failed {
		find(finding.Finding{
			Check: "smart.prefail", Subject: key, Severity: finding.High,
			Title:  fmt.Sprintf("%s: pre-failure attribute at or below threshold", label),
			Detail: "At least one pre-failure S.M.A.R.T. attribute crossed its vendor threshold.",
			Fix:    &finding.Fix{Commands: []string{"smartctl -A " + d.Name}},
		})
	}
	if status&(1<<7) != 0 {
		find(finding.Finding{
			Check: "smart.selftest", Subject: key, Severity: finding.Medium,
			Title: fmt.Sprintf("%s: self-test log contains errors", label),
			Fix:   &finding.Fix{Commands: []string{"smartctl -l selftest " + d.Name, "smartctl -t long " + d.Name}},
		})
	}

	if out.ATA != nil {
		for _, a := range out.ATA.Table {
			desc, ok := ataWatch[a.ID]
			if !ok {
				continue
			}
			attr := strconv.Itoa(a.ID)
			vals[attr] = a.Raw.Value
			if a.Raw.Value <= 0 {
				continue
			}
			ev := map[string]any{"attribute": a.Name, "id": a.ID, "raw": a.Raw.Value}
			if t := trend(history, key, attr, a.Raw.Value); t != "" {
				ev["history"] = t
			}
			find(finding.Finding{
				Check: "smart.attr", Subject: key + "|" + attr, Severity: finding.High,
				Title:    fmt.Sprintf("%s: %d %s (%s)", label, a.Raw.Value, desc, a.Name),
				Detail:   "This attribute should stay at zero. Non-zero values are an early sign of media problems; watch the trend and keep backups current.",
				Evidence: ev,
				Fix:      &finding.Fix{Commands: []string{"smartctl -A " + d.Name, "smartctl -t long " + d.Name}},
			})
			if old, ok := before[attr]; ok && a.Raw.Value > old {
				find(increaseFinding(label, key, attr, a.Name, old, a.Raw.Value, d.Name))
			}
		}
	}
	if n := out.NVMe; n != nil {
		vals["percentage_used"] = int64(n.PercentageUsed)
		vals["available_spare"] = int64(n.AvailableSpare)
		vals["media_errors"] = n.MediaErrors
		vals["critical_warning"] = int64(n.CriticalWarning)
		if n.CriticalWarning != 0 {
			find(finding.Finding{
				Check: "smart.nvme_warning", Subject: key, Severity: finding.Critical,
				Title:    fmt.Sprintf("%s: NVMe critical warning 0x%02x", label, n.CriticalWarning),
				Detail:   nvmeWarning(n.CriticalWarning),
				Evidence: map[string]any{"critical_warning": n.CriticalWarning},
				Fix:      &finding.Fix{Commands: []string{"smartctl -a " + d.Name}, Note: "Back up the data on this disk and plan a replacement."},
			})
		}
		switch {
		case n.PercentageUsed >= 90:
			find(wearFinding(label, key, d.Name, n.PercentageUsed, finding.High))
		case n.PercentageUsed >= 80:
			find(wearFinding(label, key, d.Name, n.PercentageUsed, finding.Medium))
		}
		switch {
		case n.AvailableSpareThreshold > 0 && n.AvailableSpare < n.AvailableSpareThreshold:
			find(spareFinding(label, key, d.Name, n.AvailableSpare, n.AvailableSpareThreshold, finding.Critical))
		case n.AvailableSpare < 20:
			find(spareFinding(label, key, d.Name, n.AvailableSpare, n.AvailableSpareThreshold, finding.Medium))
		}
		if n.MediaErrors > 0 {
			ev := map[string]any{"media_errors": n.MediaErrors}
			if t := trend(history, key, "media_errors", n.MediaErrors); t != "" {
				ev["history"] = t
			}
			find(finding.Finding{
				Check: "smart.nvme_media", Subject: key, Severity: finding.High,
				Title:    fmt.Sprintf("%s: %d NVMe media errors", label, n.MediaErrors),
				Detail:   "The controller detected unrecovered data integrity errors.",
				Evidence: ev,
				Fix:      &finding.Fix{Commands: []string{"smartctl -a " + d.Name}},
			})
			if old, ok := before["media_errors"]; ok && n.MediaErrors > old {
				find(increaseFinding(label, key, "media_errors", "media_errors", old, n.MediaErrors, d.Name))
			}
		}
	}
	if found == 0 {
		r.Pass("smart.health", label+" healthy")
	}
}

func increaseFinding(label, key, attr, name string, old, now int64, dev string) finding.Finding {
	return finding.Finding{
		Check:    "smart.attr_increase",
		Subject:  fmt.Sprintf("%s|%s|%d", key, attr, now),
		Severity: finding.High,
		Title:    fmt.Sprintf("%s: %s increased from %d to %d", label, name, old, now),
		Detail:   "The value grew since the previous scan. A growing count is a stronger failure signal than a constant one.",
		Evidence: map[string]any{"previous": old, "current": now},
		Fix:      &finding.Fix{Commands: []string{"smartctl -a " + dev}, Note: "Check that backups are current and plan a replacement."},
	}
}

func wearFinding(label, key, dev string, used int, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Check: "smart.nvme_wear", Subject: key, Severity: sev,
		Title:    fmt.Sprintf("%s: NVMe wear at %d%% of rated endurance", label, used),
		Evidence: map[string]any{"percentage_used": used},
		Fix:      &finding.Fix{Commands: []string{"smartctl -a " + dev}, Note: "Plan a replacement before the drive reaches 100%."},
	}
}

func spareFinding(label, key, dev string, spare, thresh int, sev finding.Severity) finding.Finding {
	return finding.Finding{
		Check: "smart.nvme_spare", Subject: key, Severity: sev,
		Title:    fmt.Sprintf("%s: NVMe available spare %d%% (threshold %d%%)", label, spare, thresh),
		Evidence: map[string]any{"available_spare": spare, "threshold": thresh},
		Fix:      &finding.Fix{Commands: []string{"smartctl -a " + dev}, Note: "Back up the data on this disk and replace it."},
	}
}

func nvmeWarning(w int) string {
	var parts []string
	bits := []string{
		"available spare below threshold",
		"temperature outside limits",
		"reliability degraded by media or internal errors",
		"media placed in read-only mode",
		"volatile memory backup failed",
		"persistent memory region read-only",
	}
	for i, b := range bits {
		if w&(1<<i) != 0 {
			parts = append(parts, b)
		}
	}
	if len(parts) == 0 {
		return "The controller reports a critical warning."
	}
	return "The controller reports: " + strings.Join(parts, "; ") + "."
}

// trend renders values from history (oldest first) and now, e.g. "0, 2, 5".
func trend(history []smartState, key, attr string, now int64) string {
	var vals []string
	for i := len(history) - 1; i >= 0; i-- {
		if v, ok := history[i][key][attr]; ok {
			vals = append(vals, strconv.FormatInt(v, 10))
		}
	}
	if len(vals) == 0 {
		return ""
	}
	vals = append(vals, strconv.FormatInt(now, 10))
	return strings.Join(vals, ", ")
}

func smartMessages(out smartOutput) string {
	var ms []string
	for _, m := range out.Smartctl.Messages {
		ms = append(ms, m.String)
	}
	return strings.Join(ms, "\n")
}

func bridgeHint(msg string) string {
	l := strings.ToLower(msg)
	switch {
	case strings.Contains(l, "megaraid"):
		return "MegaRAID controller"
	case strings.Contains(l, "unknown usb bridge"):
		return "USB bridge"
	case strings.Contains(l, "-d sat"):
		return "SAT"
	}
	return ""
}

func hintType(hint string) string {
	switch hint {
	case "MegaRAID controller":
		return "megaraid,0"
	}
	return "sat"
}

func mergeEvidence(a, b map[string]any) map[string]any {
	if a == nil {
		a = map[string]any{}
	}
	for k, v := range b {
		if v == "" {
			continue
		}
		if _, ok := a[k]; !ok {
			a[k] = v
		}
	}
	return a
}

func orStr(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
