// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

const defaultMaxAge = 26 * time.Hour

func repoName(b config.BackupRepo) string {
	if b.Name != "" {
		return b.Name
	}
	return b.Repository
}

func repoEnv(b config.BackupRepo, extra ...string) []string {
	env := append([]string{}, extra...)
	keys := make([]string, 0, len(b.Env))
	for k := range b.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+b.Env[k])
	}
	return env
}

func checkBackups(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	cfg := env.Config.Backup
	for _, b := range cfg.Restic {
		r.AddTotal(1)
		extra := []string{"RESTIC_REPOSITORY=" + b.Repository}
		if b.PasswordFile != "" {
			extra = append(extra, "RESTIC_PASSWORD_FILE="+b.PasswordFile)
		}
		res, err := env.Run.RunEnv(ctx, repoEnv(b, extra...), "restic", "snapshots", "--json", "--latest", "1", "--no-lock")
		latest, err := parseRestic(res, err)
		evaluateBackup(env, r, "restic", b, latest, err)
	}
	for _, b := range cfg.Borg {
		r.AddTotal(1)
		var extra []string
		if b.PasswordFile != "" {
			extra = append(extra, "BORG_PASSCOMMAND=cat "+b.PasswordFile)
		}
		res, err := env.Run.RunEnv(ctx, repoEnv(b, extra...), "borg", "list", "--last", "1", "--json", b.Repository)
		latest, err := parseBorg(res, err)
		evaluateBackup(env, r, "borg", b, latest, err)
	}
}

func cmdError(tool string, res sysx.Result, err error) error {
	if errors.Is(err, sysx.ErrNotFound) {
		return fmt.Errorf("%s is not installed", tool)
	}
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		if msg == "" {
			msg = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		return errors.New(msg)
	}
	return nil
}

// parseRestic returns the newest snapshot time (zero if there are none).
func parseRestic(res sysx.Result, err error) (time.Time, error) {
	if err := cmdError("restic", res, err); err != nil {
		return time.Time{}, err
	}
	var snaps []struct {
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal(res.Stdout, &snaps); err != nil {
		return time.Time{}, fmt.Errorf("unreadable restic output: %w", err)
	}
	var latest time.Time
	for _, s := range snaps {
		if s.Time.After(latest) {
			latest = s.Time
		}
	}
	return latest, nil
}

// parseBorg returns the newest archive time (zero if there are none).
func parseBorg(res sysx.Result, err error) (time.Time, error) {
	if err := cmdError("borg", res, err); err != nil {
		return time.Time{}, err
	}
	var out struct {
		Archives []struct {
			Time  string `json:"time"`
			Start string `json:"start"`
		} `json:"archives"`
	}
	if err := json.Unmarshal(res.Stdout, &out); err != nil {
		return time.Time{}, fmt.Errorf("unreadable borg output: %w", err)
	}
	var latest time.Time
	for _, a := range out.Archives {
		v := a.Time
		if v == "" {
			v = a.Start
		}
		t, err := parseBorgTime(v)
		if err == nil && t.After(latest) {
			latest = t
		}
	}
	return latest, nil
}

func parseBorgTime(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000000", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, v, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unknown time %q", v)
}

func evaluateBackup(env *scan.Env, r *scan.Reporter, tool string, b config.BackupRepo, latest time.Time, err error) {
	name := repoName(b)
	subject := tool + ":" + b.Repository
	if err != nil {
		r.Error(fmt.Errorf("%s repository %s: %w (check the repository, password_file and env in [[backup.%s]], then run %s manually)", tool, name, err, tool, tool))
		return
	}
	maxAge := b.MaxAge.Duration
	if maxAge <= 0 {
		maxAge = defaultMaxAge
	}
	listCmd := "restic snapshots --latest 1"
	if tool == "borg" {
		listCmd = "borg list --last 1 " + b.Repository
	}
	if latest.IsZero() {
		r.Find(finding.Finding{
			Check: "backup.none", Subject: subject, Severity: finding.Critical,
			Title:  fmt.Sprintf("%s backup %s has no snapshots", tool, name),
			Detail: "The repository is reachable but contains no backups.",
			Fix:    &finding.Fix{Commands: []string{listCmd}, Note: "Check that the backup job runs (systemctl list-timers, crontab -l) and writes to this repository."},
		})
		return
	}
	age := now(env).Sub(latest)
	if age > maxAge {
		r.Find(finding.Finding{
			Check: "backup.stale", Subject: subject, Severity: finding.High,
			Title:    fmt.Sprintf("%s backup %s is %s old (max %s)", tool, name, humanAge(age), humanAge(maxAge)),
			Detail:   fmt.Sprintf("The newest snapshot is from %s.", latest.Local().Format("2006-01-02 15:04")),
			Evidence: map[string]any{"latest": latest, "max_age": maxAge.String()},
			Fix:      &finding.Fix{Commands: []string{listCmd}, Note: "Check the backup job's logs (journalctl -u <backup unit>) and that it still runs."},
		})
		return
	}
	r.Pass("backup.fresh", fmt.Sprintf("%s backup %s is %s old", tool, name, humanAge(age)))
}

func humanAge(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}
