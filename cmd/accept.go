// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"bufio"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/store"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

// parseExpiry turns "90d", "2027-06-01" or "never" into an expiry time.
func parseExpiry(v string, now time.Time) (*time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" || v == "never" {
		return nil, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", v, time.Local); err == nil {
		return &t, nil
	}
	d, err := config.ParseDuration(v)
	if err != nil || d <= 0 {
		return nil, fmt.Errorf("invalid --expires %q (want a duration like 90d, a date like 2027-06-01, or never)", v)
	}
	t := now.Add(d)
	return &t, nil
}

func newAcceptCmd(a *app) *cobra.Command {
	var reason, expires string
	c := &cobra.Command{
		Use:   "accept <id>",
		Short: "Accept the risk of a finding, with a reason",
		Long: `Accept a finding's risk. Accepted findings stay in reports but no longer
count towards the summary, exit code or notifications. Undo with
vetctl unaccept <id>. The expiry defaults to accept.default_expiry.`,
		Example: `  vetctl accept a3f9c1 --reason "port only reachable via VPN"
  vetctl accept a3f9c1 --reason "waiting for vendor fix" --expires 30d
  vetctl accept a3f9c1 --reason "legacy box" --expires 2027-06-01`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeIDs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, st, err := a.latest()
			if err != nil {
				return err
			}
			f, ok := rep.Find(args[0])
			if !ok {
				return exitcode.New(exitcode.NotFound, "FINDING_NOT_FOUND",
					fmt.Sprintf("no finding %q in the last scan", args[0]), "vetctl status")
			}
			if strings.TrimSpace(reason) == "" {
				if !a.interactive() {
					return exitcode.New(exitcode.Usage, "REASON_REQUIRED", "a reason is required",
						fmt.Sprintf("vetctl accept %s --reason \"...\"", f.ID))
				}
				fmt.Fprintf(a.stderr, "Accepting %s %s\nReason: ", f.ID, f.Title)
				line, _ := bufio.NewReader(a.stdin).ReadString('\n')
				reason = strings.TrimSpace(line)
				if reason == "" {
					return exitcode.New(exitcode.Usage, "REASON_REQUIRED", "a reason is required", "")
				}
				fmt.Fprintf(a.stderr, "Hint: next time run: vetctl accept %s --reason %q\n", f.ID, reason)
			}
			now := time.Now()
			if expires == "" && a.cfg.Accept.DefaultExpiry.Duration > 0 {
				expires = a.cfg.Accept.DefaultExpiry.String()
			}
			exp, err := parseExpiry(expires, now)
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "USAGE", err, "vetctl accept --help")
			}
			if exp == nil && a.cfg.Accept.RequireExpiry {
				return exitcode.New(exitcode.Usage, "EXPIRY_REQUIRED", "accept.require_expiry is set: --expires is required",
					fmt.Sprintf("vetctl accept %s --reason %q --expires 90d", f.ID, reason))
			}
			list, err := st.LoadAccepted()
			if err != nil {
				return err
			}
			by := ""
			if u, err := user.Current(); err == nil {
				by = u.Username
			}
			if su := os.Getenv("SUDO_USER"); su != "" {
				by = su
			}
			entry := store.Accepted{ID: f.ID, Title: f.Title, Acceptance: finding.Acceptance{Reason: reason, By: by, Created: now, Expires: exp}}
			replaced := false
			for i := range list {
				if list[i].ID == f.ID {
					list[i] = entry
					replaced = true
				}
			}
			if !replaced {
				list = append(list, entry)
			}
			if err := st.SaveAccepted(list); err != nil {
				return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl accept "+f.ID)
			}
			if a.json {
				return a.writeJSON(entry)
			}
			until := "no expiry"
			if exp != nil {
				until = "until " + exp.Format("2006-01-02")
			}
			fmt.Fprintf(a.stdout, "accepted %s (%s)\n", f.ID, until)
			return nil
		},
	}
	c.Flags().StringVarP(&reason, "reason", "r", "", "why the risk is acceptable (required)")
	c.Flags().StringVar(&expires, "expires", "", "expiry: duration (90d), date (2027-06-01) or never")
	return c
}

func newUnacceptCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "unaccept <id>",
		Short: "Withdraw an accepted risk",
		Example: `  vetctl unaccept a3f9c1
  vetctl accepted --json | jq -r '.[].id' | xargs -n1 vetctl unaccept`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := a.config(); err != nil {
				return err
			}
			st := a.store("")
			list, err := st.LoadAccepted()
			if err != nil {
				return err
			}
			var keep []store.Accepted
			found := false
			for _, e := range list {
				if e.ID == args[0] {
					found = true
					continue
				}
				keep = append(keep, e)
			}
			if !found {
				return exitcode.New(exitcode.NotFound, "NOT_ACCEPTED", fmt.Sprintf("%s is not accepted", args[0]), "vetctl accepted")
			}
			if err := st.SaveAccepted(keep); err != nil {
				return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl unaccept "+args[0])
			}
			if !a.json {
				fmt.Fprintf(a.stdout, "unaccepted %s\n", args[0])
			}
			return nil
		},
	}
}

func newAcceptedCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "accepted",
		Short: "List accepted risks",
		Example: `  vetctl accepted
  vetctl accepted --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := a.config(); err != nil {
				return err
			}
			list, err := a.store("").LoadAccepted()
			if err != nil {
				return err
			}
			if a.json {
				if list == nil {
					list = []store.Accepted{}
				}
				return a.writeJSON(list)
			}
			if len(list) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintln(a.stdout, "No accepted risks.")
				}
				return nil
			}
			s := a.style(a.stdout)
			now := time.Now()
			for _, e := range list {
				until := "no expiry"
				if e.Expires != nil {
					until = "until " + e.Expires.Format("2006-01-02")
					if !e.Expires.After(now) {
						until = s.Yellow("expired " + e.Expires.Format("2006-01-02"))
					}
				}
				fmt.Fprintf(a.stdout, "%s  %s  %s  %s\n", e.ID, until, e.Reason, s.Dim(e.Title))
			}
			return nil
		},
	}
}
