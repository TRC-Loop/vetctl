<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# CLI overview

```text
vetctl <command> [arguments] [flags]
```

| Command | What it does |
|---------|--------------|
| [`scan [software...]`](scan.md) | run a scan (what the timer runs) |
| [`status`](status.md) | open findings from the last scan |
| [`show <id>`](show.md) | details and fix for one finding |
| [`accept <id>`](accept.md) | accept a risk with a reason |
| [`unaccept <id>`](unaccept.md) | withdraw an acceptance |
| [`accepted`](accepted.md) | list accepted risks |
| [`diff`](diff.md) | drift since the previous scan |
| [`report [scan]`](report.md) | full report as text or JSON |
| [`history`](history.md) | list saved scans |
| [`versions`](versions.md) | export versions: JSON, CSV, CycloneDX, SPDX |
| [`feeds`](feeds.md) | update or inspect cached feeds |
| [`watch`](watch.md) | run the always-on watcher |
| [`canary`](canary.md) | create and list canary files |
| [`config`](config.md) | create or check the config file |
| [`update`](update.md) | self-update, verified with minisign |
| [`version`](version.md) | print the version |
| `completion` | shell completion for bash, zsh, fish, PowerShell |

## Global flags

| Flag | Meaning |
|------|---------|
| `-c`, `--config <file>` | config file (default `/etc/vetctl/config.toml`, env `VETCTL_CONFIG`) |
| `--json` | machine readable JSON on stdout, JSON errors on stderr |
| `-q`, `--quiet` | print only the essentials |
| `-v`, `--verbose` | print more detail (wins over `--quiet`) |
| `--color auto\|always\|never` | color output; `auto` respects `NO_COLOR` and `TERM=dumb` |
| `--no-color` | same as `--color=never` |
| `--no-input` | never prompt; fail with exit code 5 when input is missing |

## Output conventions

- **stdout** carries the data you asked for: findings, reports, JSON.
- **stderr** carries everything else: the live log, the progress bar, notes,
  hints and errors.
- The live log and progress bar only appear when stderr is a terminal. Piped
  or under cron, output is plain and line oriented.
- Color is never the only signal: every severity and status is also written
  as a word.
- Empty results print a short message at a terminal, `[]` with `--json`, and
  nothing when piped.

## Shell completion

```sh
vetctl completion bash | sudo tee /etc/bash_completion.d/vetctl
vetctl completion zsh > "${fpath[1]}/_vetctl"
vetctl completion fish > ~/.config/fish/completions/vetctl.fish
```

Completion includes finding IDs from the last scan for `show` and `accept`.
