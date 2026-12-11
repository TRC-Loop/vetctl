<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Prioritisation

A server with a few hundred packages easily has dozens of known CVEs. Most of
them do not matter right now. vetctl ranks vulnerabilities by how likely they
are to hurt you, not by CVSS alone.

## Signals

| Signal | Source | Effect |
|--------|--------|--------|
| Base severity | distro advisory severity, else CVSS | starting point |
| Actively exploited | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | at least `high`, tagged `kev` |
| Likely to be exploited | [EPSS](https://www.first.org/epss/) score above `vulns.epss_threshold` (default 0.1) | one step up, tagged `epss` |
| Running and listening publicly | package files mapped by a process that listens on a public address | `critical` when already high, tagged `listening` |
| Installed but never running | no running process uses the package | lowered to `low` unless in KEV |

So `openssl` with a KEV CVE, used by nginx listening on `0.0.0.0:443`, is
critical, while the same CVE in a library nothing loads is low.

## Restart awareness

After an update, running services can keep using the old, deleted library
until they restart. The [`ops`](modules.md#ops) module lists those processes
and the restart command, and reports a pending reboot when a newer kernel is
installed than the one running.

## One finding per package

Vulnerabilities are grouped per package: one finding lists all CVEs for that
package with the worst severity, for example
`openssl 3.0.13: CVE-2024-1234 (+3 more)`. Updating the package resolves the
finding as a whole.

## Why no NVD matching

Distributions backport security fixes without changing the upstream version.
Matching `openssl 3.0.2` against NVD ranges would report CVEs Debian or Ubuntu
fixed long ago. vetctl uses the distribution's own advisories (through OSV.dev
or the distro tracker) and compares versions with the package manager's rules.
