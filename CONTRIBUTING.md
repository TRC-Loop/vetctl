<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: EUPL-1.2
-->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/svg/vetctl-lockup-light.svg">
    <img alt="vetctl" src="assets/logo/svg/vetctl-lockup-dark.svg" width="320">
  </picture>
</p>

<p align="center"><strong>First of all, thanks for taking the time to contribute!</strong></p>

*Before contributing, please read the information below.*

**There are multiple ways you can contribute to vetctl:**

1. [Reporting a bug](https://github.com/TRC-Loop/vetctl/issues)
2. [Requesting a feature or a new check](https://github.com/TRC-Loop/vetctl/issues)
3. Improving the [documentation](https://trc-loop.github.io/vetctl/) (the sources are in [`docs/`](docs))
4. Writing [TOML rules](https://trc-loop.github.io/vetctl/guide/rules/) for checks that do not need Go code
5. Testing vetctl on a distro or setup we have not seen yet and telling us what broke
6. Submitting PRs

> [!IMPORTANT]
> **Found a security problem in vetctl itself?** Please do not open a public issue.
> Mail [me@arne.sh](mailto:me@arne.sh) instead.

## Code of Conduct

The rules are short because they have to be remembered, not looked up. Be respectful. Don't be rude to people asking questions, filing their first issue, or making mistakes. If you'd be embarrassed saying it face-to-face, don't type it.

Assume good faith. When something someone wrote could be read two ways, pick the charitable reading. Non-native English speakers sometimes sound blunt when they're being neutral. New contributors miss things because they haven't read the docs yet, not because they're disrespecting you. Disagree on ideas, not people. "This check has a race condition" is fine. "You clearly don't understand concurrency" is not.

Zero tolerance for harassment or discrimination. Targeting someone for their race, gender, sexuality, religion, nationality or disability, threatening, or doxxing anyone gets you banned from the project. No warnings, no debate.

Report problems to [me@arne.sh](mailto:me@arne.sh). Reports are handled privately.

*TLDR; Be nice and responsible.*

## AI-Assisted Development

**Allowance**

You may use AI tools such as Claude Code, Codex, Aider or similar. Fully autonomous systems that open PRs without human review are not allowed.

**Limits**

AI can write code, but the architecture and how things should work have to come from a human who understands them. You are responsible for every line you submit, including checking that a security check actually detects what it claims to.

**Disclosure**

State AI usage in the commit or PR description, e.g. `Assisted-by: Claude Code`. This is for transparency only and doesn't lead to different handling of the contribution.

*TLDR; Yes.*

## Developer Certificate of Origin (DCO)

### Full DCO text

The full, unmodified text of the Developer Certificate of Origin 1.1 is in [DCO.md](DCO.md). When you sign off a commit, that's what you're attesting to.

### Why

Two things matter when you send code to vetctl:

1. You actually wrote it, or you have the right to submit it under the project's EUPL-1.2 license. Code copied from an incompatible project, code owned by your employer, or AI-generated code can't be accepted unless the permissions check out.
2. You're fine with it being EUPL-1.2 from that point on. Once it's merged it stays under that license.

The DCO is how you confirm both, in one line, per commit.

### How to sign off

Set your name and email in git, once:

```bash
git config --global user.name "John S."
git config --global user.email "john@example.com"
```

Then pass `-s` when you commit:

```bash
git commit -s -m "Handle missing smartctl JSON fields"
```

That adds a line at the bottom of your commit message:

```text
Signed-off-by: John S. <john@example.com>
```

PRs with commits that are missing the sign-off can't be merged until it is added.

> [!TIP]
> If you use Claude Code or Codex, tell it `Add -s to git commits.`

## Commit Messages

Keep commit messages to **one line in the imperative mood**: "Add nginx HSTS check", not "Added" or "Adds". Keep it under about 72 characters. Put longer explanations in the PR description, not the commit.

```text
Add Nginx Proxy Manager admin port check
Fix dpkg version comparison with tilde
Document the report schema
```

Don't forget to sign off your commits per the DCO above.

## Pull Requests and Reviews

vetctl is maintained by one person in their free time. I go through new issues and pull requests about once a week, so a reply can take a few days. If nobody has answered after two weeks, a friendly ping on the issue or PR is welcome.

**Open an issue first for features and large changes.** Bug fixes and small improvements can go straight to a PR. For a new module, a change in how something behaves, or a PR of more than about 500 changed lines, please open an issue (or comment on an existing one) and wait until we have agreed on the approach.

**Keep pull requests small.** One change per PR. Large work is easier to review, and to land, as a series of small PRs that each make sense on their own.

**First PRs need a click from me.** For first-time contributors, GitHub waits for a maintainer to approve the CI run. That's normal and doesn't mean anything is wrong with your PR.

*TLDR; Issue first for big things, small PRs, expect about a week.*

## Branches

**Send every pull request to `main`.** Branch off `main`, give the branch a short descriptive name (`fix/dpkg-tilde`, `check/nginx-hsts`), and keep unrelated changes out of it. One branch per change.

`main` may be in a half-finished state between releases. If something on `main` looks broken, check the open PRs and issues before reporting it.

## Development

```bash
go build ./...
go vet ./...
go test ./...
```

Modules read the system only through `sysx.FS` and `sysx.Runner`, so tests use fixture directories and a fake command runner instead of a real server. Every check needs a test with a fixture that triggers it and one that passes.

The docs are built with [Zensical](https://zensical.org):

```bash
pip install zensical
go run ./tools/gendocs   # regenerate the CLI reference from the commands
zensical serve
```

## vetctl-specific

vetctl runs as root on other people's servers, so a few extra rules apply:

- **Read-only.** Checks never change the system. No fixing, no restarting, no installing, and no fix suggestions in findings: explain the problem and link references instead.
- **No telemetry or phone-home.** Every network request must be documented in [Feeds and network use](docs/guide/feeds.md) and must work from cache with `--offline`.
- **Only free, open data.** Defaults must not need an account, API key or license.
- **Secrets stay secret.** Never put a found secret into a finding, log line or report. Mask it.
- **No copied content.** No code or rules from Wazuh, Vuls or Lynis, and no CIS benchmark text.
- **Licenses.** Dependencies must be MIT, BSD or Apache-2.0 licensed. Every file carries SPDX headers:
  ```go
  // SPDX-FileCopyrightText: 2026 Your Name
  // SPDX-License-Identifier: EUPL-1.2
  ```
  Documentation in `docs/` is CC BY-NC 4.0 and uses the CC-BY-NC-4.0 identifier.
- **Brand.** The vetctl name and logo are not open source (see [LicenseRef-vetctl-Brand](LICENSES/LicenseRef-vetctl-Brand.txt)). Forks must use their own.
- **Configurable.** Thresholds, allow lists and anything a reasonable admin might disagree with belong in the config, with a sensible default.
