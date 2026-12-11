<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Contributing

Issues, ideas and pull requests are welcome on
[GitHub](https://github.com/TRC-Loop/vetctl).

## Ground rules

- Every source file carries SPDX headers:
  ```go
  // SPDX-FileCopyrightText: 2026 Your Name
  // SPDX-License-Identifier: EUPL-1.2
  ```
- Sign off your commits (`git commit -s`) to certify the
  [Developer Certificate of Origin](https://developercertificate.org/).
- Dependencies must be MIT, BSD or Apache-2.0 licensed. CI checks this with
  `go-licenses`.
- Do not copy code or rules from Wazuh, Vuls or Lynis, and no CIS benchmark
  text.
- vetctl never changes the system on its own. Checks only read.

Pages in `docs/` use `SPDX-License-Identifier: CC-BY-NC-4.0` instead.

## Development

```sh
go build ./...
go vet ./...
go test ./...
```

Modules read the system only through `sysx.FS` and `sysx.Runner`, so tests use
fixture directories and a fake command runner instead of a real server.

## Docs

The docs are built with [Zensical](https://zensical.org):

```sh
pip install zensical
zensical serve
```

CLI reference pages are generated from the command definitions:

```sh
go run ./tools/gendocs
```
