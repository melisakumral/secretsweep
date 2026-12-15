<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="secretsweep" width="440">
  </picture>
</p>

<p align="center">Find passwords and API keys left in source code before they are pushed.</p>

<p align="center">
  <a href="https://github.com/melisakumral/secretsweep/actions/workflows/ci.yml"><img src="https://github.com/melisakumral/secretsweep/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/melisakumral/secretsweep/actions/workflows/codeql.yml"><img src="https://github.com/melisakumral/secretsweep/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

## What it does

A credential committed by mistake does not stay private for long. Bots
watch public pushes and try the keys they find within minutes. secretsweep
scans a tree before it is pushed and reports the values that look like
credentials, so they can be removed and rotated first.

It combines two signals. Seventeen detectors match known formats (AWS,
GitHub, GitLab, Stripe, Slack, Google, SendGrid, npm, PEM private keys,
JWTs, passwords in URLs and in assignments), and entropy analysis flags
random-looking values assigned to a name even when no format matches.
Documentation keys such as `AKIAIOSFODNN7EXAMPLE`, placeholders,
`${ENV}` references and code expressions are recognised and set aside, and
findings are ranked critical, high, medium or low. A baseline records
accepted findings by fingerprint, so CI fails only on new ones.

secretsweep makes no network requests. Values are redacted in every output,
and the baseline stores hashes, not values.

## Architecture

```mermaid
flowchart LR
    files[(working tree)] --> walk[walker<br/>skips binaries, lock files,<br/>vendored trees]
    walk --> det[detector<br/>rules + entropy]
    det --> filter[example filter<br/>docs keys, placeholders,<br/>env refs, test paths]
    filter --> base[baseline<br/>fingerprints]
    base --> out[table / json / markdown<br/>exit status]
    base --> srv[dashboard<br/>loopback, token, SSE]
```

Details are in [docs/architecture.md](docs/architecture.md).

## Screenshots

The dashboard below runs on the generated demo project (`serve -demo`).

**Overview.** Each lane of the entropy sweep is one file, from line 1 to the
end, coloured by how random each line is; findings glow where they sit.

![Overview](docs/screenshots/overview.png)

**File view.** The heat strip runs along every line of the file, findings
rise above it as glowing points, and the gutter repeats the heat per line.

![File view](docs/screenshots/file-view.png)

| Findings | History |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![History](docs/screenshots/history.png) |
| **Rules** | **About** |
| ![Rules](docs/screenshots/rules.png) | ![About](docs/screenshots/about.png) |

## Install

```sh
go install github.com/melisakumral/secretsweep/cmd/secretsweep@latest
```

Or download a binary from the [releases](https://github.com/melisakumral/secretsweep/releases)
page (Linux, macOS and Windows on amd64 and arm64, with SHA-256 checksums).

## Usage

```sh
secretsweep scan                       # scan the current directory
secretsweep scan -format json src/     # json or markdown output
secretsweep scan -show-suppressed .    # also list examples and baselined findings
secretsweep scan -fail-on high .       # exit 1 only for high or critical
secretsweep rules                      # list the detectors
secretsweep rules -check 'token = "..."'   # test one line
secretsweep baseline .                 # accept current findings
secretsweep serve .                    # dashboard on 127.0.0.1:7979
secretsweep serve -demo -token demo    # dashboard with the demo project
```

Example output on the demo project (abridged):

```
SEVERITY  RULE                   LOCATION                  VALUE                 ENTROPY  FINGERPRINT
critical  aws-access-key-id      config/settings.py:9:22   AKIA****************  3.65     e4e08fd38b45291e6ae1
critical  github-token           scripts/release.sh:5:14   ghp_****************  4.80     6f7fa3477df17236ddd3
high      url-credentials        docs/deploy.md:9:27       Q5NE**************    4.06     07b7b3e02ca83826d496
low       high-entropy-string    config/signing.json:3:15  ksMn****************  4.75     31f60b7c4f3ba719ac26

...

12 open findings (4 critical, 5 high, 2 medium, 1 low) in 14 files (176 lines); 4 suppressed, 0 baselined, 3ms
```

### Exit status

| Code | Meaning |
|---|---|
| 0 | no open finding at or above `-fail-on` (default `low`; `none` never fails) |
| 1 | open findings: block the commit or the CI job |
| 2 | usage or I/O error |

### Baseline

```sh
secretsweep baseline .          # writes .secretsweep-baseline.json
git add .secretsweep-baseline.json
secretsweep scan .              # passes; prints "baseline ...: N known"
```

The baseline holds `rule`, `file`, `line` and a fingerprint, the first 20
hex characters of `SHA-256(rule, path, value)`. Line numbers are
informational, so the baseline survives edits elsewhere in the file. A new
secret, or a known one copied to another file, fails the scan again. The
scan finds `<path>/.secretsweep-baseline.json` on its own; use `-baseline`
for another location and `-no-baseline` to ignore it.

### Pre-commit hook

```sh
#!/bin/sh
# .git/hooks/pre-commit
git diff --cached --name-only --diff-filter=ACM -z | xargs -0 -r secretsweep scan -fail-on medium
```

### GitHub Actions

```yaml
- run: go install github.com/melisakumral/secretsweep/cmd/secretsweep@latest
- run: secretsweep scan -format markdown . >> "$GITHUB_STEP_SUMMARY"
```

### Tuning

| Flag | Effect |
|---|---|
| `-exclude GLOB` | skip paths; `*.pem` matches names, `docs/` a directory (repeatable) |
| `-disable ID` | turn rules off by id, e.g. `-disable jwt,url-credentials` (repeatable) |
| `-no-entropy` | report only rule matches |
| `-rules FILE` | add rules from JSON; an existing id replaces the built-in rule |
| `-max-size N` | skip files larger than N bytes (default 2 MiB) |

A line containing `secretsweep:allow` is suppressed. Custom rules:

```json
[
  {"id": "acme-api-key", "description": "ACME internal API key", "severity": "high",
   "pattern": "acme_([a-z0-9]{32})", "keywords": ["acme_"], "min_entropy": 3.5}
]
```

### Container

```sh
docker build -t secretsweep .
docker run --rm -v "$PWD:/scan:ro" secretsweep scan
SECRETSWEEP_TOKEN=change-me docker compose -f deploy/docker-compose.yml up --build
```

## Security note

- Passive and offline: secretsweep reads files and makes no network
  requests, not even to check whether a key is live.
- The dashboard binds to 127.0.0.1 and refuses any other address unless
  `-allow-remote` is given. Every API call needs the access token, compared
  in constant time; a random one is printed at start when none is set.
- Values are redacted to their first four characters in all output, private
  key bodies are never displayed, and the file view only opens files from
  the latest scan.
- Demo data uses `example.com` and the RFC 5737 documentation ranges, and
  its credentials are generated at run time; none is valid.
- A reported secret must be rotated with its provider. Deleting it in a new
  commit does not remove it from history.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT, Copyright (c) 2026 Melisa. See [LICENSE](LICENSE).
