# Contributing

Thanks for taking the time to improve secretsweep.

## Development

secretsweep uses only the Go standard library. You need Go 1.25 or newer
and, for linting, golangci-lint v2.

```sh
make fmt vet lint test   # or the individual go commands
make selfscan            # the repository must pass its own scan
make demo                # dashboard with the generated demo project, token "demo"
```

The dashboard lives in `internal/server/ui` as plain HTML, CSS and
JavaScript. There is no build step: edit, rebuild the binary, reload.

## Test credentials

Never commit a value that looks like a real credential, even an invalid
one: hosting providers scan pushes for them. Tests build values at run time
from a split prefix and hash-derived noise, for example
`"gh" + "p_" + noise("seed", 36)`. The demo project in `internal/demo` is
generated the same way into a temporary directory. Provider documentation
examples such as `AKIAIOSFODNN7EXAMPLE` are fine; secretsweep itself
filters them as examples.

## Guidelines

- Keep commits small and focused; use Conventional Commit messages
  (`feat(rules): ...`, `fix(ui): ...`, `test(scan): ...`).
- Add a test with every behaviour change. A new rule needs a match case in
  `internal/rules/rules_test.go`; the test fails if a rule has none.
- Rule ids are stable: baselines are keyed on them.
- Do not add third-party dependencies, and do not add network access.
