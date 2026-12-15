# Architecture

secretsweep is a single Go binary built only on the standard library. It
reads files, never the network.

```mermaid
flowchart LR
    subgraph cli[cmd/secretsweep]
        scanCmd[scan]
        rulesCmd[rules]
        baseCmd[baseline]
        serveCmd[serve]
    end
    rules[internal/rules<br/>built-in + JSON rules]
    entropy[internal/entropy<br/>Shannon entropy, tokens]
    scan[internal/scan<br/>walker, detector,<br/>example filter]
    baseline[internal/baseline<br/>fingerprint file]
    report[internal/report<br/>table / json / markdown]
    server[internal/server<br/>HTTP + SSE + token guard]
    demo[internal/demo<br/>generated project]
    ui[(embedded UI<br/>HTML, CSS, JS)]

    scanCmd --> scan --> report
    baseCmd --> scan
    baseCmd --> baseline
    scanCmd --> baseline
    rulesCmd --> rules
    scan --> rules
    scan --> entropy
    serveCmd --> server
    serveCmd -. -demo .-> demo
    server --> scan
    server --> baseline
    server --> ui
```

## Detection pipeline

For each line of each file:

1. **Rules** (`internal/rules`). Every rule has lower-case keywords that must
   appear in the line before its regular expression runs, so most lines cost
   a few substring checks. The captured value can be required to reach a
   minimum entropy. Rules run most specific first; a span claimed by one rule
   is not reported again by a later one.
2. **Entropy** (`internal/entropy`). Runs of base64-alphabet bytes of at least
   20 characters that are assigned (preceded by `=`, `:`, `=>` or a quote) are
   classified as hex or base64 and compared with a per-alphabet threshold
   (3.0 and 4.3 bits per byte). Words and identifiers are rejected by
   requiring a mix of letters and digits or of both cases.
3. **Example filter** (`internal/scan/allow.go`). A value is suppressed, with
   a reason, when it contains a documentation word (`example`, `placeholder`,
   `changeme`, ...), repeats few distinct characters, contains a run such as
   `12345678`, is a UUID, or for assignment rules is a variable reference
   (`${VAR}`, `<value>`, `process.env.X`) or a code expression. Lines naming a
   checksum or digest suppress entropy-only findings. `secretsweep:allow` on a
   line suppresses everything on it. Files under test or fixture paths are
   ranked one severity lower.

Suppressed findings are kept and can be listed with `-show-suppressed`;
they never affect the exit status.

## Fingerprints and the baseline

A fingerprint is the first 20 hex characters of
`SHA-256(rule \0 path \0 value)`. It does not include the line number, so a
baseline survives edits elsewhere in the file, and it does not reveal the
value. `secretsweep baseline` writes the fingerprints of all open findings;
`scan` marks matching findings as baselined and fails only on the rest.
Entries that no longer match are reported as no longer present.

## Dashboard

`serve` scans at start, then polls the tree every two seconds (names,
sizes, modification times) and rescans on change. Each scan is recorded in
an in-memory history that counts new and fixed findings by fingerprint, and
connected browsers are told over server-sent events to reload the state.

The state endpoint carries findings with redacted values and, per file, a
48-cell heat profile (the maximum line entropy of each bucket). The file
endpoint returns the lines of one scanned file with every detected value
redacted and private key bodies hidden, plus the per-line entropy that the
heat strip draws.

`serve -demo` writes the fictional project from `internal/demo` into a
temporary directory stage by stage, scanning after each stage to build a
history, and deletes the directory on exit. Its credentials are assembled at
run time from split prefixes and hash-derived noise.
