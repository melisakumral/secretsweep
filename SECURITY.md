# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security tab, "Report a
vulnerability") instead of a public issue. Include the version, the steps to
reproduce and the impact you observed. Do not include real credentials. You
will get a reply within a week.

## Design notes

- secretsweep never makes a network request. It reads the files it is
  pointed at and writes only the baseline file you ask for.
- Secret values never leave the process: reports, JSON output and the
  dashboard show a redacted form (the first four characters), and private
  key bodies are hidden in the file view.
- The baseline stores truncated SHA-256 fingerprints of
  `rule, path, value`, never the value.
- `secretsweep serve` listens on 127.0.0.1 by default and refuses any other
  address unless `-allow-remote` is given.
- Every API request needs the access token (header `X-Secretsweep-Token`,
  `Authorization: Bearer`, or the `token` query parameter used by the event
  stream). Tokens are compared in constant time. A random 128-bit token is
  created when none is given.
- The file view only opens files recorded by the latest scan; other paths
  return 404.
- Responses carry `Cache-Control: no-cache`, a Content-Security-Policy
  without inline scripts or styles, and `X-Frame-Options: DENY`.
- Finding a secret is only the first step: rotate it with the provider.
  Removing it from the latest commit does not remove it from history.
