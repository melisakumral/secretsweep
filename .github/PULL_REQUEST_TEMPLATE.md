## Summary

## Checklist

- [ ] `gofmt -l .` prints nothing
- [ ] `go vet ./...` and `golangci-lint run ./...` are clean
- [ ] `go test ./...` passes, with tests for new behaviour
- [ ] README or docs updated if flags or output changed
- [ ] Test credentials are assembled at run time; no complete provider-shaped value is committed
