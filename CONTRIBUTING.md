# Contributing to Mazetrix

Contributions (bug fixes, CMS stack profiles, thin connector templates, benchmark harnesses, and stealth audit tests) are welcome via Pull Request on `github.com/misecx/mazetrix`.

## Local Development Checks

Before opening a Pull Request, run the full verification suite:

```bash
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o /tmp/mazetrix ./cmd/mazetrix
/tmp/mazetrix selftest -tells
rm -f /tmp/mazetrix
```

## Contribution Guidelines

By submitting a Pull Request or patch to `github.com/misecx/mazetrix`, you confirm that:
1. Your contribution is original work that you have the legal right to submit.
2. Your contribution is licensed under GNU AGPL-3.0 as part of this open-source project.
