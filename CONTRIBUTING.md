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

## Contributor License Agreement (CLA)

By submitting a Pull Request or patch to `github.com/misecx/mazetrix`, you confirm that:
1. Your contribution is original work that you have the legal right to submit.
2. You grant the repository maintainer, PhuongNA (`@misecx`), a perpetual, irrevocable, worldwide, non-exclusive, royalty-free right to use, modify, sublicense, and distribute your contribution under both GNU AGPL-3.0 and commercial licensing terms.
