# Contributing

Contributions are welcome.

Security-sensitive changes must include tests demonstrating both the allowed
behavior and a bypass attempt that remains denied. New upstream endpoints must
document how every selector, discovery parameter, and response is scoped.

Before opening a pull request, run:

```sh
make fmt-check
make actionlint
make vet
make staticcheck
make vulncheck
make test
```

Report vulnerabilities using the process in [`SECURITY.md`](SECURITY.md).
