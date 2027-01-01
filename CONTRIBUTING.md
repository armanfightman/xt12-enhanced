# Contributing to the lab

Start with a synthetic policy that demonstrates one behavior. Good first changes include a boundary case in [the shared corpus](tools/validation-test.cjs), an explanation of a validation error, or a regression test for an interrupted policy change.

1. State the expected exit and fallback for each affected source. Include a negative case. Avoid any capture from a live network.
2. For schema changes, update both validators, test backward compatibility and document the effect on rollback. Keep the Go and browser canonical output identical.
3. Follow [the development guide](docs/development.md). Run `gofmt` on edited Go files. Include test commands, host architecture, failures and skipped checks. Separate simulated behavior from packet observations.
4. Keep changes focused. Document the origin, version, license and integrity of any proposed dependency. Discuss changes to network ownership or firmware assumptions before implementation.

Use synthetic data only. See [security reporting](SECURITY.md) for confidential matters. Submit only work you have the right to contribute under [BSD-3-Clause](LICENSE). Keep third-party notices intact and identify any separately licensed material in the review.

## Conduct

Critique the proposed behavior and evidence. Respect differing experience levels. Do not harass contributors, publish personal details or pressure anyone to test on their home network. Maintainers may redact sensitive material, close unsafe requests and restrict participation for repeated abuse. Use a private maintainer channel for incidents when one is available.
