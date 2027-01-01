# Development and verification

Use a disposable working directory on an x86-64 host running Windows or Linux, an ordinary user and LF checkouts. Linux ARM64 selects router code and is a cross-compilation target only. Run commands from the top of the checkout. No router, firmware, SDK, privileged shell or external resolver is needed.

## Toolchain

- Go 1.27.5 on PATH. [go.mod](../go.mod) declares the language floor. `xt12.local/enhanced` is a local module identifier. No module fetch is required.
- Python 3.12 (tested with 3.12.14), standard library only. Substitute `python` for `python3` on Windows.
- Node.js 24 (tested with 24.21.0) for the JS parser and parity checks. The optional browser pass uses a separately provisioned Playwright 1.62.1 and Chromium or Chrome.

```sh
python3 -B tools/check.py
python3 -B tools/package.py
```

[check.py](../tools/check.py) disables the Go proxy, workspace and toolchain switching. It checks local Markdown file targets, reader integrity, notices, formatting, the JS corpus, synthetic CSV measurements, host and target vet, host tests, all three example outputs and an ARM64 cross-build. Expect `PASS Linux ARM64 cross-build` and exit code zero. The test tools use temporary files, mock command output and local loopback TLS. Avoid setting XT12 environment variables.

### Why does one test skip?

An ordinary `go test` skips `TestBrowserContract` because the fixture requires a parent process to keep its stdin pipe open. This applies on both host platforms. [The Node driver](../tools/console-smoke.cjs) starts a separate Go test executable during `check.py`, verifies the temporary test CA, loads the embedded panel and checks the simulated status over mutual TLS on loopback. Look for `PASS TestBrowserContract`. The driver uses no stored credentials. The optional one-use login and real OpenSSH transport are outside that check. Without Node, plain `go test` also skips parser parity. The full check requires Node.

### Local packaging

[package.py](../tools/package.py) uses the exact pinned Go version, repeats each binary build with trimmed paths and disabled VCS metadata, checks the ELF architecture, absence of an ELF interpreter, the 4 MiB budget and Windows PE machine type. It verifies the tar layout, timestamps and contents. Compare `out/lab.12/SHA256SUMS` from two independent source directories using the same tool versions. The archive, console and notices are local test artifacts. Keep the notices with the binaries. Digests detect differences and do not authenticate a publisher.

The [workflow](../.github/workflows/check.yml) installs tools on an Ubuntu runner before invoking the offline checks. The optional browser, package, race and hardware passes are outside that job.

## Targeted tests

```sh
node tools/validation-test.cjs
go test -count=1 -v -run 'TestPolicyParity|TestDeviceGroup|TestChecked' .
go test -count=1 -run 'TestInterrupted|TestFailedUpgrade|TestOwnership' .
```

The parity test compares both rejection and canonical forms. Include a multibyte name in byte-budget tests. Valid public destination tests use numeric fixtures because the parser rejects TEST-NET targets. These are comparison values only. Never send test traffic to them.

The `alias*_test.go` files exercise synthetic DNS questions, virtual slot accounting and lease recovery from a previous experiment. They are test-only code. This preview uses real IPv4 answers in the checked DNS path.

[qualification.py](../tools/lab/qualification.py) evaluates measurement tables offline. Run `python3 -B tools/lab/qualification.py --self-test` to exercise incomplete data, duplicate trials and loss thresholds using generated rows. The thresholds are lab criteria. Passing them cannot qualify a device.

## Optional browser check

Use a separately provisioned Playwright 1.62.1 installation and compatible Chromium. With an existing Chrome installation, an optional setup in a disposable checkout is `npm install --ignore-scripts --no-save --package-lock=false playwright@1.62.1`. This setup needs registry access unless cached. No installation runs during the checks. Verify that `node -p "require('playwright/package.json').version"` prints the expected version. Run `node tools/panel-smoke.cjs`. To use installed Chrome set `BROWSER_CHANNEL` to `chrome`. The test opens a local file offline, walks six tabs at two widths, opens a preset, checks the two documented decisions, cancels and rejects imports, and tests export and discard. Add `--capture` for `out/panel.png`. Inspect the result and metadata before replacing any documentation image.

## Reader provenance

The checked-in reader is ready to embed. To reproduce it separately, verify the registry integrity of `qr@0.7.2` and `@esbuild/linux-x64@0.25.12`. In an isolated build directory use the upstream decode and index modules. Bundle this entry from stdin with the extracted esbuild binary.

```js
import decode from "./package/decode.js"; globalThis.xt12ReadQR = decode;
```

Use `--bundle --tree-shaking=true --format=iife --charset=utf8 --target=es2021`. Prepend the exact version line, upstream LICENSE-MIT and closing comment as in [qr.js](../web/vendor/qr.js). Compare the digest in [third-party notices](../THIRD_PARTY_NOTICES.md). Review source, terms and both digest checks before changing versions.
