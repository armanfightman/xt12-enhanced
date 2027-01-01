"""Offline checks for a clean source checkout with Go and Node on PATH."""
import os
import platform
import shutil
import tempfile
from pathlib import Path
import subprocess as sp
import sys
import re
from hashlib import sha256

if platform.machine().lower() not in ("amd64", "x86_64"):
    raise SystemExit("Use an x86-64 development host")

root = Path(__file__).resolve().parents[1]
env = {k: v for k, v in os.environ.items()
       if not k.startswith(("XT12", "GO", "CGO")) or k in ("GOCACHE", "GOPATH", "GOROOT")}
env.update(GOTOOLCHAIN="local", GOENV="off", GOPROXY="off", GOWORK="off", CGO_ENABLED="0")


def run(*cmd, target=False):
    settings = env.copy()
    if target:
        settings.update(GOOS="linux", GOARCH="arm64")
    sp.run(cmd, check=True, cwd=root, env=settings)


def require(ok, label):
    if not ok:
        sys.exit("FAIL " + label)


qr = root / "web/vendor/qr.js"
require(sha256(qr.read_bytes()).hexdigest() ==
        "c75b05e1a409a56829caefe0042168bf9fe4c0e7cd150ebd2f1315f558ed9013", "QR digest")
for doc in [*root.glob("*.md"), *root.glob("docs/*.md"), *root.glob(".github/**/*.md")]:
    for link in re.findall(r"\]\(([^ )]+)\)", doc.read_text(encoding="utf-8")):
        if link.startswith("https://"):
            continue
        dest = (doc.parent / link.split("#")[0]).resolve()
        require(dest.is_relative_to(root) and dest.is_file(), f"{doc.name} -> {link}")
print("PASS local links and QR digest", flush=True)
run("node", "--check", "tools/panel-smoke.cjs")
run("node", "tools/validation-test.cjs")
run("go", "version")
run(sys.executable, "-B", "tools/lab/qualification.py", "--self-test")
require("BSD 3-Clause License" in (root / "LICENSE").read_text(encoding="utf-8"), "project license")
notices = (root / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
for author in ["Paul Miller", "Evan Wallace", "The Go Authors", "Lucent Technologies", "fiat-crypto"]:
    require(author in notices, "third-party notices")
formatted = sp.check_output(["gofmt", "-l", *sorted(f.name for f in root.glob("*.go"))],
                            cwd=root, env=env)
require(not formatted, "gofmt needed on " + formatted.decode().strip())
print("PASS notices and Go formatting", flush=True)
run("go", "vet", "./...")
run("go", "vet", "./...", target=True)
print("TestBrowserContract skips the ordinary suite and runs separately below.", flush=True)
run("go", "test", "-count=1", "-cover", "./...")
with tempfile.TemporaryDirectory() as work:
    binary = str(Path(work) / ("console.test.exe" if os.name == "nt" else "console.test"))
    run("go", "test", "-c", "-o", binary, ".")
    run("node", "tools/console-smoke.cjs", binary)
for name, counts in {"empty": (0, 0, 0, 0, 0), "minimal": (1, 0, 1, 0, 1),
                     "streaming": (2, 1, 2, 1, 4)}.items():
    output = sp.check_output(["go", "run", ".", "validate", "examples/" + name + ".json"],
                             cwd=root, env=env, text=True).strip()
    require(output == "PASS v1 rules=%d groups=%d sets=%d devices=%d matches=%d" % counts,
            "example counts for " + name)
    print(output, flush=True)
(root / "out").mkdir(exist_ok=True)
run("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=",
    "-o", "out/core-linux-arm64", ".", target=True)
for name in ("THIRD_PARTY_NOTICES.md", "LICENSE"):
    shutil.copyfile(root / name, root / "out" / name)
print("PASS Linux ARM64 cross-build")
