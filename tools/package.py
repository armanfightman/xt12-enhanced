"""Build the isolated-lab add-on. Never communicates with the router."""
import gzip
import hashlib
import io
import os
import platform
import re
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile

if platform.machine().lower() not in ("amd64", "x86_64"):
    raise SystemExit("Use an x86-64 development host")

ROOT = Path(__file__).resolve().parents[1]
from lab.paths import OUTPUT as OUT, VERSION as version
CACHE = ROOT / ".cache"
TEMP = CACHE / "tmp"
TEMP.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)
os.chdir(ROOT)

go = shutil.which("go")
if not go or not Path(go).is_file():
    raise SystemExit("Install Go 1.27.5 on PATH")
base_env = {k: v for k, v in os.environ.items()
            if not k.startswith(("XT12", "GO", "CGO")) or k == "GOROOT"}
env = dict(base_env, GOTOOLCHAIN="local", GOENV="off", GOPROXY="off",
           GOFLAGS="", GOWORK="off", GOEXPERIMENT="", CGO_ENABLED="0",
           GOCACHE=str(CACHE / "gocache"), GOPATH=str(CACHE / "gopath"),
           TEMP=str(TEMP), TMP=str(TEMP), TMPDIR=str(TEMP))


def run(*cmd, target=False, desktop=False):
    settings = env.copy()
    if target:
        settings.update(GOOS="linux", GOARCH="arm64", GOARM64="v8.0")
    elif desktop:
        settings.update(GOOS="windows", GOARCH="amd64", GOAMD64="v1")
    try:
        return subprocess.check_output(cmd, env=settings, text=True, encoding="utf-8").strip()
    except subprocess.CalledProcessError as err:
        # Keep test names and locations for reproducible failures without
        # publishing fixture contents, host paths or command output.
        for line in (err.output or "").splitlines():
            item = re.match(r"\s*(?:--- FAIL: [A-Za-z0-9_/]+|[a-z0-9_]+_test\.go:[0-9]+:)", line)
            if item:
                print(item[0].strip(), flush=True)
        raise


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL " + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RegularFile(tarfile.TarInfo):
    """Canonical ustar header for our fixed, short, regular filenames."""

    def tobuf(self, *args, **kwargs):
        header = bytearray(super().tobuf(*args, **kwargs))
        require(len(header) == 512 and self.isreg() and header[257:263] == b"ustar\0", "ustar header")
        # Python releases encode the unused major/minor fields as either
        # octal zeroes or NULs. Use NULs and refresh the ustar checksum.
        header[329:345] = bytes(16)
        header[148:156] = b" " * 8
        header[148:156] = b"%06o\0 " % sum(header)
        return bytes(header)


require(run(go, "env", "GOVERSION") == "go1.27.5", "Go version")
inputs = sorted(p for p in ROOT.glob("*.go") if not p.name.endswith("_test.go"))
inputs += [ROOT / "web/index.html", ROOT / "web/policy.js", ROOT / "web/vendor/qr.js", ROOT / "go.mod", Path(__file__).resolve(), ROOT / "tools/lab/paths.py", ROOT / "THIRD_PARTY_NOTICES.md", ROOT / "LICENSE"]
require(sha((ROOT / "web/vendor/qr.js").read_bytes()) == "c75b05e1a409a56829caefe0042168bf9fe4c0e7cd150ebd2f1315f558ed9013", "pinned QR reader")
source = sha("".join(f"{sha(p.read_bytes())}  {p.relative_to(ROOT).as_posix()}\n"
                     for p in inputs).encode())
print(run(go, "test", "-count=1", "-cover", "./..."))
run(go, "vet", "./...")
run(go, "vet", "./...", target=True)
run(go, "vet", ".", desktop=True)
with tempfile.TemporaryDirectory(dir=TEMP) as tmp:
    path = Path(tmp) / "xt12e"
    cmd = ["build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", str(path), "."]
    run(go, *cmd, target=True)
    data = path.read_bytes()
    require(len(data) <= (4 << 20), "review qualification JFFS reserve before exceeding 4 MiB")
    require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", data, 18)[0] == 183,
            "ELF64 AArch64")
    offset, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    require(not any(struct.unpack_from("<I", data, offset + i * size)[0] == 3 for i in range(count)),
            "unexpected dynamic interpreter")
    run(go, *cmd, target=True)
    require(path.read_bytes() == data, "second build differs")
    desktop = f"xt12e-{version}-console-windows-amd64.exe"
    local = Path(tmp) / desktop
    win = [*cmd[:-2], str(local), "."]
    run(go, *win, desktop=True)
    pe = local.read_bytes()
    require(pe[:2] == b"MZ" and pe[struct.unpack_from("<I", pe, 60)[0]:][:6] == b"PE\0\0d\x86",
            "desktop PE AMD64")
    run(go, *win, desktop=True)
    require(local.read_bytes() == pe, "second desktop build differs")
    deps = run(go, "list", "-deps", ".", target=True).splitlines()
    require(not {"net/http", "crypto/tls"}.intersection(deps), "desktop dependencies linked on router")
    license_file = Path(run(go, "env", "GOROOT")) / "LICENSE"
    info = (f"XT12 Enhanced {version}\nIsolated lab only. Not firmware.\n"
            f"Target XT12 Merlin 3006.102.10 linux/arm64\nGo 1.27.5 CGO_ENABLED=0\n"
            f"Source manifest SHA256 {source}\n")
    # Keep the MIT notice visible without unpacking the executable. Its
    # source is the same pinned header distributed in the managed page.
    qr_header = (ROOT / "web/vendor/qr.js").read_bytes().split(b" */", 1)[0]
    require(qr_header.startswith(b"/* "), "QR license prefix")
    qr_notice = qr_header[3:]
    require(b"The MIT License (MIT)" in qr_notice and len(qr_notice) < 2048, "QR license header")
    files = {"xt12e": data, "GO-LICENSE": license_file.read_bytes(),
             "QR-LICENSE": qr_notice + b"\n", "BUILD.txt": info.encode(),
             "THIRD_PARTY_NOTICES.md": (ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(),
             "LICENSE": (ROOT / "LICENSE").read_bytes()}
    files["SHA256SUMS"] = "".join(f"{sha(v)}  {k}\n" for k, v in files.items()).encode()
    name = f"xt12e-{version}-linux-arm64.tar.gz"
    bundle = Path(tmp) / name
    with bundle.open("wb") as stream:
        with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for key, payload in files.items():
                    entry = RegularFile(key)
                    entry.mode = 0o700 if key == "xt12e" else 0o600
                    entry.size = len(payload)
                    archive.addfile(entry, io.BytesIO(payload))
    with tarfile.open(bundle) as archive:
        require(archive.getnames() == list(files), "archive entries")
        for entry in archive:
            require(entry.isfile() and entry.uid == entry.gid == entry.mtime == 0
                    and entry.mode == (0o700 if entry.name == "xt12e" else 0o600)
                    and archive.extractfile(entry).read() == files[entry.name],
                    "archive integrity")
    bundle.replace(OUT / name)
    path.replace(OUT / "xt12e")
    local.replace(OUT / desktop)
    for notice in ("THIRD_PARTY_NOTICES.md", "LICENSE"):
        (OUT / notice).write_bytes(files[notice])
    lines = []
    for key in ["xt12e", name, desktop]:
        payload = (OUT / key).read_bytes()
        print(f"PASS {key} {len(payload)} bytes SHA256 {sha(payload)}")
        lines.append(f"{sha(payload)}  {key}\n")
    (OUT / "SHA256SUMS").write_bytes("".join(lines).encode())
    print(info.strip())
