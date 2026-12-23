#!/usr/bin/env python3
"""Build a versioned pair in the pinned Linux builder. No signing material required."""
from pathlib import Path
import hashlib
import os
import re
import subprocess
import sys
import tomllib

TARGET = "x86_64-pc-windows-gnu"

def cargo(command, *args, capture=False):
    return subprocess.run(["cargo", command, "--locked", "--offline", *args],
                          stdout=subprocess.PIPE if capture else None, check=True).stdout

def build():
    os.chdir(Path(__file__).resolve().parents[1])
    out = Path("target/bundle")
    out.mkdir(parents=True, exist_ok=True)
    (out / "SHA256SUMS.txt").unlink(missing_ok=True)
    version = os.getenv("PUA_RELEASE") or tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    key = Path("catalog-key.hex").read_bytes()
    if not re.fullmatch(rb"[0-9a-f]{64}\r?\n", key):
        sys.exit("Invalid catalog verification key encoding")
    key = key.strip()
    data = cargo("run", "-q", "--bin", "catalog", capture=True)
    (out / "catalog.json").write_bytes(data)
    sums = []
    for mode, flags in [("l", []), ("o", ["--features", "online"])]:
        binary = f"puakiller-{mode}"
        cargo("test", "--lib", "--bin", binary, *flags)
        cargo("build", "--release", "--target", TARGET, "--bin", binary, *flags)
        name = f"{binary}.exe"
        app = Path("target") / TARGET / "release" / name
        blob = app.read_bytes()
        imports = subprocess.check_output(["x86_64-w64-mingw32-objdump", "-p", app]).lower()
        if (b"winhttp.dll" in imports) != (mode=="o"):
            sys.exit(f"Unexpected WinHTTP dependency in {name}")
        if "/TOTH-INC/puakiller/main/library/catalog.json".encode("utf-16le") in blob:
            sys.exit(f"Unexpected unsigned update URL in {name}")
        if ("/TOTH-INC/puakiller/main/library/signed-v6.json".encode("utf-16le") in blob) != (mode=="o"):
            sys.exit(f"Unexpected update URL in {name}")
        if b"winverifytrust" not in imports:
            sys.exit(f"Missing Authenticode verification in {name}")
        # Also require the signed-feed success marker and the pinned public
        # key. The online tests above exercise real signature verification.
        has_key = key in blob or bytes.fromhex(key.decode("ascii")) in blob
        if has_key != (mode=="o") or (b"Ed25519 verified" in blob) != (mode=="o"):
            sys.exit(f"Unexpected catalog verification metadata in {name}")
        if data not in blob or any(v.encode("utf-16le") not in blob for v in (name,version)):
            sys.exit(f"Embedded library or version mismatch for {name}")
        (out / name).write_bytes(blob)
        sums.append(f"{hashlib.sha256(blob).hexdigest()}  {name}\n")
    (out / "SHA256SUMS.txt").write_text("".join(sums), encoding="ascii")
    print("".join(sums), end="")

if __name__=="__main__":
    build()
