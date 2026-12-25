"""Check an evidence package without the platform. Copy this file anywhere; it needs Python and `pip install cryptography`.

    python check_evidence.py evidence.zip --key signing-key.pem

Get the key from the platform (page System) or from its administrator, and not from the person who sends the package.
Ends with 0 when everything is right, 1 when something was changed, and 2 when it could not be proven who made the package.
Nothing is unpacked, so a hostile package can do no harm.
"""
import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

LIST, SIGNATURE, SMALL = "SHA256SUMS", "SHA256SUMS.sig", 64 * 1024 * 1024


def digest(z: zipfile.ZipFile, name: str) -> str:
    h = hashlib.sha256()
    with z.open(name) as f:
        while part := f.read(1 << 20):
            h.update(part)
    return h.hexdigest()


def small(z: zipfile.ZipFile, name: str) -> bytes:
    with z.open(name) as f:
        data = f.read(SMALL + 1)
    if len(data) > SMALL:
        raise ValueError(f"{name} is too large")
    return data


def check(package: Path, pem: bytes | None) -> tuple[list[str], list[str], str | None]:
    """What is wrong, what else a reader has to know, and the fingerprint of the key that signed it."""
    wrong, notes, signer = [], [], None
    with zipfile.ZipFile(package) as z:
        names = [i.filename for i in z.infolist()]
        if len(names) != len(set(names)):
            wrong.append("two files in the package have the same name")
        if LIST not in names or "manifest.json" not in names:
            return [*wrong, "this is not an evidence package: SHA256SUMS or manifest.json is missing"], notes, None
        raw, listed = small(z, LIST), {}
        for line in raw.decode("utf-8").split("\n"):
            if not line:
                continue
            m = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not m or m[2] in listed:
                wrong.append(f"a line of {LIST} can not be read: {line[:120]!a}")
            else:
                listed[m[2]] = m[1]
        if SIGNATURE in names and pem:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
            key = load_pem_public_key(pem)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("the key is not an Ed25519 key")
            try:
                key.verify(small(z, SIGNATURE), raw)
                signer = hashlib.sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
            except InvalidSignature:
                wrong.append("the signature does not belong to this package and this key")
        for name in sorted(set(names) - set(listed) - {LIST, SIGNATURE}):
            wrong.append(f"not in the list of the package: {name[:200]!a}")
        for name, want in listed.items():
            if name not in names:
                wrong.append(f"missing: {name[:200]!a}")
            elif digest(z, name) != want:
                wrong.append(f"changed: {name[:200]!a}")
        manifest = json.loads(small(z, "manifest.json"))
        for run in manifest["runs"]:
            for f in run["files"]:
                if f["state"] == "included":
                    if listed.get(f["file"]) != f["recorded_sha256"]:
                        wrong.append(f"run {int(run['run'])}: {str(f['file'])[:200]!a} is not the file that was recorded")
                else:
                    notes.append(f"run {int(run['run'])}: {str(f['file'])[:200]!a} is not here: {str(f['state'])[:200]!a}")
        print(f"made at {str(manifest['made_at'])[:40]!a} by {str(manifest['made_by'])[:100]!a}, {len(manifest['runs'])} runs, {len(listed)} files")
    return wrong, notes, signer


def main() -> int:
    p = argparse.ArgumentParser(description="Check an evidence package without the platform")
    p.add_argument("package", type=Path)
    p.add_argument("--key", type=Path, help="public key of the platform, a .pem file")
    a = p.parse_args()
    try:
        wrong, notes, signer = check(a.package, a.key.read_bytes() if a.key else None)
    except Exception as exc:  # anything odd in the file means that it is not right
        print(f"WRONG: the package can not be read: {type(exc).__name__}: {str(exc)[:200]!a}")
        return 1
    for x in notes:
        print("note:", x)
    for x in wrong:
        print("WRONG:", x)
    if wrong:
        return 1
    if not signer:
        print("The files fit together, but it is NOT PROVEN who made the package: " + ("it has no signature." if a.key else "give the key with --key."))
        return 2
    print(f"OK: every file is as it was when the platform signed the package.\nKey {signer}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
