"""Copy samples to data/samples and fill in fake secrets built at run time."""
import base64
import pickle
import random
import shutil
import string
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
rng = random.Random(20261224)  # fixed, so scans of the same sample version are repeatable


def text(chars: str, n: int) -> str:
    return "".join(rng.choices(chars, k=n))


body = base64.b64encode(rng.randbytes(1190)).decode()
pem = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
SECRETS = {
    "{{AWS_KEY}}": "AKIA" + text("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
    "{{GITHUB_TOKEN}}": "ghp" + "_" + text(string.ascii_letters + string.digits, 36),
    "{{PRIVATE_KEY}}": f"-----BEGIN RSA {'PRIVATE'} KEY-----\n{pem}\n-----END RSA {'PRIVATE'} KEY-----",
}


class Planted:
    """Loading this pickle would run a command. Nothing here ever loads it. The scanner only reads its bytes."""

    def __reduce__(self):
        import os
        return os.system, ("echo planted",)


def main() -> None:
    out = ROOT / "data/samples/shop"
    shutil.rmtree(out, ignore_errors=True)
    for src in sorted((ROOT / "samples/shop").rglob("*")):
        if src.is_file():
            content = src.read_text("utf-8")
            for key, value in SECRETS.items():
                content = content.replace(key, value)
            dest = out / src.relative_to(ROOT / "samples/shop")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, "utf-8", newline="\n")
    (out / "models").mkdir()
    (out / "models/reranker.pkl").write_bytes(pickle.dumps(Planted(), 4))
    (out / "models/labels.pkl").write_bytes(pickle.dumps({"labels": ["refund", "shipping"]}, 4))
    print("samples written to data/samples/shop")


if __name__ == "__main__":
    main()
