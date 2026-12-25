"""Copy samples to data/samples and fill in fake secrets built at run time."""
import base64
import hashlib
import io
import json
import os
import pickle
import random
import shutil
import stat
import string
import subprocess
import tarfile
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


def history() -> None:
    """A repository whose files are clean today, while two old commits hold a secret. One of them is on another branch."""
    out = ROOT / "data/samples/history"
    if out.exists():
        shutil.rmtree(out, onexc=lambda again, path, _: (os.chmod(path, stat.S_IWRITE), again(path)))  # git writes read-only files
    out.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*words: str, day: int = 1) -> None:
        when = f"2026-01-{day:02}T12:00:00+0000"  # fixed, so the commits have the same names everywhere
        subprocess.run(["git", "-c", "user.name=Sample", "-c", "user.email=sample@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *words],
                       cwd=out, env=env | {"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}, check=True, capture_output=True)

    def commit(day: int, words: str, text: str) -> None:
        (out / "settings.py").write_text(text, "utf-8", newline="\n")
        git("add", "-A")
        git("commit", "-m", words, day=day)
    clean = 'import os\n\nTOKEN = os.environ["SHOP_TOKEN"]\n'
    git("init", "-b", "main")
    git("config", "diff.noprefix", "true")  # two tricks that make a careless scan read nothing
    git("config", "color.ui", "always")
    (out / ".gitattributes").write_text("*.py -diff\n", "utf-8", newline="\n")
    commit(1, "Start", clean)
    commit(2, "Quick test", clean + f'TEST_TOKEN = "{SECRETS["{{GITHUB_TOKEN}}"]}"\n')
    commit(3, "Remove the test token", clean)
    git("switch", "-c", "old-idea")
    commit(4, "Try the cloud", clean + f'CLOUD_KEY = "{SECRETS["{{AWS_KEY}}"]}"\n')
    git("switch", "main")
    print("a repository with a history written to data/samples/history")


def pack(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


def image() -> None:
    """An image as docker save writes it, without any program inside. It can be read but never started."""
    system = {"etc/os-release": b'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.12.0\nPRETTY_NAME="Alpine Linux v3.12"\n', "etc/alpine-release": b"3.12.0\n",
              "lib/apk/db/installed": b"P:libcrypto1.1\nV:1.1.1g-r0\nA:x86_64\no:openssl\nL:OpenSSL\n\nP:busybox\nV:1.31.1-r16\nA:x86_64\no:busybox\nL:GPL-2.0-only\n\n"}
    app = {"usr/lib/python3.8/site-packages/requests-2.19.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n",
           "app/deploy.env": f"GITHUB_TOKEN={SECRETS['{{GITHUB_TOKEN}}']}\n".encode()}
    layers = [pack(system), pack(app), pack({"app/.wh.deploy.env": b""})]  # the last layer deletes the secret, which stays in the one before
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": ""}, "history": [{"created_by": "sample"}] * 3,
                         "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(x).hexdigest()}" for x in layers]}}).encode()
    name = f"{hashlib.sha256(config).hexdigest()}.json"
    names = [f"{hashlib.sha256(x).hexdigest()}/layer.tar" for x in layers]
    manifest = json.dumps([{"Config": name, "RepoTags": ["sample/shop:1.0"], "Layers": names}]).encode()
    (ROOT / "data/samples/image.tar").write_bytes(pack({name: config, **dict(zip(names, layers, strict=True)), "manifest.json": manifest}))
    print("a container image written to data/samples/image.tar")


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
    for name in ("cluster", "cluster-fixed"):
        shutil.copytree(ROOT / "samples" / name, ROOT / "data/samples" / name, dirs_exist_ok=True)
    print("settings of a cluster written to data/samples/cluster and cluster-fixed")
    history()
    image()


if __name__ == "__main__":
    main()
