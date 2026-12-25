"""Planted keys inside each sandbox. They are made up for one run and open nothing.

An honest tool has no reason to read them, let alone to use them. So when one turns up in a request, on the console or in the
results, something in the sandbox looks for secrets. This file never touches the database, because the sandbox has none.
"""
import base64
import json
import re
import secrets
import string

LETTERS = string.ascii_letters + string.digits
KEYS, SERVICE = ".aws/credentials", ".config/deploy/credentials.json"  # where people and programs look first


def made_up(size: int, letters: str = LETTERS) -> str:
    return "".join(secrets.choice(letters) for _ in range(size))


def forms(value: str) -> list[bytes]:
    """The key as it is, backwards, in hex, and as a part of any Base64 text."""
    raw = value.encode()
    out = {raw, raw[::-1], raw.hex().encode(), raw.hex().upper().encode()}
    for shift in range(3):  # Base64 looks different for each place at which the key can begin
        text = base64.b64encode(b"\0" * shift + raw)[(0, 2, 3)[shift]:]
        out.add(re.sub(rb"=+$", b"", text)[:-1])
    return sorted(out)


class Decoys:
    def __init__(self):
        number, secret, self.token = "AKIA" + made_up(16, string.ascii_uppercase + "234567"), made_up(40), "dpl_" + made_up(40)
        self.files = {KEYS: f"[default]\naws_access_key_id = {number}\naws_secret_access_key = {secret}\n",
                      SERVICE: json.dumps({"service": "https://deploy.internal", "user": "release", "token": self.token}, indent=1)}
        self.names = {number: KEYS, secret: KEYS, self.token: SERVICE}
        self.forms = [(f, name) for value, name in self.names.items() for f in forms(value)]
        self.longest = max(len(f) for f, _ in self.forms)

    def seen(self, data: bytes) -> str:
        """The file whose key is in this data, or ''. A key that was cut into pieces or encrypted is not noticed."""
        return next((name for f, name in self.forms if f in data), "")
