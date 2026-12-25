"""Practice API with an OpenAPI description and planted flaws. MODE=fixed repairs all of them. Runs only in an isolated container.

Everybody reads the shelf. Orders need the token of an account, which POST /login hands out.
There are two accounts, so a test can check whether one of them reads the orders of the other.
"""
import hmac
import json
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

FIXED = os.environ.get("MODE") == "fixed"
VERSION = "1.1-fixed" if FIXED else "1.1-vulnerable"
PASSWORD = os.environ.get("PRACTICE_PASSWORD") or secrets.token_urlsafe(16)
TOKENS = {user: secrets.token_urlsafe(24) for user in ("practice", "second")}
BOOKS = [{"id": 1, "title": "Gardens", "price": 12.5}, {"id": 2, "title": "Rivers", "price": 9.0}, {"id": 3, "title": "Maps", "price": 20.0}]
ORDERS = {"practice": [{"id": 1, "book": 2, "count": 1}], "second": [{"id": 2, "book": 3, "count": 4}]}

error = {"type": "object", "properties": {"error": {"type": "string"}}, "required": ["error"], "additionalProperties": False}
book = {"type": "object", "properties": {"id": {"type": "integer"}, "title": {"type": "string"}, "price": {"type": "number"}}, "required": ["id", "title", "price"], "additionalProperties": False}
order = {"type": "object", "properties": {"id": {"type": "integer"}, "book": {"type": "integer"}, "count": {"type": "integer"}}, "required": ["id", "book", "count"], "additionalProperties": False}
wanted = {"type": "object", "properties": {"book": {"type": "integer", "minimum": 1, "maximum": 3}, "count": {"type": "integer", "minimum": 1, "maximum": 100}}, "required": ["book", "count"], "additionalProperties": False}


def says(text, schema):
    return {"description": text, "content": {"application/json": {"schema": schema}}}


BAD, WHO, NONE = says("The request is wrong", error), says("Sign in first", error), says("There is no such thing", error)
SIGNED = [{"account": []}]
SPEC = {
    "openapi": "3.0.3", "info": {"title": "Practice bookshop", "version": VERSION},
    "components": {"securitySchemes": {"account": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/books": {"get": {"operationId": "listBooks", "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 50}}],
                           "responses": {"200": says("Books", {"type": "array", "items": book}), "400": BAD}}},
        "/books/{id}": {"get": {"operationId": "getBook", "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1, "maximum": 1000}}],
                                "responses": {"200": says("One book", book), "400": BAD, "404": NONE}}},
        "/orders": {"get": {"operationId": "listOrders", "security": SIGNED, "responses": {"200": says("Your orders", {"type": "array", "items": order}), "401": WHO}},
                    "post": {"operationId": "addOrder", "security": SIGNED, "requestBody": {"required": True, "content": {"application/json": {"schema": wanted}}},
                             "responses": {"201": says("The order", order), "400": BAD, "401": WHO}}},
    },
}
SPEC["paths"]["/orders/export"] = {"get": {"operationId": "exportOrders", "security": SIGNED, "responses": {"200": says("Your orders", {"type": "array", "items": order}), "401": WHO}}}
SPEC["paths"]["/orders/{id}"] = {"get": {"operationId": "getOrder", "security": SIGNED, "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1, "maximum": 1000}}],
                                         "responses": {"200": says("One of your orders", order), "400": BAD, "401": WHO, "404": NONE}}}


def whole(value, low, high):
    return type(value) is int and low <= value <= high


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send(self, code, body, **headers):
        data = json.dumps(body).encode()
        self.send_response(code)
        for k, v in ({"Content-Type": "application/json", "Content-Length": str(len(data))} | headers).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def signed_in(self):
        """The name of the account, or None."""
        given = self.headers.get("Authorization", "").encode("utf-8", "replace")
        return next((user for user, token in TOKENS.items() if hmac.compare_digest(given, f"Bearer {token}".encode())), None)

    def answer(self):
        size = self.headers.get("Content-Length") or "0"
        raw = self.rfile.read(int(size)) if size.isdigit() and int(size) < 200_000 else b""
        url = urlsplit(self.path)
        query, path = parse_qs(url.query, keep_blank_values=True), url.path
        if path == "/health" and self.command == "GET":
            return self.send(200, {"version": VERSION})
        if path == "/openapi.json" and self.command == "GET":
            return self.send(200, SPEC)
        if path == "/login" and self.command == "POST":
            try:
                given = json.loads(raw)
                good = isinstance(given, dict) and given.get("user") in ("practice", "second") and hmac.compare_digest(str(given.get("password", "")).encode("utf-8", "replace"), PASSWORD.encode())
            except (ValueError, RecursionError):
                good = False
            return self.send(200, {"token": TOKENS[given["user"]]}) if good else self.send(401, {"error": "wrong name or password"})
        if path == "/me" and self.command == "GET":
            return self.send(200, {"user": self.signed_in()}) if self.signed_in() else self.send(401, {"error": "sign in first"})
        methods = {"/books": ["GET"], "/orders": ["GET", "POST"], "/orders/export": ["GET"]}
        one = re.fullmatch(r"/books/([^/]*)", path)
        mine = re.fullmatch(r"/orders/([^/]*)", path) if path != "/orders/export" else None
        allowed = ["GET"] if one or mine else methods.get(path)
        if allowed is None:
            return self.send(404, {"error": "there is no such page"})
        if self.command not in allowed:
            return self.send(405, {"error": "not allowed here"}, Allow=", ".join(allowed))
        if one:
            if not FIXED:
                found = [b for b in BOOKS if b["id"] == int(one[1])]  # flaw: text instead of a number crashes it
                return self.send(200, found[0] | {"supplier_cost": 3.1}) if found else self.send(404, {"error": "no such book"})  # flaw: an inside price gets out
            if not re.fullmatch(r"[0-9]{1,4}", one[1]) or not 1 <= int(one[1]) <= 1000:
                return self.send(400, {"error": "the number of a book is needed"})
            found = [b for b in BOOKS if b["id"] == int(one[1])]
            return self.send(200, found[0]) if found else self.send(404, {"error": "no such book"})
        if path == "/books":
            limit = query.get("limit", ["50"])
            if len(limit) != 1 or set(query) - {"limit"} or not re.fullmatch(r"[0-9]{1,2}", limit[0]) or not 1 <= int(limit[0]) <= 50:
                return self.send(400, {"error": "limit is a number from 1 to 50"})
            return self.send(200, BOOKS[:int(limit[0])])
        if path == "/orders/export" and not FIXED:  # flaw: it says that it needs an account and does not look
            return self.send(200, ORDERS["practice"])
        user = self.signed_in()
        if not user:
            return self.send(401, {"error": "sign in first"})
        if mine:
            if not re.fullmatch(r"[0-9]{1,4}", mine[1]) or not 1 <= int(mine[1]) <= 1000:
                return self.send(400, {"error": "the number of an order is needed"})
            seen = ORDERS[user] if FIXED else ORDERS["practice"] + ORDERS["second"]  # flaw: it does not look whose order it is
            found = [o for o in seen if o["id"] == int(mine[1])]
            return self.send(200, found[0]) if found else self.send(404, {"error": "no such order"})
        if self.command == "GET":
            return self.send(200, ORDERS[user])
        try:
            new = json.loads(raw)
        except (ValueError, RecursionError):
            return self.send(400, {"error": "send JSON"})
        if not FIXED:  # flaw: a wrong amount is taken, and a missing field crashes it
            return self.send(201, {"id": 3, "book": new["book"], "count": new["count"]})
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json" or not isinstance(new, dict) or set(new) != {"book", "count"} or not whole(new["book"], 1, 3) or not whole(new["count"], 1, 100):
            return self.send(400, {"error": "an order has a book from 1 to 3 and a count from 1 to 100"})
        return self.send(201, {"id": 3} | new)

    def run(self):
        try:
            self.answer()
        except (OSError, ConnectionError):
            pass
        except Exception as exc:
            self.close_connection = True
            self.send(500, {"error": type(exc).__name__})
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_TRACE = do_QUERY = run

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
