import hashlib
import pickle
import sqlite3
import subprocess

import requests
import yaml


def find_orders(db: sqlite3.Connection, name: str):
    return db.execute("SELECT * FROM orders WHERE name = '" + name + "'").fetchall()


def find_orders_by_id(db: sqlite3.Connection, order_id: int):
    return db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchall()


def make_thumbnail(filename: str):
    subprocess.run("convert " + filename + " thumb.png", shell=True)


def list_files():
    subprocess.run(["ls", "-l"], check=True)


def load_cart(data: bytes):
    return pickle.loads(data)


def load_settings(text: str):
    return yaml.load(text, Loader=yaml.Loader)


def load_theme(text: str):
    return yaml.safe_load(text)


def store_password(password: str):
    return hashlib.md5(password.encode()).hexdigest()


def fetch_rates():
    return requests.get("https://rates.example.test", verify=False, timeout=5).json()


def discount(rule: str, total: float):
    return eval(rule)
