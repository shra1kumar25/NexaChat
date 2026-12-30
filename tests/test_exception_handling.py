import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import io
import json
import sqlite3
import pytest

from app import ChatHandler, get_connection


def create_handler(body):
    handler = ChatHandler.__new__(ChatHandler)
    handler.headers = {"Content-Length": str(len(body))}
    handler.rfile = io.BytesIO(body)
    return handler


def test_read_valid_json():
    handler = create_handler(b'{"username": "test"}')
    assert handler.read_json() == {"username": "test"}


def test_read_invalid_json():
    handler = create_handler(b'{"username": ')
    with pytest.raises(json.JSONDecodeError):
        handler.read_json()


def test_read_invalid_utf8():
    handler = create_handler(b'\xff')
    with pytest.raises(UnicodeDecodeError):
        handler.read_json()


def test_read_oversized_request():
    handler = create_handler(b'')
    handler.headers = {"Content-Length": str(3 * 1024 * 1024)}
    with pytest.raises(ValueError, match="Request too large"):
        handler.read_json()


def test_get_connection_operational_error(monkeypatch, tmp_path):
    import app

    invalid_db_path = tmp_path / "missing" / "nexachat.db"
    monkeypatch.setattr(app, "DB_PATH", str(invalid_db_path))

    with pytest.raises(sqlite3.OperationalError):
        get_connection()
