from pathlib import Path

import pytest

from app.scope import ScopeError, load_scope, validate_target

SCOPE_FILE = Path(__file__).resolve().parents[2] / "scope.txt"


def test_scope_file_loads_entries():
    entries = load_scope(SCOPE_FILE)
    assert "localhost" in entries
    assert "127.0.0.1" in entries


def test_localhost_allowed():
    assert validate_target("http://localhost:3000", SCOPE_FILE) == "http://localhost:3000"


def test_out_of_scope_refused():
    with pytest.raises(ScopeError):
        validate_target("https://evil-cible-externe.com", SCOPE_FILE)


def test_scheme_restricted():
    with pytest.raises(ScopeError):
        validate_target("ftp://localhost", SCOPE_FILE)


def test_no_scheme_defaults_http():
    assert validate_target("localhost:3000", SCOPE_FILE).startswith("http://")
