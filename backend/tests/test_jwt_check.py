import base64
import json

from app.jwt_check import analyze_jwt


def _make_token(header: dict, payload: dict, signature: str = "sig") -> str:
    def b64u(obj: dict) -> str:
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{b64u(header)}.{b64u(payload)}.{signature}"


def test_alg_none_detected():
    token = _make_token({"alg": "none"}, {"sub": "alice", "exp": 9999999999})
    result = analyze_jwt(token)
    assert result["valid_format"]
    assert any(i["severity"] == "critical" for i in result["issues"])


def test_missing_exp_flagged():
    token = _make_token({"alg": "HS256"}, {"sub": "alice"})
    result = analyze_jwt(token)
    assert any("expiration" in i["title"].lower() for i in result["issues"])


def test_malformed_token():
    result = analyze_jwt("not-a-jwt")
    assert not result["valid_format"]


def test_weak_secret_cracked():
    import jwt as pyjwt

    token = pyjwt.encode({"sub": "alice", "exp": 9999999999}, "secret", algorithm="HS256")
    result = analyze_jwt(token)
    assert any("HMAC faible" in i["title"] for i in result["issues"])
