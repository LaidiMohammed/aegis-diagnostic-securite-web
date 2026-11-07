from dataclasses import dataclass

from app.ai.validator import HeuristicValidator


@dataclass
class FakeFinding:
    title: str
    severity: str = "high"
    evidence_request: str = "GET /rest/products/search?q=1 HTTP/1.1"
    evidence_response: str = ""
    evidence_url: str = "http://localhost:3000/rest/products/search"
    cve: str | None = None
    source: str = "zap"


def test_sqli_error_marker_confirms():
    f = FakeFinding(title="SQL Injection", evidence_response="You have an error in your SQL syntax near '1'")
    v = HeuristicValidator().validate(f)
    assert v.verdict == "confirme"


def test_reflected_xss_confirms():
    f = FakeFinding(title="Reflected XSS", evidence_response="<script>alert(1)</script>")
    v = HeuristicValidator().validate(f)
    assert v.verdict == "confirme"


def test_empty_proof_not_confirmed():
    f = FakeFinding(title="Mystery issue", evidence_response="", evidence_request="")
    v = HeuristicValidator().validate(f)
    assert v.verdict != "confirme"


def test_header_finding_confirmed_with_proof():
    f = FakeFinding(title="Missing Content-Security-Policy header",
                    evidence_response="HTTP/1.1 200 OK\nno CSP header present")
    v = HeuristicValidator().validate(f)
    assert v.verdict == "confirme"
