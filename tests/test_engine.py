"""Run: python tests/test_engine.py   (or pytest)"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from modules import risk_engine, scam_detector, url_analyzer  # noqa: E402
from utils.validators import redact  # noqa: E402

CASES = json.loads((pathlib.Path(__file__).resolve().parents[1] / "data" / "sample_cases.json").read_text(encoding="utf-8"))


def run(case):
    f = url_analyzer.analyze_url_input(case["text"]) if case["kind"] == "url" else scam_detector.analyze_text(case["text"])
    return risk_engine.assess(f)


def test_samples():
    for c in CASES:
        r = run(c)
        ok = r["level"] in ("High", "Critical") if c["expected"] == "High+" else r["level"] == "Low"
        assert ok, f"{c['id']}: expected {c['expected']}, got {r['level']} ({r['score']})"


def test_empty_and_long():
    assert risk_engine.assess(scam_detector.analyze_text("hello"))["level"] == "Low"
    assert risk_engine.assess(scam_detector.analyze_text("word " * 5000))["score"] == 0


def test_redaction():
    out = redact("Call 98765 43210 or mail a@b.com, card 4111 1111 1111 1111")
    assert "98765" not in out and "a@b.com" not in out and "4111" not in out


if __name__ == "__main__":
    for c in CASES:
        r = run(c)
        print(f"{c['id']:16} {r['level']:9} {r['score']:3}  {r['category']:18} conf={r['confidence']}")
    test_samples(); test_empty_and_long(); test_redaction()
    print("ALL TESTS PASSED")
