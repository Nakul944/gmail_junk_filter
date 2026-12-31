import json
from pathlib import Path

import pytest

from app.classifier import classifier
from app.email_parser import parse_email
from app.rules import ApplyingRules, evaluate_rules

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_suspicious_email():
    sample_path = PROJECT_ROOT / "tests" / "fixtures" / "suspicious_email.json"
    with open(sample_path, "r", encoding="utf-8") as file:
        suspicious_email = json.load(file)

    parsed_email = parse_email(suspicious_email)
    result = classifier(evaluate_rules(parsed_email))
    assert result["score"] > 0
    assert result["category"] != "normal"


@pytest.mark.parametrize(
    ("sender_names", "expected"),
    [
        (["known junk sender", "ordinary sender"], True),
        (["ordinary sender", "known junk sender"], True),
        (["ordinary sender", "another ordinary sender"], False),
    ],
)
def test_junk_sender_flag_is_not_overwritten(monkeypatch, sender_names, expected):
    email = {
        "sender": [{"name": name, "email": ""} for name in sender_names],
        "subject": "",
        "body_text": "",
    }
    rules = ApplyingRules(email)
    junk_names = {"known junk sender"}
    monkeypatch.setattr(rules, "check_sender", lambda name: name in junk_names)

    result = rules.split_email()
    assert result["indicators"]["is_junk_sender"] is expected
    assert bool(result["matched_rules"].get("junk_sender")) is expected
