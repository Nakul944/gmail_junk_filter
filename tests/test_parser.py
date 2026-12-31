import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from email_parser import parse_email


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_parse_email():
    sample_path = PROJECT_ROOT / "tests" / "sample_email.json"

    with open(sample_path, "r", encoding="utf-8") as file:
        email_data = json.load(file)

    parsed_email = parse_email(email_data)

    assert parsed_email["gmail_id"] == email_data.get("id")
    assert parsed_email["message_id"] == email_data.get("messageId")
    assert isinstance(parsed_email["sender"], list)
    assert isinstance(parsed_email["recipient"], list)
    assert isinstance(parsed_email["headers"], dict)
    assert isinstance(parsed_email["labels"], list)


def test_parse_email_handles_missing_optional_fields():
    parsed_email = parse_email({
        "from": None,
        "to": None,
        "headers": None,
        "labelIds": None,
    })

    assert parsed_email["sender"] == []
    assert parsed_email["recipient"] == []
    assert parsed_email["headers"] == {}
    assert parsed_email["labels"] == []
    assert parsed_email["subject"] == ""
    assert parsed_email["body_text"] == ""


def test_parse_email_rejects_non_object_payload():
    with pytest.raises(ValueError):
        parse_email(None)
