import sys
from pathlib import Path
import json

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rules import evaluate_rules
from email_parser import parse_email

def test_suspicious_email():

    with open("tests/suspicious_email.json", "r", encoding="utf-8") as file:
        suspicious_email = json.load(file)

    parsed_email = parse_email(suspicious_email)
    result = evaluate_rules(parsed_email)

    print(result)

    assert result["score"] > 0
    assert result["category"] != "normal"