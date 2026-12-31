import sys
from pathlib import Path
import json

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rules import evaluate_rules
from email_parser import parse_email
from classifier import classifier



def test_suspicious_email():

    with open("tests/suspicious_email.json", "r", encoding="utf-8") as file:
        suspicious_email = json.load(file)

    parsed_email = parse_email(suspicious_email)
    rule_result = evaluate_rules(parsed_email)
    result = classifier(rule_result)

    print(result)

    assert result["score"] > 0
    assert result["category"] != "normal"
