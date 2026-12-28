import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


from email_parser import parse_email

with open("tests/sample_email.json", "r", encoding="utf-8") as file:
    email_data = json.load(file)

parsed_email = parse_email(email_data)

for key, value in parsed_email.items():
    print(key, ": ", value)