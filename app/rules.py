"""Rule evaluation for incoming Gmail messages."""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
KEYWORDS_DIR = PROJECT_ROOT / "data" / "keywords"

junk_body_file = KEYWORDS_DIR / "junk_body.txt"
junk_subject_file = KEYWORDS_DIR / "junk_subject.txt"
junk_sender_file = KEYWORDS_DIR / "junk_sender_name.txt"
financial_scams_file = KEYWORDS_DIR / "financial_scams.txt"
academic_spam_file = KEYWORDS_DIR / "academic_spam.txt"
phishing_file = KEYWORDS_DIR / "phishing.txt"
special_rules_file = KEYWORDS_DIR / "special_sender_rules.json"


class ApplyingRules:
    def __init__(self, email_json):
        self.email = email_json

    def check_sender(self, name):
        """Return True when a sender name contains a configured junk keyword."""
        sender_name = name.strip().lower() if isinstance(name, str) else ""
        if not sender_name:
            return False
        with open(junk_sender_file, "r", encoding="utf-8") as file:
            for line in file:
                keyword = line.strip().lower()
                if not keyword or keyword.startswith("#"):
                    continue
                if keyword in sender_name:
                    return True
        return False

    def check_keywords(self, text, keyword_file):
        """Return all configured keywords found in the supplied text."""
        matches = []
        text = text.lower() if isinstance(text, str) else ""
        with open(keyword_file, "r", encoding="utf-8") as file:
            for line in file:
                keyword = line.strip().lower()
                if not keyword or keyword.startswith("#"):
                    continue
                if keyword in text:
                    matches.append(keyword)
        return matches

    def check_special_senders(self, email_address, json_file):
        """Return a configured special-sender domain when the address matches."""
        if not isinstance(email_address, str) or "@" not in email_address:
            return ""
        domain = email_address.rsplit("@", 1)[-1].strip().lower()
        if not domain:
            return ""
        for configured_domain in json_file:
            configured_domain = configured_domain.lower()
            if domain == configured_domain or domain.endswith("." + configured_domain):
                return configured_domain
        return ""

    def split_email(self):
        subject = self.email.get("subject") or ""
        body_text = self.email.get("body_text") or ""
        senders = self.email.get("sender") or []
        msg_id = self.email.get("message_id", "")
        gmail_id = self.email.get("gmail_id", "")
        is_junk_sender = False
        special_sender_list = []
        junk_sender_list = []

        with open(special_rules_file, "r", encoding="utf-8") as file:
            special_sender_json = json.load(file)

        for sender in senders:
            if not isinstance(sender, dict):
                continue
            name = sender.get("name") or ""
            email_address = sender.get("email") or ""
            special_sender = self.check_special_senders(email_address, special_sender_json)
            if special_sender:
                if special_sender not in special_sender_list:
                    special_sender_list.append(special_sender)
                continue
            if self.check_sender(name):
                is_junk_sender = True
                if name not in junk_sender_list:
                    junk_sender_list.append(name)

        is_special_sender = bool(special_sender_list)
        subject_matches = self.check_keywords(subject, junk_subject_file)
        body_matches = self.check_keywords(body_text, junk_body_file)
        academic_spam = self.check_keywords(body_text, academic_spam_file)
        financial_scam = self.check_keywords(body_text, financial_scams_file)
        phishing = self.check_keywords(body_text, phishing_file)

        matched_rules = {}
        if is_special_sender:
            matched_rules["special_sender"] = special_sender_list
        if is_junk_sender:
            matched_rules["junk_sender"] = junk_sender_list
        if subject_matches:
            matched_rules["junk_subject"] = subject_matches
        if body_matches:
            matched_rules["junk_content"] = body_matches
        if academic_spam:
            matched_rules["academic_spam_text"] = academic_spam
        if financial_scam:
            matched_rules["financial_scam_text"] = financial_scam
        if phishing:
            matched_rules["phishing_text"] = phishing

        indicators = {
            "is_special_sender": is_special_sender,
            "is_junk_sender": is_junk_sender,
            "junk_body": bool(body_matches),
            "junk_subject": bool(subject_matches),
            "academic_spam": bool(academic_spam),
            "financial_scam": bool(financial_scam),
            "phishing": bool(phishing),
        }
        return {
            "gmail_id": gmail_id,
            "message_id": msg_id,
            "matched_rules": matched_rules,
            "indicators": indicators,
        }


def evaluate_rules(parsed_email):
    return ApplyingRules(parsed_email).split_email()
