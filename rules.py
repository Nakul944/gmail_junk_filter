"""
Rule evaluation
Rule 1: Suspicious sender
Check

Rule 2: Suspicious subject
Check

Rule 3: Suspicious content
Check

Rule 4: Suspicious links
Check

Rule 5: Sender reputation
Check




I suggest starting with these categories:

Category	        Examples
Sender-based	    Suspicious domains, spoofed-looking addresses
Subject-based	    Fake prizes, urgent payment requests
Content-based	    Misleading offers, phishing language
Link-based	      Suspicious URLs, mismatched link domains
Header-based	    Authentication failures, suspicious sender inconsistencies
Reputation-based	Known spam domains or senders

One important consideration: we shouldn't delete emails just because one rule matches.



For Version 1, we should calculate a score.

For example:
    Rule	               Points
Suspicious sender	          +25
Suspicious subject	        +15
Suspicious content	        +20
Suspicious link	            +25
Authentication failure	    +15

These are initial example weights, not validated values. We'll tune them using test emails.


rules.py expected output : 
{
  "message_id" : "<1604160274.61449695.1798547257512@lor1-app169454.prod.linkedin.com>"
  
  "category": "junk",
  
  "score": 85,
  
  "matched_rules": {
    "junk_body" : ["memories from this month"],
    "sender" : ["snapchat.com"]
  },
  
  "indicators": {
    "junk": true,
    "academic_spam": false,
    "phishing": false,
    "financial_scam": false
  },
  
  "requires_review": false
}

"""
from pathlib import Path
import json

ROOT_DIR = Path(__file__).resolve().parent


# keywords path : 
junk_body_file = ROOT_DIR / "keywords" / "junk_body.txt"
junk_subject_file = ROOT_DIR / "keywords" / "junk_subject.txt"
junk_sender_file = ROOT_DIR / "keywords" / "junk_sender_name.txt"
financial_scams_file = ROOT_DIR / "keywords" / "financial_scams.txt"
academic_spam_file = ROOT_DIR / "keywords" / "academic_spam.txt"
phishing_file = ROOT_DIR / "keywords" / "phishing.txt"
special_rules_file = ROOT_DIR / "keywords" / "special_sender_rules.json"

class ApplyingRules:
  
  def __init__(self, email_json):
    self.email = email_json
  
  
  def check_keywords(self, text, keyword_file):
    
    matches = []
    
    with open(keyword_file, "r", encoding="utf-8") as file:
      
      for line in file:
        
        keyword = line.strip().lower()
        
        if not keyword or keyword.startswith("#"):
          continue
        
        if keyword in (text or "").lower():
          matches.append(keyword)
    
    return matches
  
  
  def check_special_senders(self, email_address, json_file):

    if "@" not in email_address:
        return ""

    domain = email_address.rsplit("@", 1)[-1].lower()

    for key in json_file:

        key = key.lower()

        if domain == key or domain.endswith("." + key):
            return key

    return ""
    
  
  
  def split_email(self):
    
    # spliting email 
    subject = self.email.get("subject", "")
    body_text = self.email.get("body_text", "")
    body_html = self.email.get("body_html", "")
    headers = self.email.get("headers", {})
    senders = self.email.get("sender", [])
    msg_id = self.email.get("message_id", "")
    
    
    # for sender - two types --> 1. Special senders, 2. Normal Senders
    # incoming senders are in the form of list of dictionaries --> check email_parser.py
    special_sender_list = []
    normal_sender_list = []
    with open(special_rules_file, "r", encoding="utf-8") as file:
      special_sender_json = json.load(file)
    
    
    for sender in senders :
      
      name = sender.get("name", "")
      email_address = sender.get("email", "")
      
      special_sender = self.check_special_senders(email_address, special_sender_json)
      
      if len(special_sender) == 0 :
        normal_sender_list.append(name)
      else:
        special_sender_list.append(special_sender)
    
    is_special_sender = bool(special_sender_list)
    
    
    # junk_subject 
    subject_matches = self.check_keywords(subject, junk_subject_file)
    # junk_body 
    body_matches = self.check_keywords(body_text, junk_body_file)
    # academic_spam 
    academic_spam = self.check_keywords(body_text, academic_spam_file)
    # financial_scam 
    financial_scam = self.check_keywords(body_text, financial_scams_file)
    # phishing 
    phishing = self.check_keywords(body_text, phishing_file)
    
    
    # creating matched_rules and score
    matched_rules = {}
    score = 0
    
    if is_special_sender:
      matched_rules["special_sender"] = special_sender_list
    
    if normal_sender_list:
      matched_rules["sender"] = normal_sender_list
    
    if subject_matches:
      matched_rules["junk_subject"] = subject_matches
      score += 15
    
    if body_matches:
      matched_rules["junk"] = body_matches
      score += 20
    
    if academic_spam:
      matched_rules["academic_spam_text"] = academic_spam
      score += 15
    
    if financial_scam:
      matched_rules["financial_scam_text"] = financial_scam
      score += 25
    
    if phishing:
      matched_rules["phishing_text"] = phishing
      score += 30
    
    
    # defining indicators structure 
    indicators = {
      "is_special_sender" : is_special_sender,
      "junk_body" : bool(body_matches),
      "junk_subject" : bool(subject_matches),
      "academic_spam" : bool(academic_spam),
      "financial_scam" : bool(financial_scam),
      "phishing" : bool(phishing)
    }
    
    # assigning category 
    category = ""
    
    if score <= 24:
      category = "normal"
    elif score > 25 and score <= 49:
      category =  "suspicious"
    elif score > 50 and score <= 74:
      category = "highly suspicious"
    else:
      category = "junk"
    
    
    # need owner review ? 
    requires_review = score >= 25
    
    return{
      "message_id" : msg_id,
      "category" : category,
      "score" : min(score, 100),
      "matched_rules" : matched_rules,
      "indicators" : indicators,
      "requires_review" : requires_review
    }


def evaluate_rules(parsed_email):
    apply_rules = ApplyingRules(parsed_email)
    return apply_rules.split_email()
  
    
    
    
    
      
    
    