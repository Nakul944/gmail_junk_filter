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
Link-based	        Suspicious URLs, mismatched link domains
Header-based	    Authentication failures, suspicious sender inconsistencies
Reputation-based	Known spam domains or senders

One important consideration: we shouldn't delete emails just because one rule matches.



For Version 1, we should calculate a score.

For example:
    Rule	               Points
Suspicious sender	        +25
Suspicious subject	        +15
Suspicious content	        +20
Suspicious link	            +25
Authentication failure	    +15

These are initial example weights, not validated values. We'll tune them using test emails.


"""