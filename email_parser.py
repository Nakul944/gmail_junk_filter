"""
email_parser will give output :

{
    "message_id": "1a2bcfffe7843421",
    "thread_id": "1a2bcffda9b6ea6a",
    "sender": {
        "name": "Nakul Agarwal",
        "email": "nakulagarwal9042004@gmail.com"
    },
    "recipient": [
        {
            "name": "Nakul Agarwal",
            "email": "nakulagarwal9042004@gmail.com"
        }
    ],
    "subject": "Hello",
    "date": "2026-12-28T14:13:41.000Z",
    "body_text": "Hello world",
    "body_html": "<div dir=\"ltr\">Hello world</div>",
    "headers": {},
    "labels": ["UNREAD", "IMPORTANT", "SENT", "INBOX"]
}


from the output we get from n8n gmail trigger node...

"""





class SimplifiedEmail:

    def __init__(self, gmail_id, msg_id, th_id, sender, recipient,
                 sub, date, b_txt, b_html, headers, labels):

        self.gmail_id = gmail_id
        self.msg_id = msg_id
        self.th_id = th_id
        self.sender = sender
        self.recipient = recipient
        self.sub = sub
        self.date = date
        self.b_txt = b_txt
        self.b_html = b_html
        self.headers = headers
        self.labels = labels

    def sim_email(self):
        return {
            "gmail_id" : self.gmail_id,
            "message_id": self.msg_id,
            "thread_id": self.th_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "subject": self.sub,
            "date": self.date,
            "body_text": self.b_txt,
            "body_html": self.b_html,
            "headers": self.headers,
            "labels": self.labels
        }


def parse_email(n8n_json):

    sender_data = n8n_json.get("from", {}).get("value", [])
    recipient_data = n8n_json.get("to", {}).get("value", [])

    sender = [
        {
            "name": item.get("name"),
            "email": item.get("address")
        }
        for item in sender_data
    ]

    recipient = [
        {
            "name": item.get("name"),
            "email": item.get("address")
        }
        for item in recipient_data
    ]

    simplified_email = SimplifiedEmail(
        n8n_json.get("id"),
        n8n_json.get("messageId"),
        n8n_json.get("threadId"),
        sender,
        recipient,
        n8n_json.get("subject"),
        n8n_json.get("date"),
        n8n_json.get("text"),
        n8n_json.get("html"),
        n8n_json.get("headers", {}),
        n8n_json.get("labelIds", [])
    )

    return simplified_email.sim_email()
