"""Convert n8n Gmail Trigger data into a simplified email dictionary."""


class SimplifiedEmail:

    def __init__(
        self, gmail_id, msg_id, th_id, sender, recipient,
        sub, date, b_txt, b_html, headers, labels
    ):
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
            "gmail_id": self.gmail_id,
            "message_id": self.msg_id,
            "thread_id": self.th_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "subject": self.sub,
            "date": self.date,
            "body_text": self.b_txt,
            "body_html": self.b_html,
            "headers": self.headers,
            "labels": self.labels,
        }


def _extract_addresses(address_data):
    """Safely extract name/email pairs from an n8n address field."""
    if not isinstance(address_data, dict):
        return []

    values = address_data.get("value") or []
    if not isinstance(values, list):
        return []

    return [
        {
            "name": item.get("name"),
            "email": item.get("address"),
        }
        for item in values
        if isinstance(item, dict)
    ]


def parse_email(n8n_json):
    if not isinstance(n8n_json, dict):
        raise ValueError("Email payload must be a JSON object")

    sender = _extract_addresses(n8n_json.get("from"))
    recipient = _extract_addresses(n8n_json.get("to"))

    headers = n8n_json.get("headers")
    labels = n8n_json.get("labelIds")

    simplified_email = SimplifiedEmail(
        n8n_json.get("id"),
        n8n_json.get("messageId"),
        n8n_json.get("threadId"),
        sender,
        recipient,
        n8n_json.get("subject") or "",
        n8n_json.get("date"),
        n8n_json.get("text") or "",
        n8n_json.get("html") or "",
        headers if isinstance(headers, dict) else {},
        labels if isinstance(labels, list) else [],
    )

    return simplified_email.sim_email()
