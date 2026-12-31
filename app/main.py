"""FastAPI entry point for the Gmail Junk Filter."""

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException

from app.classifier import classifier
from app.email_parser import parse_email
from app.rules import evaluate_rules

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")
API_KEY = os.getenv("API_KEY")


def verify_api_key(x_api_key: str = Header(default=None, alias="X-API-Key")):
    if not API_KEY:
        raise HTTPException(status_code=500, detail="API key is not configured on the server")
    if not x_api_key or not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return True


app = FastAPI(title="Gmail Junk Filter")


@app.post("/process-email", dependencies=[Depends(verify_api_key)])
async def process_email(email_data: dict):
    try:
        parsed_email = parse_email(email_data)
        rule_result = evaluate_rules(parsed_email)
        classification_result = classifier(rule_result)
        return {
            "status": "success",
            "email": parsed_email,
            "classification": classification_result,
        }
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
