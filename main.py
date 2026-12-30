"""
Component	        Responsibility
config.json	        Confirmed blacklist/whitelist and static rules
reputation.json	    Domain-level metrics and reputation scores
rules.py	        Detect suspicious signals
classifier.py	    Classify individual emails
review.py	        Collect owner decisions and update reputation

"""




import os
import secrets

from fastapi import Header, Depends
from fastapi import FastAPI, HTTPException


from email_parser import parse_email
from rules import evaluate_rules
from classifier import classifier

from dotenv import load_dotenv



load_dotenv()
API_KEY = os.getenv("API_KEY")


def verify_api_key(x_api_key: str = Header(default=None, alias="X-API-Key")):

    if not API_KEY:
        raise HTTPException(
            status_code=500,
            detail="API key is not configured on the server"
        )

    if not x_api_key or not secrets.compare_digest(x_api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key"
        )

    return True




app = FastAPI()

@app.post(
    "/process-email",
    dependencies=[Depends(verify_api_key)]
)
async def process_email(email_data: dict):

    try:
         # Step 1: Parse the incoming n8n email
        parsed_email = parse_email(email_data)

        # Step 2: Pass the parsed email to the rules engine
        rule_result = evaluate_rules(parsed_email)
        
        # Step 3: Pass the rule result to classifier
        classification_result = classifier(rule_result)

        # Step 3: Return both outputs to n8n
        return {
            "status": "success",
            "email": parsed_email,
            "classification": classification_result
        }
        
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )