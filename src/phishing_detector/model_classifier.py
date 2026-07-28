from typing import List
from pydantic import BaseModel
import json


from phishing_detector.heurestic_classifier import ScanResult


class Indicator(BaseModel):
    type: str
    severity: str
    description: str

class PhishingResult(BaseModel):
    isPhishing: bool
    riskScore: int
    confidence: int
    severity: str
    summary: str
    indicators: List[Indicator]
    reasons: List[str]
    recommendedActions: List[str]

class OpenAIResponse(BaseModel):
    results: List[PhishingResult]



def predict_phishing_with_openai(msg: List[dict], api_key: str) -> OpenAIResponse:
    """
    Use OpenAI's GPT model to predict whether an email is phishing or not.
    This function requires an API key for OpenAI.

    msg is a list of dicts with (at least) these keys:
      from, reply-to, subject, body_text, body_html, attachments (list[str]),
      authentication-results
    All keys are optional -- missing ones are treated as empty.
    """
    import openai

    openai.api_key = api_key

    prompt = f"""You are a cybersecurity email analysis system.

Your task is to determine whether the following email is a phishing attempt or a legitimate email.

Analyze each email independently using the following criteria:
- Sender impersonation
- Domain reputation indicators (based only on the email content)
- Urgency or fear tactics
- Requests for credentials, passwords, MFA codes, or sensitive information
- Suspicious links or mismatched URLs
- Suspicious attachments
- Grammar and spelling issues
- Financial fraud indicators
- Brand impersonation
- Social engineering techniques
- Any other suspicious characteristics

Return ONLY valid JSON array.

Each object in the array should have the following schema:

Schema:
{{
  "isPhishing": true,
  "riskScore": 0,
  "confidence": 0,
  "severity": "",
  "summary": "",
  "indicators": [],
  "reasons": [],
  "recommendedActions": []
}}

Rules:
- riskScore must be an integer from 0 to 100.
- confidence must be an integer from 0 to 100.
- severity must be one of:
  - Low
  - Medium
  - High
  - Critical
- If the email appears safe, return:
  - isPhishing = false
  - riskScore below 30
- Do not invent information not present in the email.
- If information is unavailable, use null or an empty array.
- Return ONLY JSON.
- Do not wrap the JSON in markdown.

Emails:

{json.dumps(msg, indent=2)}"""
    client = openai.OpenAI()

    response = client.responses.parse(
        model="gpt-4o-mini",
        input=prompt,
        text_format=OpenAIResponse
    )
    return response.output_parsed



