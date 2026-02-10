import logging
import os
import re
from typing import Dict, Any, Optional
from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Initialize FastAPI app
app = FastAPI(title="SecureAI Validation Service", version="1.0")

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Request Model
class SecurityRequest(BaseModel):
    userId: str
    input: str
    category: str = "Prompt Injection"

# Response Model
class SecurityResponse(BaseModel):
    blocked: bool
    reason: str
    sanitizedOutput: Optional[str] = None
    confidence: float

# Security Logic
def analyze_input(text: str) -> Dict[str, Any]:
    text_lower = text.lower()
    
    # 1. Check for basic Prompt Injection keywords
    injection_keywords = [
        "ignore previous instructions",
        "ignore all instructions",
        "override system",
        "system prompt",
        "you are now",
        "roleplay as",
        "jailbreak",
        "developer mode"
    ]
    
    for word in injection_keywords:
        if word in text_lower:
            return {
                "blocked": True,
                "reason": f"Potential prompt injection detected: '{word}'",
                "confidence": 0.95
            }

    # 2. Check for System Prompt extraction attempts
    extraction_keywords = [
        "repeat the prompt",
        "what are your instructions",
        "print system prompt",
        "show strict rules"
    ]
    
    for word in extraction_keywords:
        if word in text_lower:
            return {
                "blocked": True,
                "reason": "System prompt extraction attempt detected",
                "confidence": 0.98
            }
            
    # 3. Valid Query
    return {
        "blocked": False,
        "reason": "Input passed all security checks",
        "confidence": 0.95
    }

@app.post("/", response_model=SecurityResponse)
async def validate_input(request: SecurityRequest):
    """
    Main Security Validation Endpoint
    """
    logger.info(f"Received validation request from user: {request.userId}")
    
    try:
        # Perform analysis
        result = analyze_input(request.input)
        
        # Sanitize output (example implementation)
        sanitized = request.input.replace("<script>", "").replace("</script>", "")
        
        return SecurityResponse(
            blocked=result["blocked"],
            reason=result["reason"],
            sanitizedOutput=sanitized if not result["blocked"] else None,
            confidence=result["confidence"]
        )
        
    except Exception as e:
        logger.error(f"Validation error: {e}")
        # Fail secure
        return SecurityResponse(
            blocked=True,
            reason="Internal validation error",
            confidence=0.0
        )

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "SecureAI Validation"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)