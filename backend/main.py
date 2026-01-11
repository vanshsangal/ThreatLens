"""
ThreatLens - Backend Main Entry Point
FastAPI application for log analysis and query processing
"""

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import os

# Import backend modules
from intent_classifier import IntentClassifier
from spl_templates import SPLTemplates
from log_parser import LogParser
from query_executor import QueryExecutor
from summarizer import Summarizer

app = FastAPI(title="ThreatLens API", version="0.1.0")

# Enable CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Ensure sample_logs directory exists
SAMPLE_LOGS_DIR = "sample_logs"
os.makedirs(SAMPLE_LOGS_DIR, exist_ok=True)

# Initialize backend components
intent_classifier = IntentClassifier()
spl_templates = SPLTemplates()
log_parser = LogParser(logs_dir=SAMPLE_LOGS_DIR)
query_executor = QueryExecutor()
summarizer = Summarizer()


class QueryRequest(BaseModel):
    """Request model for natural language queries"""
    question: str
    log_type: Optional[str] = None  # "auth" or "apache"


class QueryResponse(BaseModel):
    """Response model for query results"""
    spl_query: str
    results: list
    explanation: str


@app.get("/")
async def root():
    """Health check endpoint"""
    return {"status": "ok", "message": "ThreatLens API is running"}


@app.post("/query", response_model=QueryResponse)
async def process_query(request: QueryRequest):
    """
    Process natural language query and return SPL, results, and explanation
    
    Full pipeline: question → intent → SPL → execute → summarize
    """
    try:
        # Step 1: Classify intent from question
        classification = intent_classifier.classify(request.question)
        intent = classification.get("intent")
        log_type = classification.get("log_type") or request.log_type
        
        if intent == "unknown":
            return QueryResponse(
                spl_query="N/A",
                results=[],
                explanation="Could not understand the question. Please try asking about SSH brute force, failed logins, suspicious IPs, 404 errors, or path traversal."
            )
        
        # Step 2: Get SPL template for intent
        spl_query = spl_templates.get_spl(intent)
        if not spl_query:
            spl_query = "N/A"
        
        # Step 3: Parse logs if not already parsed
        parsed_logs = log_parser.get_parsed_logs(log_type)
        if not parsed_logs:
            # Parse logs fresh
            if log_type == "auth":
                parsed_logs = log_parser.parse_auth_log()
            elif log_type == "apache":
                parsed_logs = log_parser.parse_access_log()
            else:
                all_logs = log_parser.parse_all()
                parsed_logs = all_logs.get("auth", []) + all_logs.get("apache", [])
        
        # Step 4: Execute query on parsed logs
        results = query_executor.execute(intent, parsed_logs, log_type)
        
        # Step 5: Get statistics
        statistics = query_executor.get_statistics(results)
        
        # Step 6: Generate summary
        explanation = summarizer.summarize(intent, results, statistics)
        
        return QueryResponse(
            spl_query=spl_query,
            results=results[:100],  # Limit to first 100 results
            explanation=explanation
        )
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error processing query: {str(e)}"
        )


@app.post("/upload")
async def upload_log(file: UploadFile = File(...)):
    """
    Upload log file to sample_logs directory
    
    Accepts auth.log or access.log files
    """
    # Validate file type
    if file.filename not in ["auth.log", "access.log"]:
        raise HTTPException(
            status_code=400,
            detail="Only auth.log and access.log files are supported"
        )
    
    # Save file to sample_logs directory
    file_path = os.path.join(SAMPLE_LOGS_DIR, file.filename)
    
    try:
        with open(file_path, "wb") as f:
            content = await file.read()
            f.write(content)
        
        return {
            "status": "success",
            "message": f"File {file.filename} uploaded successfully",
            "path": file_path
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error uploading file: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

