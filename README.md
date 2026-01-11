# ThreatLens - Log Analysis MVP

A Python-based backend-first log monitoring system that allows analysts to upload log files, ask natural language questions, and receive generated SPL queries, executed results, and plain-English summaries.

## 🎯 MVP Scope (Locked)

### Supported Logs
- Linux `auth.log`
- Apache `access.log`

### Supported Attack Detection
- SSH brute force
- Excessive 404 scanning
- Basic path traversal

### Input
- Log file upload
- Natural language question

### Output
- Generated SPL query
- Executed results
- Plain-English explanation

## 📁 Project Structure

```
ThreatLens/
│
├── backend/
│   ├── main.py              # FastAPI application entry point
│   ├── intent_classifier.py # Intent classification (TODO)
│   ├── spl_templates.py     # SPL template mapping (TODO)
│   ├── log_parser.py        # Log file parser (Ingester)
│   ├── query_executor.py    # Query execution engine (TODO)
│   └── summarizer.py        # Result summarization (TODO)
│
├── frontend/
│   ├── index.html           # Frontend UI (TODO)
│   └── app.js               # Frontend logic (TODO)
│
├── sample_logs/
│   ├── auth.log             # Sample Linux auth logs
│   └── access.log           # Sample Apache access logs
│
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

## 🚀 Getting Started

### Prerequisites
- Python 3.8+
- pip

### Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Create sample_logs directory (if not exists):
```bash
mkdir sample_logs
```

3. Add your log files to `sample_logs/`:
   - `auth.log` - Linux authentication logs
   - `access.log` - Apache access logs

### Running the Backend

```bash
cd backend
python main.py
```

Or using uvicorn directly:
```bash
uvicorn backend.main:app --reload
```

The API will be available at `http://localhost:8000`

### API Endpoints

- `GET /` - Health check
- `POST /query` - Process natural language query (currently returns placeholder)
- `POST /upload` - Upload log file to sample_logs directory

## 🔧 Current Status

### ✅ Completed
- Backend skeleton with FastAPI
- Log parser (Ingester) for auth.log and access.log
- File upload endpoint
- Basic project structure

### 🚧 In Progress
- Intent classifier
- SPL templates
- Query executor
- Summarizer
- Frontend

## 📝 Notes

- This is **NOT** a full SIEM system
- **NO** live log scanning
- **NO** real Splunk instance
- Works only with explicitly uploaded log files
- MVP scope is locked - no expansion until foundation is stable

## 🛠️ Technology Stack

- **Backend**: Python 3.8+, FastAPI
- **Frontend**: HTML + JavaScript (to be implemented)
- **No databases** (for MVP)
- **No authentication** (for MVP)

