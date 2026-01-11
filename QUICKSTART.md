# ThreatLens - Quick Start Guide

## 🚀 How to Run the Backend

### Step 1: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 2: Run the Server

**Option A: Using the run script (Recommended)**
```bash
python run.py
```

**Option B: Direct Python execution**
```bash
cd backend
python main.py
```

**Option C: Using uvicorn directly**
```bash
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

### Step 3: Access the API

Once running, the API will be available at:
- **API Base URL**: http://localhost:8000
- **Interactive API Docs**: http://localhost:8000/docs
- **Alternative Docs**: http://localhost:8000/redoc

### Step 4: Test the Endpoints

#### Health Check
```bash
curl http://localhost:8000/
```

#### Query Example (SSH Brute Force)
```bash
curl -X POST "http://localhost:8000/query" \
  -H "Content-Type: application/json" \
  -d '{"question": "When did SSH brute force happen?"}'
```

#### Upload Log File
```bash
curl -X POST "http://localhost:8000/upload" \
  -F "file=@sample_logs/auth.log"
```

## 📝 Example Questions to Try

- "When did SSH brute force happen?"
- "Show me failed login attempts"
- "Find suspicious IP activity"
- "Show me 404 errors"
- "Find path traversal attempts"

## 🔧 Troubleshooting

**Import errors?**
- Make sure you're running from the project root directory
- Check that all dependencies are installed: `pip install -r requirements.txt`

**Port already in use?**
- Change the port in `backend/main.py` (line 153) or use: `uvicorn backend.main:app --port 8001`

**Log files not found?**
- Ensure `sample_logs/auth.log` and `sample_logs/access.log` exist
- Or upload them via the `/upload` endpoint

