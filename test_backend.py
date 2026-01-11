"""
Test ThreatLens Backend Directly in Terminal
Shows results without needing HTTP requests
"""

from backend.intent_classifier import IntentClassifier
from backend.spl_templates import SPLTemplates
from backend.log_parser import LogParser
from backend.query_executor import QueryExecutor
from backend.summarizer import Summarizer

def print_separator():
    print("\n" + "="*70 + "\n")

def test_query(question: str):
    """Test a single query end-to-end"""
    print(f"Question: {question}")
    print_separator()
    
    # Step 1: Classify intent
    classification = intent_classifier.classify(question)
    intent = classification.get("intent")
    log_type = classification.get("log_type")
    
    print(f"Intent: {intent}")
    print(f"Confidence: {classification.get('confidence', 0):.2%}")
    print(f"Log Type: {log_type or 'all'}")
    
    if intent == "unknown":
        print("ERROR: Could not understand the question.")
        return
    
    # Step 2: Get SPL template
    spl_query = spl_templates.get_spl(intent)
    print(f"\nGenerated SPL Query:")
    print(f"   {spl_query}")
    
    # Step 3: Parse logs
    print(f"\nParsing logs...")
    if log_type == "auth":
        parsed_logs = log_parser.parse_auth_log()
    elif log_type == "apache":
        parsed_logs = log_parser.parse_access_log()
    else:
        all_logs = log_parser.parse_all()
        parsed_logs = all_logs.get("auth", []) + all_logs.get("apache", [])
    
    print(f"   Parsed {len(parsed_logs)} log entries")
    
    # Step 4: Execute query
    print(f"\nExecuting query...")
    results = query_executor.execute(intent, parsed_logs, log_type)
    print(f"   Found {len(results)} matching entries")
    
    # Step 5: Get statistics
    statistics = query_executor.get_statistics(results)
    
    # Step 6: Generate summary
    explanation = summarizer.summarize(intent, results, statistics)
    
    print(f"\nStatistics:")
    print(f"   Total Count: {statistics.get('total_count', 0)}")
    print(f"   Unique IPs: {len(statistics.get('unique_ips', []))}")
    if statistics.get('top_ips'):
        print(f"   Top IPs:")
        for ip_info in statistics.get('top_ips', [])[:3]:
            print(f"      - {ip_info['ip']}: {ip_info['count']} attempts")
    
    print(f"\nExplanation:")
    print(f"   {explanation}")
    
    # Show sample results
    if results:
        print(f"\nSample Results (first 5):")
        for i, result in enumerate(results[:5], 1):
            print(f"\n   [{i}] Line {result.get('line_number', 'N/A')}")
            print(f"      Timestamp: {result.get('timestamp', 'N/A')}")
            print(f"      Source IP: {result.get('src_ip', 'N/A')}")
            if result.get('username'):
                print(f"      Username: {result.get('username')}")
            if result.get('path'):
                print(f"      Path: {result.get('path')}")
            if result.get('status_code'):
                print(f"      Status: {result.get('status_code')}")
            print(f"      Message: {result.get('message', result.get('raw', 'N/A'))[:80]}...")

# Initialize components
print("Initializing ThreatLens Backend Components...")
intent_classifier = IntentClassifier()
spl_templates = SPLTemplates()
log_parser = LogParser(logs_dir="sample_logs")
query_executor = QueryExecutor()
summarizer = Summarizer()
print("All components initialized!\n")

print("="*70)
print("THREATLENS - Interactive Query Terminal")
print("="*70)
print("\nEnter your questions about the logs.")
print("Type 'quit' or 'exit' to stop.")
print("Type 'examples' to see example questions.\n")

while True:
    try:
        question = input("\n> Question: ").strip()
        
        if not question:
            continue
        
        if question.lower() in ['quit', 'exit', 'q']:
            print("\nExiting... Goodbye!")
            break
        
        if question.lower() == 'examples':
            print("\nExample questions:")
            print("  - When did SSH brute force happen?")
            print("  - Show me failed login attempts")
            print("  - Find suspicious IP activity")
            print("  - Show me 404 errors")
            print("  - Find path traversal attempts")
            continue
        
        print_separator()
        test_query(question)
        print_separator()
        
    except KeyboardInterrupt:
        print("\n\nExiting... Goodbye!")
        break
    except Exception as e:
        print(f"\nERROR: {str(e)}")
        print("Please try again or type 'quit' to exit.")

