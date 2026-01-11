"""
ThreatLens - Summarizer
Converts query results into plain-English explanations
"""

from typing import List, Dict
from datetime import datetime


class Summarizer:
    """Generates plain-English summaries from query results"""
    
    def __init__(self):
        """Initialize summarizer"""
        pass
    
    def summarize(self, intent: str, results: List[Dict], statistics: Dict) -> str:
        """
        Generate plain-English summary from results
        
        Args:
            intent: Intent name
            results: List of matching log entries
            statistics: Statistics dictionary from QueryExecutor
        
        Returns:
            Plain-English explanation string
        """
        if not results:
            return self._get_no_results_message(intent)
        
        # Route to specific summarizer based on intent
        if intent == "ssh_bruteforce":
            return self._summarize_ssh_bruteforce(results, statistics)
        elif intent == "failed_login":
            return self._summarize_failed_login(results, statistics)
        elif intent == "suspicious_ip":
            return self._summarize_suspicious_ip(results, statistics)
        elif intent == "apache_404_spike":
            return self._summarize_apache_404_spike(results, statistics)
        elif intent == "path_traversal":
            return self._summarize_path_traversal(results, statistics)
        else:
            return self._summarize_generic(results, statistics)
    
    def _get_no_results_message(self, intent: str) -> str:
        """Get message when no results found"""
        messages = {
            "ssh_bruteforce": "No SSH brute force attempts detected in the logs.",
            "failed_login": "No failed login attempts found.",
            "suspicious_ip": "No suspicious IP activity detected.",
            "apache_404_spike": "No excessive 404 errors found.",
            "path_traversal": "No path traversal attempts detected."
        }
        return messages.get(intent, "No matching results found.")
    
    def _summarize_ssh_bruteforce(self, results: List[Dict], stats: Dict) -> str:
        """Summarize SSH brute force results"""
        total = stats.get("total_count", len(results))
        unique_ips = stats.get("unique_ips", [])
        top_ips = stats.get("top_ips", [])
        time_range = stats.get("time_range")
        
        summary = f"Found {total} SSH brute force attempt(s). "
        
        if unique_ips:
            summary += f"Detected from {len(unique_ips)} unique IP address(es). "
        
        if top_ips:
            top_ip = top_ips[0]
            summary += f"Most active attacker: {top_ip['ip']} with {top_ip['count']} attempt(s). "
        
        if time_range:
            try:
                start = datetime.fromisoformat(time_range["start"])
                end = datetime.fromisoformat(time_range["end"])
                summary += f"Time range: {start.strftime('%Y-%m-%d %H:%M')} to {end.strftime('%Y-%m-%d %H:%M')}."
            except:
                pass
        
        return summary.strip()
    
    def _summarize_failed_login(self, results: List[Dict], stats: Dict) -> str:
        """Summarize failed login results"""
        total = stats.get("total_count", len(results))
        unique_ips = stats.get("unique_ips", [])
        top_ips = stats.get("top_ips", [])
        
        summary = f"Found {total} failed login attempt(s). "
        
        if unique_ips:
            summary += f"Involved {len(unique_ips)} unique IP address(es). "
        
        if top_ips:
            top_ip = top_ips[0]
            summary += f"Most attempts from IP: {top_ip['ip']} ({top_ip['count']} attempt(s))."
        
        return summary.strip()
    
    def _summarize_suspicious_ip(self, results: List[Dict], stats: Dict) -> str:
        """Summarize suspicious IP results"""
        unique_ips = stats.get("unique_ips", [])
        top_ips = stats.get("top_ips", [])
        
        summary = f"Detected {len(unique_ips)} suspicious IP address(es) with multiple failed attempts. "
        
        if top_ips:
            summary += "Top suspicious IPs: "
            ip_list = [f"{ip['ip']} ({ip['count']} attempts)" for ip in top_ips[:3]]
            summary += ", ".join(ip_list) + "."
        
        return summary.strip()
    
    def _summarize_apache_404_spike(self, results: List[Dict], stats: Dict) -> str:
        """Summarize Apache 404 spike results"""
        total = stats.get("total_count", len(results))
        unique_ips = stats.get("unique_ips", [])
        top_ips = stats.get("top_ips", [])
        
        summary = f"Found {total} HTTP 404 (Not Found) error(s). "
        
        if unique_ips:
            summary += f"From {len(unique_ips)} unique IP address(es). "
        
        if top_ips:
            top_ip = top_ips[0]
            summary += f"Most 404s from IP: {top_ip['ip']} ({top_ip['count']} error(s)). "
            summary += "This may indicate scanning or enumeration attempts."
        
        return summary.strip()
    
    def _summarize_path_traversal(self, results: List[Dict], stats: Dict) -> str:
        """Summarize path traversal results"""
        total = stats.get("total_count", len(results))
        unique_ips = stats.get("unique_ips", [])
        
        summary = f"Detected {total} potential path traversal attempt(s). "
        
        if unique_ips:
            summary += f"From {len(unique_ips)} unique IP address(es). "
            summary += "These attempts used '../' patterns to access restricted directories."
        
        return summary.strip()
    
    def _summarize_generic(self, results: List[Dict], stats: Dict) -> str:
        """Generic summarization for unknown intents"""
        total = stats.get("total_count", len(results))
        unique_ips = stats.get("unique_ips", [])
        
        summary = f"Found {total} matching log entry(ies). "
        
        if unique_ips:
            summary += f"Involved {len(unique_ips)} unique IP address(es)."
        
        return summary.strip()

