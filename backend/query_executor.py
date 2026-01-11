"""
ThreatLens - Query Executor
Executes queries on parsed logs based on intent
"""

from typing import List, Dict, Optional
from datetime import datetime
from collections import defaultdict


class QueryExecutor:
    """Executes queries on parsed log data"""
    
    def __init__(self):
        """Initialize query executor"""
        pass
    
    def execute(self, intent: str, parsed_logs: List[Dict], log_type: Optional[str] = None) -> List[Dict]:
        """
        Execute query based on intent on parsed logs
        
        Args:
            intent: Intent name (e.g., "ssh_bruteforce")
            parsed_logs: List of parsed log entries
            log_type: Filter by log type ("auth" or "apache")
        
        Returns:
            List of matching log entries
        """
        # Filter by log type if specified
        if log_type:
            filtered_logs = [log for log in parsed_logs if log.get("log_type") == log_type]
        else:
            filtered_logs = parsed_logs
        
        # Route to specific intent handler
        if intent == "ssh_bruteforce":
            return self._execute_ssh_bruteforce(filtered_logs)
        elif intent == "failed_login":
            return self._execute_failed_login(filtered_logs)
        elif intent == "suspicious_ip":
            return self._execute_suspicious_ip(filtered_logs)
        elif intent == "apache_404_spike":
            return self._execute_apache_404_spike(filtered_logs)
        elif intent == "path_traversal":
            return self._execute_path_traversal(filtered_logs)
        else:
            return []
    
    def _execute_ssh_bruteforce(self, logs: List[Dict]) -> List[Dict]:
        """
        Find SSH brute force attempts
        Looks for: Failed password OR invalid user in auth logs
        """
        results = []
        for log in logs:
            if log.get("log_type") != "auth":
                continue
            
            message = log.get("message", "").lower()
            event_type = log.get("event_type", "")
            
            if "failed password" in message or event_type in ["failed_password", "invalid_user"]:
                results.append(log)
        
        return results
    
    def _execute_failed_login(self, logs: List[Dict]) -> List[Dict]:
        """
        Find failed login attempts
        Looks for: Failed password events
        """
        results = []
        for log in logs:
            if log.get("log_type") != "auth":
                continue
            
            message = log.get("message", "").lower()
            event_type = log.get("event_type", "")
            
            if "failed password" in message or event_type == "failed_password":
                results.append(log)
        
        return results
    
    def _execute_suspicious_ip(self, logs: List[Dict]) -> List[Dict]:
        """
        Find suspicious IPs (IPs with many failed attempts)
        Groups by IP and returns IPs with > 5 failed attempts
        """
        ip_counts = defaultdict(int)
        ip_logs = defaultdict(list)
        
        # Count failed attempts per IP
        for log in logs:
            src_ip = log.get("src_ip")
            if not src_ip:
                continue
            
            message = log.get("message", "").lower()
            event_type = log.get("event_type", "")
            
            if "failed password" in message or event_type in ["failed_password", "invalid_user"]:
                ip_counts[src_ip] += 1
                ip_logs[src_ip].append(log)
        
        # Return logs for IPs with > 5 attempts
        results = []
        for ip, count in ip_counts.items():
            if count > 5:
                results.extend(ip_logs[ip])
        
        return results
    
    def _execute_apache_404_spike(self, logs: List[Dict]) -> List[Dict]:
        """
        Find excessive 404 errors
        Looks for: status_code = 404 in Apache logs
        """
        results = []
        for log in logs:
            if log.get("log_type") != "apache":
                continue
            
            status_code = log.get("status_code")
            if status_code == 404:
                results.append(log)
        
        return results
    
    def _execute_path_traversal(self, logs: List[Dict]) -> List[Dict]:
        """
        Find path traversal attempts
        Looks for: "../" or ".." in path
        """
        results = []
        for log in logs:
            if log.get("log_type") != "apache":
                continue
            
            path = log.get("path", "")
            event_type = log.get("event_type", "")
            
            if "../" in path or ".." in path or event_type == "path_traversal_attempt":
                results.append(log)
        
        return results
    
    def get_statistics(self, results: List[Dict]) -> Dict:
        """
        Get statistics from query results
        
        Args:
            results: List of matching log entries
        
        Returns:
            Dictionary with statistics
        """
        if not results:
            return {
                "total_count": 0,
                "unique_ips": [],
                "time_range": None,
                "top_ips": []
            }
        
        # Extract unique IPs
        unique_ips = list(set([log.get("src_ip") for log in results if log.get("src_ip")]))
        
        # Count by IP
        ip_counts = defaultdict(int)
        for log in results:
            ip = log.get("src_ip")
            if ip:
                ip_counts[ip] += 1
        
        # Get top IPs
        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        
        # Get time range
        timestamps = [log.get("timestamp") for log in results if log.get("timestamp")]
        time_range = None
        if timestamps:
            try:
                parsed_times = [datetime.fromisoformat(ts) for ts in timestamps if ts]
                if parsed_times:
                    time_range = {
                        "start": min(parsed_times).isoformat(),
                        "end": max(parsed_times).isoformat()
                    }
            except:
                pass
        
        return {
            "total_count": len(results),
            "unique_ips": unique_ips,
            "ip_count": len(unique_ips),
            "time_range": time_range,
            "top_ips": [{"ip": ip, "count": count} for ip, count in top_ips]
        }

