"""
ThreatLens - Log Parser (Ingester)
Parses Linux auth.log and Apache access.log files into normalized Python dictionaries
"""

import re
from typing import List, Dict, Optional
from datetime import datetime
from pathlib import Path


class LogParser:
    """Parser for auth.log and access.log files"""
    
    # Regex patterns for auth.log
    AUTH_TIMESTAMP_PATTERN = r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    AUTH_HOSTNAME_PATTERN = r"(\S+)\s+"
    AUTH_PROCESS_PATTERN = r"(\w+(?:\[\d+\])?):\s*(.*)"
    
    # Regex patterns for access.log (Common Log Format)
    ACCESS_LOG_PATTERN = r'(\S+) (\S+) (\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d+) (\S+)'
    
    def __init__(self, logs_dir: str = "sample_logs"):
        """
        Initialize parser with logs directory
        
        Args:
            logs_dir: Directory containing log files
        """
        self.logs_dir = Path(logs_dir)
        self.parsed_logs = {
            "auth": [],
            "apache": []
        }
    
    def parse_auth_log(self, file_path: Optional[str] = None) -> List[Dict]:
        """
        Parse Linux auth.log file
        
        Example log line:
        Jan 15 10:23:45 hostname sshd[1234]: Failed password for invalid user admin from 192.168.1.100
        
        Returns:
            List of dictionaries with normalized log entries
        """
        if file_path is None:
            file_path = self.logs_dir / "auth.log"
        else:
            file_path = Path(file_path)
        
        if not file_path.exists():
            return []
        
        parsed_entries = []
        
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            file_line_num = 0
            for line in f:
                file_line_num += 1
                line = line.strip()
                if not line:
                    continue
                
                entry = self._parse_auth_line(line, file_line_num)
                if entry:
                    parsed_entries.append(entry)
        
        self.parsed_logs["auth"] = parsed_entries
        return parsed_entries
    
    def _parse_auth_line(self, line: str, line_num: int) -> Optional[Dict]:
        """
        Parse a single auth.log line
        
        Returns normalized dictionary or None if parsing fails
        """
        # Match timestamp and hostname
        timestamp_match = re.match(self.AUTH_TIMESTAMP_PATTERN, line)
        if not timestamp_match:
            return None
        
        timestamp_str = timestamp_match.group(1)
        remaining = line[timestamp_match.end():].strip()
        
        # Extract hostname (next word)
        hostname_match = re.match(self.AUTH_HOSTNAME_PATTERN, remaining)
        hostname = hostname_match.group(1) if hostname_match else "unknown"
        remaining = remaining[hostname_match.end():] if hostname_match else remaining
        
        # Extract process and message
        process_match = re.match(self.AUTH_PROCESS_PATTERN, remaining)
        if not process_match:
            return None
        
        process = process_match.group(1)
        message = process_match.group(2)
        
        # Parse timestamp (assuming current year)
        current_year = datetime.now().year
        try:
            timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = None
        
        # Extract common fields from message
        entry = {
            "line_number": line_num,
            "timestamp": timestamp.isoformat() if timestamp else None,
            "hostname": hostname,
            "process": process,
            "message": message,
            "raw": line,
            "log_type": "auth"
        }
        
        # Extract IP addresses
        ip_pattern = r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
        ips = re.findall(ip_pattern, message)
        if ips:
            entry["src_ip"] = ips[0]  # First IP found
        
        # Extract username if present
        user_match = re.search(r'(?:for|user)\s+(\S+)', message, re.IGNORECASE)
        if user_match:
            entry["username"] = user_match.group(1)
        
        # Detect failed password attempts
        if "Failed password" in message or "failed password" in message.lower():
            entry["event_type"] = "failed_password"
        
        # Detect invalid user attempts
        if "invalid user" in message.lower():
            entry["event_type"] = "invalid_user"
        
        return entry
    
    def parse_access_log(self, file_path: Optional[str] = None) -> List[Dict]:
        """
        Parse Apache access.log file (Common Log Format)
        
        Example log line:
        192.168.1.100 - - [15/Jan/2024:10:23:45 +0000] "GET /admin/login.php HTTP/1.1" 404 1234
        
        Returns:
            List of dictionaries with normalized log entries
        """
        if file_path is None:
            file_path = self.logs_dir / "access.log"
        else:
            file_path = Path(file_path)
        
        if not file_path.exists():
            return []
        
        parsed_entries = []
        
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            file_line_num = 0
            for line in f:
                file_line_num += 1
                line = line.strip()
                if not line:
                    continue
                
                entry = self._parse_access_line(line, file_line_num)
                if entry:
                    parsed_entries.append(entry)
        
        self.parsed_logs["apache"] = parsed_entries
        return parsed_entries
    
    def _parse_access_line(self, line: str, line_num: int) -> Optional[Dict]:
        """
        Parse a single access.log line (Common Log Format)
        
        Format: IP - - [timestamp] "METHOD path protocol" status size
        """
        match = re.match(self.ACCESS_LOG_PATTERN, line)
        if not match:
            return None
        
        ip = match.group(1)
        remote_user = match.group(2) if match.group(2) != '-' else None
        auth_user = match.group(3) if match.group(3) != '-' else None
        timestamp_str = match.group(4)
        method = match.group(5)
        path = match.group(6)
        protocol = match.group(7)
        status_code = int(match.group(8))
        size = match.group(9) if match.group(9) != '-' else None
        
        # Parse timestamp
        try:
            # Apache format: [15/Jan/2024:10:23:45 +0000]
            timestamp = datetime.strptime(timestamp_str.split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            timestamp = None
        
        entry = {
            "line_number": line_num,
            "timestamp": timestamp.isoformat() if timestamp else None,
            "src_ip": ip,
            "remote_user": remote_user,
            "auth_user": auth_user,
            "method": method,
            "path": path,
            "protocol": protocol,
            "status_code": status_code,
            "size": size,
            "raw": line,
            "log_type": "apache"
        }
        
        # Detect 404 errors
        if status_code == 404:
            entry["event_type"] = "not_found"
        
        # Detect potential path traversal
        if ".." in path or "../" in path:
            entry["event_type"] = "path_traversal_attempt"
        
        return entry
    
    def parse_all(self) -> Dict[str, List[Dict]]:
        """
        Parse all supported log files in the logs directory
        
        Returns:
            Dictionary with "auth" and "apache" keys containing parsed entries
        """
        auth_logs = self.parse_auth_log()
        apache_logs = self.parse_access_log()
        
        return {
            "auth": auth_logs,
            "apache": apache_logs
        }
    
    def get_parsed_logs(self, log_type: Optional[str] = None) -> List[Dict]:
        """
        Get parsed logs by type
        
        Args:
            log_type: "auth", "apache", or None for all
        
        Returns:
            List of parsed log entries
        """
        if log_type is None:
            return self.parsed_logs["auth"] + self.parsed_logs["apache"]
        elif log_type in self.parsed_logs:
            return self.parsed_logs[log_type]
        else:
            return []

