"""
ThreatLens - SPL Templates
Maps intents to Splunk-style SPL query templates
"""

from typing import Dict, Optional


class SPLTemplates:
    """Maps intents to SPL query templates"""
    
    # Intent to SPL template mapping
    INTENT_TO_SPL: Dict[str, str] = {
        "ssh_bruteforce": 'index=main "Failed password" OR "invalid user" | stats count by src_ip, _time | sort -count',
        
        "failed_login": 'index=main "Failed password" | stats count by src_ip, username, _time | sort -count',
        
        "suspicious_ip": 'index=main | stats count by src_ip | where count > 10 | sort -count',
        
        "apache_404_spike": 'index=main status=404 | stats count by src_ip, path, _time | sort -count',
        
        "path_traversal": 'index=main path="*../*" OR path="*..*" | stats count by src_ip, path, _time | sort -count'
    }
    
    def __init__(self):
        """Initialize SPL templates"""
        pass
    
    def get_spl(self, intent: str) -> Optional[str]:
        """
        Get SPL template for given intent
        
        Args:
            intent: Intent name
        
        Returns:
            SPL query string or None if intent not found
        """
        return self.INTENT_TO_SPL.get(intent)
    
    def get_all_templates(self) -> Dict[str, str]:
        """Get all intent to SPL mappings"""
        return self.INTENT_TO_SPL.copy()
    
    def add_template(self, intent: str, spl_query: str):
        """
        Add or update an SPL template
        
        Args:
            intent: Intent name
            spl_query: SPL query string
        """
        self.INTENT_TO_SPL[intent] = spl_query

