"""
ThreatLens - Intent Classifier
Simple keyword-based intent classification for natural language queries
"""

from typing import Optional, Dict


class IntentClassifier:
    """Classifies user questions into predefined intents"""
    
    # Intent keywords mapping
    INTENT_KEYWORDS = {
        "ssh_bruteforce": [
            "ssh", "brute force", "bruteforce", "failed password", 
            "invalid user", "authentication failed", "login attempt",
            "ssh attack", "password attempt"
        ],
        "failed_login": [
            "failed login", "login failure", "authentication failure",
            "wrong password", "login attempt failed"
        ],
        "suspicious_ip": [
            "suspicious ip", "suspicious address", "malicious ip",
            "attacker ip", "bad ip", "blocked ip"
        ],
        "apache_404_spike": [
            "404", "not found", "404 error", "404 spike", 
            "excessive 404", "many 404", "404 scanning",
            "apache 404", "http 404"
        ],
        "path_traversal": [
            "path traversal", "directory traversal", "../", "..",
            "dot dot slash", "etc/passwd", "path attack"
        ]
    }
    
    def __init__(self):
        """Initialize the intent classifier"""
        pass
    
    def classify(self, question: str) -> Dict[str, any]:
        """
        Classify user question into intent
        
        Args:
            question: Natural language question from user
        
        Returns:
            Dictionary with:
                - intent: str (intent name or "unknown")
                - confidence: float (0.0 to 1.0)
                - log_type: str ("auth", "apache", or None)
        """
        question_lower = question.lower()
        
        # Count matches for each intent
        intent_scores = {}
        
        for intent, keywords in self.INTENT_KEYWORDS.items():
            score = 0
            for keyword in keywords:
                if keyword in question_lower:
                    score += 1
            
            if score > 0:
                intent_scores[intent] = score
        
        # Determine best intent
        if not intent_scores:
            return {
                "intent": "unknown",
                "confidence": 0.0,
                "log_type": None
            }
        
        # Get intent with highest score
        best_intent = max(intent_scores, key=intent_scores.get)
        max_score = intent_scores[best_intent]
        
        # Normalize confidence (simple: score / max_possible_score)
        max_possible = len(self.INTENT_KEYWORDS[best_intent])
        confidence = min(max_score / max_possible, 1.0)
        
        # Determine log type based on intent
        log_type = self._get_log_type(best_intent)
        
        return {
            "intent": best_intent,
            "confidence": confidence,
            "log_type": log_type
        }
    
    def _get_log_type(self, intent: str) -> Optional[str]:
        """
        Determine which log type this intent applies to
        
        Args:
            intent: Intent name
        
        Returns:
            "auth", "apache", or None
        """
        auth_intents = ["ssh_bruteforce", "failed_login", "suspicious_ip"]
        apache_intents = ["apache_404_spike", "path_traversal"]
        
        if intent in auth_intents:
            return "auth"
        elif intent in apache_intents:
            return "apache"
        else:
            return None
    
    def get_supported_intents(self) -> list:
        """Get list of all supported intents"""
        return list(self.INTENT_KEYWORDS.keys())

