"""
Secure Transport Module
Handles secure communication with backend server
"""

import logging
import requests
import time
import json
from typing import List, Dict, Any
from pathlib import Path
import urllib3


class SecureTransport:
    """
    Secure transport layer for agent-to-backend communication
    Implements authentication, encryption, and offline buffering
    """
    
    def __init__(self, server_url: str, api_key: str, agent_id: str, 
                 verify_tls: bool = True, cert_path: str = None, config: dict = None):
        self.server_url = server_url.rstrip('/')
        self.api_key = api_key
        self.agent_id = agent_id
        self.verify_tls = verify_tls
        self.cert_path = cert_path
        self.config = config or {}
        
        self.logger = logging.getLogger("SecureTransport")
        
        # Session configuration
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'User-Agent': f'EDR-Agent/1.0 (AgentID: {agent_id})',
            'X-Agent-ID': agent_id
        })
        
        # TLS configuration
        if verify_tls and cert_path and Path(cert_path).exists():
            self.session.verify = cert_path
        elif not verify_tls:
            self.session.verify = False
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        
        # Timeout configuration
        self.timeout = config.get('timeout', 30)
        self.retry_attempts = config.get('retry_attempts', 3)
        self.retry_delay = config.get('retry_delay', 5)
        
        # Metrics
        self.total_sent = 0
        self.total_failed = 0
        
        self.logger.info(f"Secure transport initialized for server: {server_url}")
    
    def send_events(self, events: List[dict]) -> bool:
        """
        Send batch of events to backend
        
        Args:
            events: List of normalized event dictionaries
            
        Returns:
            bool: Success status
        """
        endpoint = f"{self.server_url}/api/v1/events"
        
        payload = {
            'agent_id': self.agent_id,
            'events': events,
            'timestamp': time.time()
        }
        
        return self._send_with_retry('POST', endpoint, json_data=payload)
    
    def send_heartbeat(self, status: dict) -> bool:
        """
        Send heartbeat to backend
        
        Args:
            status: Agent status dictionary
            
        Returns:
            bool: Success status
        """
        endpoint = f"{self.server_url}/api/v1/heartbeat"
        return self._send_with_retry('POST', endpoint, json_data=status)
    
    def send_alert(self, alert: dict) -> bool:
        """
        Send high-priority alert to backend
        
        Args:
            alert: Alert dictionary
            
        Returns:
            bool: Success status
        """
        endpoint = f"{self.server_url}/api/v1/alerts"
        
        payload = {
            'agent_id': self.agent_id,
            'alert': alert,
            'timestamp': time.time()
        }
        
        return self._send_with_retry('POST', endpoint, json_data=payload)
    
    def get_response_commands(self) -> List[dict]:
        """
        Poll backend for pending response commands
        
        Returns:
            List of command dictionaries
        """
        endpoint = f"{self.server_url}/api/v1/commands/{self.agent_id}"
        
        try:
            response = self.session.get(endpoint, timeout=self.timeout)
            response.raise_for_status()
            
            data = response.json()
            return data.get('commands', [])
        
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to get commands: {e}")
            return []
    
    def send_command_result(self, command_id: str, result: dict) -> bool:
        """
        Send command execution result to backend
        
        Args:
            command_id: Command identifier
            result: Execution result dictionary
            
        Returns:
            bool: Success status
        """
        endpoint = f"{self.server_url}/api/v1/commands/{command_id}/result"
        
        payload = {
            'agent_id': self.agent_id,
            'command_id': command_id,
            'result': result,
            'timestamp': time.time()
        }
        
        return self._send_with_retry('POST', endpoint, json_data=payload)
    
    def update_detection_rules(self) -> dict:
        """
        Fetch updated detection rules from backend
        
        Returns:
            dict: Detection rules configuration
        """
        endpoint = f"{self.server_url}/api/v1/rules"
        
        try:
            response = self.session.get(endpoint, timeout=self.timeout)
            response.raise_for_status()
            
            return response.json()
        
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to update rules: {e}")
            return {}
    
    def _send_with_retry(self, method: str, url: str, json_data: dict = None) -> bool:
        """
        Send HTTP request with retry logic
        
        Args:
            method: HTTP method (GET, POST, etc.)
            url: Target URL
            json_data: JSON payload
            
        Returns:
            bool: Success status
        """
        for attempt in range(self.retry_attempts):
            try:
                if method == 'POST':
                    response = self.session.post(url, json=json_data, timeout=self.timeout)
                elif method == 'GET':
                    response = self.session.get(url, timeout=self.timeout)
                elif method == 'PUT':
                    response = self.session.put(url, json=json_data, timeout=self.timeout)
                else:
                    raise ValueError(f"Unsupported HTTP method: {method}")
                
                response.raise_for_status()
                
                self.total_sent += 1
                return True
            
            except requests.exceptions.HTTPError as e:
                if response.status_code in [401, 403]:
                    # Authentication error - don't retry
                    self.logger.error(f"Authentication failed: {e}")
                    self.total_failed += 1
                    return False
                else:
                    self.logger.warning(f"HTTP error on attempt {attempt + 1}: {e}")
            
            except requests.exceptions.ConnectionError as e:
                self.logger.warning(f"Connection error on attempt {attempt + 1}: {e}")
            
            except requests.exceptions.Timeout as e:
                self.logger.warning(f"Timeout on attempt {attempt + 1}: {e}")
            
            except requests.exceptions.RequestException as e:
                self.logger.error(f"Request failed on attempt {attempt + 1}: {e}")
            
            # Wait before retry
            if attempt < self.retry_attempts - 1:
                time.sleep(self.retry_delay * (attempt + 1))
        
        # All retries failed
        self.logger.error(f"Failed to send after {self.retry_attempts} attempts")
        self.total_failed += 1
        return False
    
    def health_check(self) -> bool:
        """
        Check connectivity to backend server
        
        Returns:
            bool: Server reachable
        """
        endpoint = f"{self.server_url}/api/v1/health"
        
        try:
            response = self.session.get(endpoint, timeout=5)
            return response.status_code == 200
        except Exception:
            return False
    
    def get_metrics(self) -> dict:
        """Get transport metrics"""
        return {
            'total_sent': self.total_sent,
            'total_failed': self.total_failed,
            'success_rate': (self.total_sent / (self.total_sent + self.total_failed) * 100) 
                           if (self.total_sent + self.total_failed) > 0 else 0
        }
