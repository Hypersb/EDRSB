"""
Local Detection Engine
Real-time behavioral detection on endpoint
"""

import logging
import yaml
import re
import time
from threading import Event, Lock
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from collections import defaultdict


class LocalDetectionEngine:
    """
    Local detection engine that runs on the endpoint
    Provides real-time detection before telemetry reaches backend
    """
    
    def __init__(self, config: dict, collector, transport):
        self.config = config
        self.collector = collector
        self.transport = transport
        self.logger = logging.getLogger("LocalDetectionEngine")
        self.shutdown_event = Event()
        
        # Detection rules
        self.rules = []
        self.rules_path = config.get('rules_path', 'config/detection_rules.yaml')
        self.update_interval = config.get('update_interval', 300)
        
        # State tracking for correlation
        self.process_tree = {}  # Track parent-child relationships
        self.recent_events = defaultdict(list)  # Event history by type
        self.alert_cache = {}  # Prevent duplicate alerts
        self.lock = Lock()
        
        # Metrics
        self.total_alerts = 0
        self.alerts_by_severity = defaultdict(int)
        
        # Load initial rules
        self._load_rules()
        
        self.logger.info(f"Detection engine initialized with {len(self.rules)} rules")
    
    def _load_rules(self):
        """Load detection rules from file"""
        try:
            with open(self.rules_path, 'r') as f:
                rules_data = yaml.safe_load(f)
            
            self.rules = rules_data.get('rules', [])
            self.logger.info(f"Loaded {len(self.rules)} detection rules")
        
        except FileNotFoundError:
            self.logger.warning(f"Rules file not found: {self.rules_path}")
            self.rules = []
        except yaml.YAMLError as e:
            self.logger.error(f"Failed to parse rules file: {e}")
            self.rules = []
    
    def start(self):
        """Start detection engine"""
        self.logger.info("Starting detection engine...")
        
        last_rule_update = time.time()
        
        while not self.shutdown_event.is_set():
            try:
                # Periodically update rules from backend
                if time.time() - last_rule_update >= self.update_interval:
                    self._update_rules_from_backend()
                    last_rule_update = time.time()
                
                # Clean up old event history
                self._cleanup_event_history()
                
                # Wait
                self.shutdown_event.wait(60)
            
            except Exception as e:
                self.logger.error(f"Error in detection engine loop: {e}", exc_info=True)
        
        self.logger.info("Detection engine stopped")
    
    def analyze_event(self, event: dict) -> Optional[dict]:
        """
        Analyze an event against detection rules
        
        Args:
            event: Normalized event dictionary
            
        Returns:
            Alert dictionary if detection triggered, None otherwise
        """
        try:
            # Update state
            self._update_state(event)
            
            # Check each rule
            for rule in self.rules:
                if self._match_rule(event, rule):
                    alert = self._create_alert(event, rule)
                    
                    # Check if already alerted recently
                    if not self._is_duplicate_alert(alert):
                        self._cache_alert(alert)
                        self.logger.info(f"Detection triggered: {rule['name']}")
                        
                        # Send alert to backend
                        self.transport.send_alert(alert)
                        
                        # Update metrics
                        with self.lock:
                            self.total_alerts += 1
                            self.alerts_by_severity[alert['severity']] += 1
                        
                        return alert
            
            return None
        
        except Exception as e:
            self.logger.error(f"Error analyzing event: {e}")
            return None
    
    def _update_state(self, event: dict):
        """Update detection state with new event"""
        with self.lock:
            event_type = event.get('event_type')
            
            # Store recent events (keep last 1000 per type)
            self.recent_events[event_type].append(event)
            if len(self.recent_events[event_type]) > 1000:
                self.recent_events[event_type].pop(0)
            
            # Update process tree
            if event_type == 'process_create':
                data = event.get('data', {})
                pid = data.get('process_id')
                ppid = data.get('parent_process_id')
                if pid:
                    self.process_tree[pid] = {
                        'parent_pid': ppid,
                        'process_name': data.get('process_name'),
                        'command_line': data.get('command_line'),
                        'timestamp': event.get('timestamp')
                    }
    
    def _match_rule(self, event: dict, rule: dict) -> bool:
        """
        Check if event matches detection rule
        
        Args:
            event: Event to check
            rule: Detection rule
            
        Returns:
            bool: True if matched
        """
        try:
            # Check event type filter
            if 'event_types' in rule:
                if event.get('event_type') not in rule['event_types']:
                    return False
            
            # Check conditions
            conditions = rule.get('conditions', [])
            
            for condition in conditions:
                if not self._evaluate_condition(event, condition):
                    return False
            
            # All conditions matched
            return True
        
        except Exception as e:
            self.logger.error(f"Error matching rule {rule.get('name')}: {e}")
            return False
    
    def _evaluate_condition(self, event: dict, condition: dict) -> bool:
        """
        Evaluate a single condition against an event
        
        Condition types:
        - field_match: Check if field matches pattern
        - regex_match: Check if field matches regex
        - contains: Check if field contains substring
        - greater_than: Numeric comparison
        - process_chain: Check parent-child process chain
        - time_window: Check multiple events in time window
        """
        try:
            condition_type = condition.get('type')
            
            if condition_type == 'field_match':
                field = condition['field']
                pattern = condition['pattern']
                value = self._get_nested_field(event, field)
                return value == pattern
            
            elif condition_type == 'regex_match':
                field = condition['field']
                pattern = condition['pattern']
                value = self._get_nested_field(event, field)
                if value:
                    return bool(re.search(pattern, str(value), re.IGNORECASE))
                return False
            
            elif condition_type == 'contains':
                field = condition['field']
                substring = condition['substring']
                value = self._get_nested_field(event, field)
                if value:
                    return substring.lower() in str(value).lower()
                return False
            
            elif condition_type == 'contains_any':
                field = condition['field']
                substrings = condition['substrings']
                value = self._get_nested_field(event, field)
                if value:
                    value_lower = str(value).lower()
                    return any(s.lower() in value_lower for s in substrings)
                return False
            
            elif condition_type == 'process_chain':
                # Check parent-child process relationships
                required_chain = condition['chain']
                return self._check_process_chain(event, required_chain)
            
            elif condition_type == 'time_window':
                # Check for multiple matching events in time window
                event_type = condition['event_type']
                count_threshold = condition['count']
                window_seconds = condition['window_seconds']
                return self._check_time_window(event_type, count_threshold, window_seconds)
            
            else:
                self.logger.warning(f"Unknown condition type: {condition_type}")
                return False
        
        except Exception as e:
            self.logger.error(f"Error evaluating condition: {e}")
            return False
    
    def _get_nested_field(self, obj: dict, field_path: str) -> Any:
        """Get nested field value using dot notation (e.g., 'data.process_name')"""
        try:
            parts = field_path.split('.')
            value = obj
            for part in parts:
                value = value.get(part)
                if value is None:
                    return None
            return value
        except Exception:
            return None
    
    def _check_process_chain(self, event: dict, required_chain: List[str]) -> bool:
        """
        Check if process lineage matches required chain
        
        Args:
            event: Process creation event
            required_chain: List of process name patterns (child -> parent)
        """
        try:
            if event.get('event_type') != 'process_create':
                return False
            
            data = event.get('data', {})
            current_process = data.get('process_name', '')
            
            # Check current process matches first in chain
            if not re.search(required_chain[0], current_process, re.IGNORECASE):
                return False
            
            # Walk up the process tree
            current_pid = data.get('process_id')
            
            for expected_parent in required_chain[1:]:
                if not current_pid or current_pid not in self.process_tree:
                    return False
                
                parent_info = self.process_tree[current_pid]
                parent_name = parent_info.get('process_name', '')
                
                if not re.search(expected_parent, parent_name, re.IGNORECASE):
                    return False
                
                current_pid = parent_info.get('parent_pid')
            
            return True
        
        except Exception as e:
            self.logger.error(f"Error checking process chain: {e}")
            return False
    
    def _check_time_window(self, event_type: str, count: int, window_seconds: int) -> bool:
        """Check if multiple events occurred within time window"""
        try:
            with self.lock:
                recent = self.recent_events.get(event_type, [])
                
                # Count events within window
                cutoff_time = datetime.utcnow() - timedelta(seconds=window_seconds)
                count_in_window = sum(
                    1 for e in recent
                    if datetime.fromisoformat(e['timestamp'].rstrip('Z')) > cutoff_time
                )
                
                return count_in_window >= count
        
        except Exception as e:
            self.logger.error(f"Error checking time window: {e}")
            return False
    
    def _create_alert(self, event: dict, rule: dict) -> dict:
        """Create alert from matched rule"""
        import uuid
        
        return {
            'alert_id': str(uuid.uuid4()),
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'agent_id': event.get('agent_id'),
            'hostname': event.get('hostname'),
            'rule_id': rule.get('id'),
            'rule_name': rule.get('name'),
            'description': rule.get('description'),
            'severity': rule.get('severity', 'medium'),
            'confidence': rule.get('confidence', 75),
            'mitre_attack': rule.get('mitre_attack', []),
            'category': rule.get('category'),
            'triggering_event': event,
            'recommended_actions': rule.get('recommended_actions', []),
            'false_positive_notes': rule.get('false_positive_notes', '')
        }
    
    def _is_duplicate_alert(self, alert: dict) -> bool:
        """Check if similar alert was recently generated"""
        try:
            # Create cache key based on rule and host
            cache_key = f"{alert['rule_id']}:{alert['hostname']}"
            
            with self.lock:
                if cache_key in self.alert_cache:
                    last_alert_time = self.alert_cache[cache_key]
                    
                    # Suppress if alerted within last 5 minutes
                    if time.time() - last_alert_time < 300:
                        return True
            
            return False
        
        except Exception:
            return False
    
    def _cache_alert(self, alert: dict):
        """Cache alert to prevent duplicates"""
        cache_key = f"{alert['rule_id']}:{alert['hostname']}"
        with self.lock:
            self.alert_cache[cache_key] = time.time()
    
    def _update_rules_from_backend(self):
        """Fetch updated rules from backend"""
        try:
            rules_data = self.transport.update_detection_rules()
            
            if rules_data and 'rules' in rules_data:
                self.rules = rules_data['rules']
                self.logger.info(f"Updated rules from backend: {len(self.rules)} rules")
        
        except Exception as e:
            self.logger.error(f"Failed to update rules from backend: {e}")
    
    def _cleanup_event_history(self):
        """Remove old events from history"""
        try:
            cutoff_time = datetime.utcnow() - timedelta(hours=1)
            
            with self.lock:
                for event_type in self.recent_events:
                    self.recent_events[event_type] = [
                        e for e in self.recent_events[event_type]
                        if datetime.fromisoformat(e['timestamp'].rstrip('Z')) > cutoff_time
                    ]
                
                # Clean up old alerts from cache
                current_time = time.time()
                self.alert_cache = {
                    k: v for k, v in self.alert_cache.items()
                    if current_time - v < 3600  # Keep for 1 hour
                }
        
        except Exception as e:
            self.logger.error(f"Error cleaning up history: {e}")
    
    def stop(self):
        """Stop detection engine"""
        self.logger.info("Stopping detection engine...")
        self.shutdown_event.set()
    
    def get_metrics(self) -> dict:
        """Get detection metrics"""
        with self.lock:
            return {
                'total_alerts': self.total_alerts,
                'alerts_by_severity': dict(self.alerts_by_severity),
                'active_rules': len(self.rules),
                'process_tree_size': len(self.process_tree),
                'cached_alerts': len(self.alert_cache)
            }
