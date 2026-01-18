"""
OSQuery Integration Module
Executes scheduled queries and collects endpoint state information
"""

import logging
import time
import json
import subprocess
from threading import Event
from datetime import datetime
from pathlib import Path


class OSQueryIntegration:
    """
    Integration with OSQuery for scheduled endpoint queries
    Provides point-in-time snapshots of system state
    """
    
    def __init__(self, config: dict, collector):
        self.config = config
        self.collector = collector
        self.logger = logging.getLogger("OSQueryIntegration")
        self.shutdown_event = Event()
        
        self.binary_path = config.get('binary_path', 'C:\\Program Files\\osquery\\osqueryi.exe')
        self.query_interval = config.get('query_interval', 300)  # 5 minutes
        self.queries = config.get('queries', [])
        
        # Query definitions
        self.query_definitions = self._load_query_definitions()
        
        self.logger.info(f"OSQuery integration initialized with {len(self.queries)} query packs")
    
    def _load_query_definitions(self) -> dict:
        """Load OSQuery query definitions"""
        return {
            "processes": {
                "query": "SELECT pid, name, path, cmdline, cwd, uid, gid, parent FROM processes;",
                "description": "Running processes",
                "interval": 300
            },
            "scheduled_tasks": {
                "query": "SELECT name, action, path, enabled, hidden FROM scheduled_tasks;",
                "description": "Scheduled tasks",
                "interval": 600
            },
            "startup_items": {
                "query": "SELECT name, path, source, status, username FROM startup_items;",
                "description": "Startup items",
                "interval": 600
            },
            "services": {
                "query": "SELECT name, display_name, status, start_type, path, user_account FROM services;",
                "description": "Windows services",
                "interval": 600
            },
            "registry": {
                "query": """
                    SELECT key, name, type, data, mtime FROM registry 
                    WHERE key LIKE 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run%' 
                    OR key LIKE 'HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run%';
                """,
                "description": "Registry Run keys",
                "interval": 300
            },
            "listening_ports": {
                "query": "SELECT pid, port, protocol, family, address, path FROM listening_ports;",
                "description": "Listening network ports",
                "interval": 300
            },
            "users": {
                "query": "SELECT uid, gid, username, description, directory, shell FROM users;",
                "description": "Local users",
                "interval": 3600
            },
            "groups": {
                "query": "SELECT gid, groupname, comment FROM groups;",
                "description": "Local groups",
                "interval": 3600
            },
            "logged_in_users": {
                "query": "SELECT user, tty, host, time, type FROM logged_in_users;",
                "description": "Currently logged in users",
                "interval": 300
            },
            "programs": {
                "query": "SELECT name, version, install_location, publisher FROM programs;",
                "description": "Installed programs",
                "interval": 3600
            },
            "certificates": {
                "query": "SELECT common_name, subject, issuer, not_valid_before, not_valid_after FROM certificates WHERE path='CurrentUser';",
                "description": "User certificates",
                "interval": 3600
            },
            "drivers": {
                "query": "SELECT device_id, device_name, friendly_name, driver_key, class, manufacturer FROM drivers;",
                "description": "Device drivers",
                "interval": 3600
            }
        }
    
    def start(self):
        """Start OSQuery scheduled queries"""
        self.logger.info("Starting OSQuery integration...")
        
        # Track last run time for each query
        last_run = {query: 0 for query in self.queries}
        
        while not self.shutdown_event.is_set():
            current_time = time.time()
            
            for query_name in self.queries:
                try:
                    query_def = self.query_definitions.get(query_name)
                    if not query_def:
                        self.logger.warning(f"Unknown query: {query_name}")
                        continue
                    
                    interval = query_def.get('interval', self.query_interval)
                    
                    # Check if it's time to run this query
                    if current_time - last_run[query_name] >= interval:
                        self._execute_query(query_name, query_def)
                        last_run[query_name] = current_time
                
                except Exception as e:
                    self.logger.error(f"Error with query {query_name}: {e}")
            
            # Sleep for a short interval and check again
            self.shutdown_event.wait(10)
        
        self.logger.info("OSQuery integration stopped")
    
    def _execute_query(self, query_name: str, query_def: dict):
        """Execute an OSQuery query"""
        try:
            query = query_def['query']
            description = query_def.get('description', query_name)
            
            self.logger.debug(f"Executing OSQuery: {query_name}")
            
            # Execute query using osqueryi
            result = self._run_osquery(query)
            
            if result:
                # Parse results
                rows = self._parse_osquery_result(result)
                
                if rows:
                    # Create event for each row
                    for row in rows:
                        event = {
                            'source': 'osquery',
                            'event_type': f'osquery_{query_name}',
                            'timestamp': datetime.utcnow().isoformat() + 'Z',
                            'severity': 'info',
                            'data': {
                                'query_name': query_name,
                                'description': description,
                                'result': row
                            },
                            'tags': ['osquery', query_name]
                        }
                        
                        self.collector.collect_event(event)
                    
                    self.logger.debug(f"OSQuery {query_name} returned {len(rows)} rows")
        
        except Exception as e:
            self.logger.error(f"Failed to execute OSQuery {query_name}: {e}")
    
    def _run_osquery(self, query: str) -> str:
        """Run OSQuery command and return output"""
        try:
            # Build command
            cmd = [
                self.binary_path,
                '--json',
                query
            ]
            
            # Execute with timeout
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            if result.returncode == 0:
                return result.stdout
            else:
                self.logger.error(f"OSQuery failed: {result.stderr}")
                return None
        
        except subprocess.TimeoutExpired:
            self.logger.error("OSQuery timeout")
            return None
        except FileNotFoundError:
            self.logger.error(f"OSQuery binary not found: {self.binary_path}")
            return None
        except Exception as e:
            self.logger.error(f"OSQuery execution error: {e}")
            return None
    
    def _parse_osquery_result(self, output: str) -> list:
        """Parse OSQuery JSON output"""
        try:
            # OSQuery returns JSON array of objects
            data = json.loads(output)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError as e:
            self.logger.error(f"Failed to parse OSQuery JSON: {e}")
            return []
        except Exception as e:
            self.logger.error(f"Error parsing OSQuery result: {e}")
            return []
    
    def stop(self):
        """Stop OSQuery integration"""
        self.logger.info("Stopping OSQuery integration...")
        self.shutdown_event.set()
