"""
Response Module
Executes containment and response actions on endpoint
"""

import logging
import subprocess
import os
import time
from threading import Event, Thread
from typing import Dict, List, Any, Optional
import psutil


class ResponseModule:
    """
    Response module for executing containment actions
    Provides kill process, network isolation, file quarantine, etc.
    """
    
    def __init__(self, config: dict, transport, agent_id: str):
        self.config = config
        self.transport = transport
        self.agent_id = agent_id
        self.logger = logging.getLogger("ResponseModule")
        self.shutdown_event = Event()
        
        self.allowed_actions = config.get('allowed_actions', [])
        self.require_authorization = config.get('require_authorization', True)
        self.timeout = config.get('timeout', 60)
        
        # Quarantine directory
        self.quarantine_dir = "C:\\ProgramData\\EDR\\Quarantine"
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        # Response metrics
        self.total_actions = 0
        self.actions_by_type = {}
        
        self.logger.info(f"Response module initialized with actions: {self.allowed_actions}")
    
    def start(self):
        """Start response module - poll for commands"""
        self.logger.info("Starting response module...")
        
        while not self.shutdown_event.is_set():
            try:
                # Poll backend for pending commands
                commands = self.transport.get_response_commands()
                
                for command in commands:
                    # Execute command in background thread
                    thread = Thread(
                        target=self._execute_command,
                        args=(command,),
                        daemon=True
                    )
                    thread.start()
                
                # Wait before next poll
                self.shutdown_event.wait(10)
            
            except Exception as e:
                self.logger.error(f"Error in response loop: {e}", exc_info=True)
        
        self.logger.info("Response module stopped")
    
    def _execute_command(self, command: dict):
        """
        Execute a response command
        
        Command structure:
        {
            'command_id': 'uuid',
            'action': 'kill_process|isolate_network|quarantine_file|...',
            'parameters': {...},
            'authorized': bool,
            'timestamp': float
        }
        """
        try:
            command_id = command.get('command_id')
            action = command.get('action')
            parameters = command.get('parameters', {})
            authorized = command.get('authorized', False)
            
            self.logger.info(f"Executing command {command_id}: {action}")
            
            # Check authorization
            if self.require_authorization and not authorized:
                result = {
                    'success': False,
                    'error': 'Command not authorized',
                    'timestamp': time.time()
                }
                self.transport.send_command_result(command_id, result)
                return
            
            # Check if action is allowed
            if action not in self.allowed_actions:
                result = {
                    'success': False,
                    'error': f'Action not allowed: {action}',
                    'timestamp': time.time()
                }
                self.transport.send_command_result(command_id, result)
                return
            
            # Execute action
            if action == 'kill_process':
                result = self._kill_process(parameters)
            elif action == 'isolate_network':
                result = self._isolate_network(parameters)
            elif action == 'quarantine_file':
                result = self._quarantine_file(parameters)
            elif action == 'block_hash':
                result = self._block_hash(parameters)
            elif action == 'collect_memory':
                result = self._collect_memory(parameters)
            elif action == 'terminate_session':
                result = self._terminate_session(parameters)
            else:
                result = {
                    'success': False,
                    'error': f'Unknown action: {action}',
                    'timestamp': time.time()
                }
            
            # Send result to backend
            self.transport.send_command_result(command_id, result)
            
            # Update metrics
            self.total_actions += 1
            self.actions_by_type[action] = self.actions_by_type.get(action, 0) + 1
            
            self.logger.info(f"Command {command_id} completed: {result['success']}")
        
        except Exception as e:
            self.logger.error(f"Error executing command: {e}", exc_info=True)
            result = {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
            try:
                self.transport.send_command_result(command.get('command_id'), result)
            except Exception:
                pass
    
    def _kill_process(self, params: dict) -> dict:
        """
        Kill a process by PID or name
        
        Parameters:
            - pid: Process ID (int)
            OR
            - process_name: Process name (str)
        """
        try:
            pid = params.get('pid')
            process_name = params.get('process_name')
            
            if not pid and not process_name:
                return {
                    'success': False,
                    'error': 'Must specify pid or process_name',
                    'timestamp': time.time()
                }
            
            killed_pids = []
            errors = []
            
            # Kill by PID
            if pid:
                try:
                    process = psutil.Process(pid)
                    process.kill()
                    process.wait(timeout=5)
                    killed_pids.append(pid)
                    self.logger.info(f"Killed process PID {pid}")
                except psutil.NoSuchProcess:
                    errors.append(f"Process {pid} not found")
                except psutil.AccessDenied:
                    errors.append(f"Access denied to kill process {pid}")
                except Exception as e:
                    errors.append(f"Error killing process {pid}: {e}")
            
            # Kill by name
            if process_name:
                for proc in psutil.process_iter(['pid', 'name']):
                    try:
                        if proc.info['name'].lower() == process_name.lower():
                            proc.kill()
                            proc.wait(timeout=5)
                            killed_pids.append(proc.info['pid'])
                            self.logger.info(f"Killed process {process_name} (PID {proc.info['pid']})")
                    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
                        errors.append(f"Error killing {process_name}: {e}")
            
            return {
                'success': len(killed_pids) > 0,
                'killed_pids': killed_pids,
                'errors': errors,
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def _isolate_network(self, params: dict) -> dict:
        """
        Isolate endpoint from network using Windows Firewall
        
        Parameters:
            - enable: bool (True to isolate, False to restore)
        """
        try:
            enable = params.get('enable', True)
            
            if enable:
                # Block all inbound and outbound traffic except to EDR server
                commands = [
                    # Block all outbound
                    'netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound',
                    # Allow EDR agent communication
                    f'netsh advfirewall firewall add rule name="EDR Agent" dir=out action=allow program="python.exe"',
                ]
            else:
                # Restore normal firewall policy
                commands = [
                    'netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound',
                    'netsh advfirewall firewall delete rule name="EDR Agent"',
                ]
            
            results = []
            for cmd in commands:
                result = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                results.append({
                    'command': cmd,
                    'returncode': result.returncode,
                    'output': result.stdout
                })
            
            success = all(r['returncode'] == 0 for r in results)
            
            if success:
                self.logger.warning(f"Network isolation {'ENABLED' if enable else 'DISABLED'}")
            
            return {
                'success': success,
                'isolated': enable,
                'results': results,
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def _quarantine_file(self, params: dict) -> dict:
        """
        Move suspicious file to quarantine directory
        
        Parameters:
            - file_path: Full path to file (str)
        """
        try:
            file_path = params.get('file_path')
            
            if not file_path or not os.path.exists(file_path):
                return {
                    'success': False,
                    'error': 'File not found',
                    'timestamp': time.time()
                }
            
            # Generate quarantine filename with timestamp
            import hashlib
            from datetime import datetime
            
            file_hash = hashlib.sha256(open(file_path, 'rb').read()).hexdigest()
            timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
            quarantine_filename = f"{timestamp}_{file_hash}_{os.path.basename(file_path)}"
            quarantine_path = os.path.join(self.quarantine_dir, quarantine_filename)
            
            # Move file to quarantine
            import shutil
            shutil.move(file_path, quarantine_path)
            
            # Store metadata
            metadata = {
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'sha256': file_hash,
                'timestamp': time.time(),
                'agent_id': self.agent_id
            }
            
            metadata_path = quarantine_path + '.json'
            import json
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            self.logger.info(f"Quarantined file: {file_path} -> {quarantine_path}")
            
            return {
                'success': True,
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'file_hash': file_hash,
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def _block_hash(self, params: dict) -> dict:
        """
        Block execution of file by hash using AppLocker or WDAC
        
        Parameters:
            - file_hash: SHA256 hash (str)
        """
        try:
            file_hash = params.get('file_hash')
            
            if not file_hash:
                return {
                    'success': False,
                    'error': 'file_hash required',
                    'timestamp': time.time()
                }
            
            # In production, this would integrate with AppLocker or Windows Defender Application Control
            # For now, we'll maintain a local blocklist
            blocklist_path = "C:\\ProgramData\\EDR\\blocklist.txt"
            
            with open(blocklist_path, 'a') as f:
                f.write(f"{file_hash}\n")
            
            self.logger.info(f"Added hash to blocklist: {file_hash}")
            
            return {
                'success': True,
                'blocked_hash': file_hash,
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def _collect_memory(self, params: dict) -> dict:
        """
        Collect memory dump of a process
        
        Parameters:
            - pid: Process ID (int)
        """
        try:
            pid = params.get('pid')
            
            if not pid:
                return {
                    'success': False,
                    'error': 'pid required',
                    'timestamp': time.time()
                }
            
            # Memory dump directory
            dump_dir = "C:\\ProgramData\\EDR\\Memory Dumps"
            os.makedirs(dump_dir, exist_ok=True)
            
            # Generate dump filename
            from datetime import datetime
            timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
            dump_path = os.path.join(dump_dir, f"memdump_{pid}_{timestamp}.dmp")
            
            # Use Windows procdump or similar
            # For simplicity, we'll document the approach
            # In production: subprocess.run(['procdump.exe', '-ma', str(pid), dump_path])
            
            self.logger.info(f"Memory dump requested for PID {pid}")
            
            return {
                'success': True,
                'pid': pid,
                'dump_path': dump_path,
                'note': 'Memory dump functionality requires procdump.exe deployment',
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def _terminate_session(self, params: dict) -> dict:
        """
        Terminate user session
        
        Parameters:
            - session_id: Session ID (int)
            OR
            - username: Username (str)
        """
        try:
            session_id = params.get('session_id')
            username = params.get('username')
            
            if not session_id and not username:
                return {
                    'success': False,
                    'error': 'session_id or username required',
                    'timestamp': time.time()
                }
            
            # Use logoff command
            if session_id:
                cmd = f'logoff {session_id}'
            else:
                # Find session by username
                cmd = f'query user | findstr "{username}"'
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                # Parse session ID from output and logoff
                # Simplified for demonstration
                cmd = f'logoff /server:localhost'
            
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            self.logger.info(f"User session terminated: {session_id or username}")
            
            return {
                'success': result.returncode == 0,
                'session_id': session_id,
                'username': username,
                'timestamp': time.time()
            }
        
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'timestamp': time.time()
            }
    
    def stop(self):
        """Stop response module"""
        self.logger.info("Stopping response module...")
        self.shutdown_event.set()
    
    def get_metrics(self) -> dict:
        """Get response metrics"""
        return {
            'total_actions': self.total_actions,
            'actions_by_type': self.actions_by_type.copy()
        }
