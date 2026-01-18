"""
Telemetry Collection Module
Collects and normalizes endpoint telemetry data
"""

import time
import logging
import json
import queue
from threading import Event, Lock
from typing import Dict, List, Any, Optional
from datetime import datetime
import platform


class TelemetryCollector:
    """
    Central telemetry collection and normalization system
    Receives events from various sources and normalizes into structured format
    """
    
    def __init__(self, config: dict, agent_id: str, hostname: str, transport):
        self.config = config
        self.agent_id = agent_id
        self.hostname = hostname
        self.transport = transport
        self.logger = logging.getLogger("TelemetryCollector")
        
        # Event queues
        self.event_queue = queue.Queue(maxsize=config.get('event_queue_size', 1000))
        self.shutdown_event = Event()
        
        # Metrics
        self.total_events = 0
        self.events_by_type = {}
        self.lock = Lock()
        
        # OS information
        self.os_info = self._get_os_info()
        
        self.logger.info("Telemetry collector initialized")
    
    def _get_os_info(self) -> dict:
        """Gather OS information for context"""
        try:
            return {
                "platform": platform.system(),
                "platform_version": platform.version(),
                "platform_release": platform.release(),
                "architecture": platform.machine(),
                "hostname": self.hostname,
                "python_version": platform.python_version()
            }
        except Exception as e:
            self.logger.error(f"Failed to get OS info: {e}")
            return {}
    
    def collect_event(self, event: dict):
        """
        Receive and queue a telemetry event
        
        Args:
            event: Raw event data from collection source
        """
        try:
            # Normalize event
            normalized = self._normalize_event(event)
            
            # Add to queue
            self.event_queue.put(normalized, block=False)
            
            # Update metrics
            with self.lock:
                self.total_events += 1
                event_type = normalized.get('event_type', 'unknown')
                self.events_by_type[event_type] = self.events_by_type.get(event_type, 0) + 1
            
        except queue.Full:
            self.logger.warning("Event queue full, dropping event")
        except Exception as e:
            self.logger.error(f"Error collecting event: {e}")
    
    def _normalize_event(self, event: dict) -> dict:
        """
        Normalize event into standardized EDR format
        
        Standardized fields:
        - event_id: Unique event identifier
        - event_type: Type of event (process, network, file, registry, etc.)
        - timestamp: ISO8601 timestamp
        - agent_id: Agent UUID
        - hostname: Endpoint hostname
        - os_info: Operating system context
        - source: Event source (sysmon, osquery, etc.)
        - severity: Event severity (info, low, medium, high, critical)
        - data: Event-specific data
        """
        import uuid
        
        normalized = {
            "event_id": str(uuid.uuid4()),
            "timestamp": event.get('timestamp', datetime.utcnow().isoformat() + 'Z'),
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "os_info": self.os_info,
            "source": event.get('source', 'unknown'),
            "event_type": event.get('event_type', 'unknown'),
            "severity": event.get('severity', 'info'),
            "data": event.get('data', {}),
            "tags": event.get('tags', []),
            "mitre_attack": event.get('mitre_attack', [])
        }
        
        # Event-specific normalization
        event_type = normalized['event_type']
        
        if event_type == 'process_create':
            normalized['data'] = self._normalize_process_event(event.get('data', {}))
        elif event_type == 'network_connection':
            normalized['data'] = self._normalize_network_event(event.get('data', {}))
        elif event_type == 'file_create':
            normalized['data'] = self._normalize_file_event(event.get('data', {}))
        elif event_type == 'registry_event':
            normalized['data'] = self._normalize_registry_event(event.get('data', {}))
        
        return normalized
    
    def _normalize_process_event(self, data: dict) -> dict:
        """Normalize process creation event"""
        return {
            "process_id": data.get('process_id'),
            "process_guid": data.get('process_guid'),
            "process_name": data.get('process_name'),
            "process_path": data.get('process_path'),
            "command_line": data.get('command_line'),
            "parent_process_id": data.get('parent_process_id'),
            "parent_process_guid": data.get('parent_process_guid'),
            "parent_process_name": data.get('parent_process_name'),
            "parent_command_line": data.get('parent_command_line'),
            "user": data.get('user'),
            "integrity_level": data.get('integrity_level'),
            "current_directory": data.get('current_directory'),
            "hashes": data.get('hashes', {}),  # MD5, SHA256, IMPHASH
            "logon_id": data.get('logon_id')
        }
    
    def _normalize_network_event(self, data: dict) -> dict:
        """Normalize network connection event"""
        return {
            "process_id": data.get('process_id'),
            "process_name": data.get('process_name'),
            "protocol": data.get('protocol'),
            "source_ip": data.get('source_ip'),
            "source_port": data.get('source_port'),
            "destination_ip": data.get('destination_ip'),
            "destination_port": data.get('destination_port'),
            "destination_hostname": data.get('destination_hostname'),
            "initiated": data.get('initiated', True),
            "user": data.get('user')
        }
    
    def _normalize_file_event(self, data: dict) -> dict:
        """Normalize file operation event"""
        return {
            "process_id": data.get('process_id'),
            "process_name": data.get('process_name'),
            "file_path": data.get('file_path'),
            "file_name": data.get('file_name'),
            "operation": data.get('operation'),  # create, modify, delete
            "user": data.get('user'),
            "hashes": data.get('hashes', {})
        }
    
    def _normalize_registry_event(self, data: dict) -> dict:
        """Normalize registry modification event"""
        return {
            "process_id": data.get('process_id'),
            "process_name": data.get('process_name'),
            "event_type": data.get('event_type'),  # SetValue, CreateKey, DeleteKey
            "target_object": data.get('target_object'),  # Full registry path
            "details": data.get('details'),
            "user": data.get('user')
        }
    
    def start(self):
        """Start processing collected events"""
        self.logger.info("Starting telemetry collector...")
        
        batch = []
        batch_size = self.config.get('batch_size', 100)
        flush_interval = self.config.get('flush_interval', 10)
        last_flush = time.time()
        
        while not self.shutdown_event.is_set():
            try:
                # Get event with timeout
                try:
                    event = self.event_queue.get(timeout=1)
                    batch.append(event)
                except queue.Empty:
                    pass
                
                # Flush batch if full or time elapsed
                should_flush = (
                    len(batch) >= batch_size or
                    (batch and time.time() - last_flush >= flush_interval)
                )
                
                if should_flush:
                    self._flush_batch(batch)
                    batch = []
                    last_flush = time.time()
                
            except Exception as e:
                self.logger.error(f"Error in collector loop: {e}", exc_info=True)
        
        # Final flush on shutdown
        if batch:
            self._flush_batch(batch)
        
        self.logger.info("Telemetry collector stopped")
    
    def _flush_batch(self, batch: List[dict]):
        """Send batch of events to backend"""
        if not batch:
            return
        
        try:
            self.transport.send_events(batch)
            self.logger.debug(f"Flushed {len(batch)} events")
        except Exception as e:
            self.logger.error(f"Failed to flush events: {e}")
            # In production, implement offline buffering here
    
    def stop(self):
        """Stop the collector"""
        self.logger.info("Stopping telemetry collector...")
        self.shutdown_event.set()
    
    def get_metrics(self) -> dict:
        """Get collector metrics"""
        with self.lock:
            return {
                "total_events": self.total_events,
                "events_by_type": self.events_by_type.copy(),
                "queue_size": self.event_queue.qsize()
            }
