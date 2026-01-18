"""
Sysmon Integration Module
Collects events from Sysmon Event Log
"""

import logging
import time
import xml.etree.ElementTree as ET
from threading import Event
from datetime import datetime
import win32evtlog
import win32con


class SysmonIntegration:
    """
    Integration with Microsoft Sysmon for advanced telemetry collection
    Monitors Sysmon event log and forwards to telemetry collector
    """
    
    # Sysmon Event ID mapping
    EVENT_ID_MAP = {
        1: "process_create",
        2: "file_creation_time_changed",
        3: "network_connection",
        4: "sysmon_service_state_changed",
        5: "process_terminated",
        6: "driver_loaded",
        7: "image_loaded",
        8: "create_remote_thread",
        9: "raw_access_read",
        10: "process_access",
        11: "file_create",
        12: "registry_event_object_create_delete",
        13: "registry_event_value_set",
        14: "registry_event_key_rename",
        15: "file_create_stream_hash",
        16: "sysmon_config_state_changed",
        17: "pipe_created",
        18: "pipe_connected",
        19: "wmi_event_filter",
        20: "wmi_event_consumer",
        21: "wmi_event_consumer_filter",
        22: "dns_query",
        23: "file_delete",
        24: "clipboard_capture",
        25: "process_tampering",
        26: "file_delete_detected"
    }
    
    def __init__(self, config: dict, collector):
        self.config = config
        self.collector = collector
        self.logger = logging.getLogger("SysmonIntegration")
        self.shutdown_event = Event()
        
        self.event_log_name = config.get('event_log_name', 'Microsoft-Windows-Sysmon/Operational')
        self.event_types = config.get('event_types', [1, 3, 5, 7, 8, 10, 11, 12, 13, 15, 22])
        self.batch_size = config.get('batch_size', 100)
        self.poll_interval = config.get('poll_interval', 5)
        
        # Track last read position
        self.last_record_number = 0
        
        self.logger.info(f"Sysmon integration initialized for log: {self.event_log_name}")
    
    def start(self):
        """Start monitoring Sysmon events"""
        self.logger.info("Starting Sysmon event monitoring...")
        
        try:
            # Open event log
            hand = win32evtlog.OpenEventLog(None, self.event_log_name)
            flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            
            while not self.shutdown_event.is_set():
                try:
                    # Read events
                    events = win32evtlog.ReadEventLog(hand, flags, 0)
                    
                    if events:
                        self._process_events(events)
                    
                    # Wait before next poll
                    time.sleep(self.poll_interval)
                    
                except Exception as e:
                    self.logger.error(f"Error reading Sysmon events: {e}")
                    time.sleep(self.poll_interval)
            
            win32evtlog.CloseEventLog(hand)
            
        except Exception as e:
            self.logger.critical(f"Failed to start Sysmon monitoring: {e}", exc_info=True)
        
        self.logger.info("Sysmon monitoring stopped")
    
    def _process_events(self, events):
        """Process batch of Sysmon events"""
        for event in events:
            try:
                event_id = event.EventID & 0xFFFF  # Mask to get actual event ID
                
                # Filter by configured event types
                if event_id not in self.event_types:
                    continue
                
                # Parse and normalize event
                normalized = self._parse_sysmon_event(event, event_id)
                
                if normalized:
                    self.collector.collect_event(normalized)
                
            except Exception as e:
                self.logger.error(f"Error processing Sysmon event: {e}")
    
    def _parse_sysmon_event(self, event, event_id: int) -> dict:
        """Parse Sysmon event into normalized format"""
        try:
            # Get event type name
            event_type = self.EVENT_ID_MAP.get(event_id, 'unknown')
            
            # Parse XML data
            event_data = {}
            if event.StringInserts:
                # Sysmon events have structured XML in StringInserts
                for insert in event.StringInserts:
                    if insert:
                        event_data.update(self._parse_event_xml(insert))
            
            # Build normalized event based on type
            if event_id == 1:  # Process Create
                return self._build_process_create_event(event, event_data)
            elif event_id == 3:  # Network Connection
                return self._build_network_event(event, event_data)
            elif event_id == 11:  # File Create
                return self._build_file_event(event, event_data)
            elif event_id in [12, 13, 14]:  # Registry Events
                return self._build_registry_event(event, event_data)
            elif event_id == 22:  # DNS Query
                return self._build_dns_event(event, event_data)
            else:
                # Generic event
                return {
                    'source': 'sysmon',
                    'event_type': event_type,
                    'timestamp': self._convert_timestamp(event.TimeGenerated),
                    'severity': 'info',
                    'data': event_data
                }
        
        except Exception as e:
            self.logger.error(f"Error parsing Sysmon event {event_id}: {e}")
            return None
    
    def _parse_event_xml(self, xml_string: str) -> dict:
        """Parse Sysmon XML event data"""
        try:
            # Sysmon doesn't use full XML in StringInserts, just key=value pairs
            # This is a simplified parser
            data = {}
            lines = xml_string.split('\n')
            for line in lines:
                if ':' in line:
                    key, value = line.split(':', 1)
                    data[key.strip()] = value.strip()
            return data
        except Exception:
            return {}
    
    def _build_process_create_event(self, event, data: dict) -> dict:
        """Build process creation event"""
        return {
            'source': 'sysmon',
            'event_type': 'process_create',
            'timestamp': self._convert_timestamp(event.TimeGenerated),
            'severity': 'info',
            'data': {
                'process_guid': data.get('ProcessGuid', ''),
                'process_id': data.get('ProcessId', ''),
                'process_name': data.get('Image', '').split('\\')[-1],
                'process_path': data.get('Image', ''),
                'command_line': data.get('CommandLine', ''),
                'parent_process_guid': data.get('ParentProcessGuid', ''),
                'parent_process_id': data.get('ParentProcessId', ''),
                'parent_process_name': data.get('ParentImage', '').split('\\')[-1],
                'parent_command_line': data.get('ParentCommandLine', ''),
                'user': data.get('User', ''),
                'integrity_level': data.get('IntegrityLevel', ''),
                'current_directory': data.get('CurrentDirectory', ''),
                'hashes': self._parse_hashes(data.get('Hashes', '')),
                'logon_id': data.get('LogonId', '')
            },
            'tags': ['process_execution']
        }
    
    def _build_network_event(self, event, data: dict) -> dict:
        """Build network connection event"""
        return {
            'source': 'sysmon',
            'event_type': 'network_connection',
            'timestamp': self._convert_timestamp(event.TimeGenerated),
            'severity': 'info',
            'data': {
                'process_id': data.get('ProcessId', ''),
                'process_name': data.get('Image', '').split('\\')[-1],
                'protocol': data.get('Protocol', ''),
                'source_ip': data.get('SourceIp', ''),
                'source_port': data.get('SourcePort', ''),
                'destination_ip': data.get('DestinationIp', ''),
                'destination_port': data.get('DestinationPort', ''),
                'destination_hostname': data.get('DestinationHostname', ''),
                'initiated': data.get('Initiated', 'true') == 'true',
                'user': data.get('User', '')
            },
            'tags': ['network_activity']
        }
    
    def _build_file_event(self, event, data: dict) -> dict:
        """Build file operation event"""
        return {
            'source': 'sysmon',
            'event_type': 'file_create',
            'timestamp': self._convert_timestamp(event.TimeGenerated),
            'severity': 'info',
            'data': {
                'process_id': data.get('ProcessId', ''),
                'process_name': data.get('Image', '').split('\\')[-1],
                'file_path': data.get('TargetFilename', ''),
                'file_name': data.get('TargetFilename', '').split('\\')[-1],
                'operation': 'create',
                'user': data.get('User', '')
            },
            'tags': ['file_activity']
        }
    
    def _build_registry_event(self, event, data: dict) -> dict:
        """Build registry modification event"""
        return {
            'source': 'sysmon',
            'event_type': 'registry_event',
            'timestamp': self._convert_timestamp(event.TimeGenerated),
            'severity': 'info',
            'data': {
                'process_id': data.get('ProcessId', ''),
                'process_name': data.get('Image', '').split('\\')[-1],
                'event_type': data.get('EventType', ''),
                'target_object': data.get('TargetObject', ''),
                'details': data.get('Details', ''),
                'user': data.get('User', '')
            },
            'tags': ['registry_modification']
        }
    
    def _build_dns_event(self, event, data: dict) -> dict:
        """Build DNS query event"""
        return {
            'source': 'sysmon',
            'event_type': 'dns_query',
            'timestamp': self._convert_timestamp(event.TimeGenerated),
            'severity': 'info',
            'data': {
                'process_id': data.get('ProcessId', ''),
                'process_name': data.get('Image', '').split('\\')[-1],
                'query_name': data.get('QueryName', ''),
                'query_results': data.get('QueryResults', ''),
                'query_status': data.get('QueryStatus', '')
            },
            'tags': ['dns_query']
        }
    
    def _parse_hashes(self, hash_string: str) -> dict:
        """Parse Sysmon hash string (e.g., 'MD5=ABC,SHA256=XYZ')"""
        hashes = {}
        if hash_string:
            for part in hash_string.split(','):
                if '=' in part:
                    algo, value = part.split('=', 1)
                    hashes[algo.strip().lower()] = value.strip()
        return hashes
    
    def _convert_timestamp(self, time_generated) -> str:
        """Convert Windows time to ISO8601"""
        try:
            # Convert to datetime and then to ISO format
            dt = datetime(
                time_generated.year,
                time_generated.month,
                time_generated.day,
                time_generated.hour,
                time_generated.minute,
                time_generated.second
            )
            return dt.isoformat() + 'Z'
        except Exception:
            return datetime.utcnow().isoformat() + 'Z'
    
    def stop(self):
        """Stop Sysmon monitoring"""
        self.logger.info("Stopping Sysmon integration...")
        self.shutdown_event.set()
