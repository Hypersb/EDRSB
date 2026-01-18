"""
EDR Agent - Main Entry Point
Enterprise-grade endpoint detection and response agent for Windows
"""

import sys
import os
import time
import signal
import logging
from pathlib import Path
from threading import Thread, Event
import yaml

# Add current directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from core.collector import TelemetryCollector
from core.detector import LocalDetectionEngine
from core.responder import ResponseModule
from core.transport import SecureTransport
from integrations.sysmon import SysmonIntegration
from integrations.osquery import OSQueryIntegration


class EDRAgent:
    """Main EDR Agent orchestrator"""
    
    def __init__(self, config_path: str = "config/agent_config.yaml"):
        self.config = self._load_config(config_path)
        self.shutdown_event = Event()
        self.threads = []
        
        # Initialize logging
        self._setup_logging()
        self.logger = logging.getLogger("EDRAgent")
        
        self.logger.info("="*60)
        self.logger.info("EDR Agent Starting...")
        self.logger.info(f"Agent ID: {self.config['agent']['id']}")
        self.logger.info(f"Hostname: {self.config['agent']['hostname']}")
        self.logger.info("="*60)
        
        # Initialize components
        try:
            self._initialize_components()
        except Exception as e:
            self.logger.critical(f"Failed to initialize components: {e}", exc_info=True)
            raise
    
    def _load_config(self, config_path: str) -> dict:
        """Load agent configuration"""
        try:
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
            
            # Auto-detect hostname if not set
            if not config['agent']['hostname']:
                import platform
                config['agent']['hostname'] = platform.node()
            
            # Generate agent ID if not set
            if not config['agent']['id']:
                import uuid
                config['agent']['id'] = str(uuid.uuid4())
                # Save back to config
                self._save_config(config_path, config)
            
            return config
        except FileNotFoundError:
            print(f"ERROR: Configuration file not found: {config_path}")
            sys.exit(1)
        except yaml.YAMLError as e:
            print(f"ERROR: Invalid configuration file: {e}")
            sys.exit(1)
    
    def _save_config(self, config_path: str, config: dict):
        """Save updated configuration"""
        try:
            with open(config_path, 'w') as f:
                yaml.dump(config, f, default_flow_style=False)
        except Exception as e:
            print(f"WARNING: Could not save config: {e}")
    
    def _setup_logging(self):
        """Configure logging system"""
        log_config = self.config['logging']
        log_path = Path(log_config['file_path'])
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Create formatters
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # File handler with rotation
        from logging.handlers import RotatingFileHandler
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=log_config['max_size_mb'] * 1024 * 1024,
            backupCount=log_config['backup_count']
        )
        file_handler.setFormatter(formatter)
        
        # Console handler (optional)
        handlers = [file_handler]
        if log_config.get('console_output', False):
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(formatter)
            handlers.append(console_handler)
        
        # Configure root logger
        logging.basicConfig(
            level=getattr(logging, log_config['level']),
            handlers=handlers
        )
    
    def _initialize_components(self):
        """Initialize all agent components"""
        self.logger.info("Initializing components...")
        
        # Secure transport for communication with backend
        self.transport = SecureTransport(
            server_url=self.config['server']['url'],
            api_key=self.config['server']['api_key'],
            agent_id=self.config['agent']['id'],
            verify_tls=self.config['server']['verify_tls'],
            cert_path=self.config['server'].get('cert_path'),
            config=self.config['server']
        )
        self.logger.info("✓ Secure transport initialized")
        
        # Telemetry collector
        self.collector = TelemetryCollector(
            config=self.config['collection'],
            agent_id=self.config['agent']['id'],
            hostname=self.config['agent']['hostname'],
            transport=self.transport
        )
        self.logger.info("✓ Telemetry collector initialized")
        
        # Integrations
        if self.config['collection']['sysmon']['enabled']:
            self.sysmon = SysmonIntegration(
                config=self.config['collection']['sysmon'],
                collector=self.collector
            )
            self.logger.info("✓ Sysmon integration initialized")
        else:
            self.sysmon = None
            
        if self.config['collection']['osquery']['enabled']:
            self.osquery = OSQueryIntegration(
                config=self.config['collection']['osquery'],
                collector=self.collector
            )
            self.logger.info("✓ OSQuery integration initialized")
        else:
            self.osquery = None
        
        # Local detection engine
        if self.config['detection']['enabled']:
            self.detector = LocalDetectionEngine(
                config=self.config['detection'],
                collector=self.collector,
                transport=self.transport
            )
            self.logger.info("✓ Local detection engine initialized")
        else:
            self.detector = None
        
        # Response module
        if self.config['response']['enabled']:
            self.responder = ResponseModule(
                config=self.config['response'],
                transport=self.transport,
                agent_id=self.config['agent']['id']
            )
            self.logger.info("✓ Response module initialized")
        else:
            self.responder = None
        
        self.logger.info("All components initialized successfully")
    
    def _heartbeat_loop(self):
        """Send periodic heartbeat to server"""
        interval = self.config['agent']['heartbeat_interval']
        
        while not self.shutdown_event.is_set():
            try:
                status = {
                    "agent_id": self.config['agent']['id'],
                    "hostname": self.config['agent']['hostname'],
                    "status": "online",
                    "timestamp": time.time(),
                    "version": "1.0.0",
                    "tags": self.config['agent']['tags'],
                    "metrics": self._get_agent_metrics()
                }
                
                self.transport.send_heartbeat(status)
                self.logger.debug("Heartbeat sent")
                
            except Exception as e:
                self.logger.error(f"Heartbeat failed: {e}")
            
            # Wait for interval or shutdown
            self.shutdown_event.wait(interval)
    
    def _get_agent_metrics(self) -> dict:
        """Collect agent performance metrics"""
        import psutil
        process = psutil.Process()
        
        return {
            "cpu_percent": process.cpu_percent(interval=0.1),
            "memory_mb": process.memory_info().rss / 1024 / 1024,
            "threads": process.num_threads(),
            "events_collected": getattr(self.collector, 'total_events', 0),
            "events_sent": getattr(self.transport, 'total_sent', 0),
            "alerts_generated": getattr(self.detector, 'total_alerts', 0) if self.detector else 0
        }
    
    def start(self):
        """Start all agent components"""
        self.logger.info("Starting EDR Agent...")
        
        try:
            # Start heartbeat
            heartbeat_thread = Thread(target=self._heartbeat_loop, name="Heartbeat", daemon=True)
            heartbeat_thread.start()
            self.threads.append(heartbeat_thread)
            self.logger.info("✓ Heartbeat started")
            
            # Start telemetry collector
            collector_thread = Thread(target=self.collector.start, name="Collector", daemon=True)
            collector_thread.start()
            self.threads.append(collector_thread)
            self.logger.info("✓ Telemetry collector started")
            
            # Start Sysmon integration
            if self.sysmon:
                sysmon_thread = Thread(target=self.sysmon.start, name="Sysmon", daemon=True)
                sysmon_thread.start()
                self.threads.append(sysmon_thread)
                self.logger.info("✓ Sysmon integration started")
            
            # Start OSQuery integration
            if self.osquery:
                osquery_thread = Thread(target=self.osquery.start, name="OSQuery", daemon=True)
                osquery_thread.start()
                self.threads.append(osquery_thread)
                self.logger.info("✓ OSQuery integration started")
            
            # Start local detection engine
            if self.detector:
                detector_thread = Thread(target=self.detector.start, name="Detector", daemon=True)
                detector_thread.start()
                self.threads.append(detector_thread)
                self.logger.info("✓ Detection engine started")
            
            # Start response module
            if self.responder:
                responder_thread = Thread(target=self.responder.start, name="Responder", daemon=True)
                responder_thread.start()
                self.threads.append(responder_thread)
                self.logger.info("✓ Response module started")
            
            self.logger.info("="*60)
            self.logger.info("EDR Agent is now RUNNING")
            self.logger.info("="*60)
            
            # Main loop - keep alive and monitor health
            while not self.shutdown_event.is_set():
                self._health_check()
                self.shutdown_event.wait(60)  # Check every minute
                
        except KeyboardInterrupt:
            self.logger.info("Shutdown requested by user")
            self.stop()
        except Exception as e:
            self.logger.critical(f"Fatal error in agent: {e}", exc_info=True)
            self.stop()
            sys.exit(1)
    
    def _health_check(self):
        """Monitor agent and component health"""
        try:
            metrics = self._get_agent_metrics()
            
            # Check CPU usage
            if metrics['cpu_percent'] > self.config['performance']['max_cpu_percent']:
                self.logger.warning(f"High CPU usage: {metrics['cpu_percent']:.2f}%")
            
            # Check memory usage
            if metrics['memory_mb'] > self.config['performance']['max_memory_mb']:
                self.logger.warning(f"High memory usage: {metrics['memory_mb']:.2f} MB")
            
            # Check thread health
            dead_threads = [t for t in self.threads if not t.is_alive()]
            if dead_threads:
                self.logger.error(f"Dead threads detected: {[t.name for t in dead_threads]}")
                # In production, could implement auto-restart logic here
            
        except Exception as e:
            self.logger.error(f"Health check failed: {e}")
    
    def stop(self):
        """Gracefully stop all agent components"""
        self.logger.info("Stopping EDR Agent...")
        
        self.shutdown_event.set()
        
        # Stop components
        if self.responder:
            self.responder.stop()
        if self.detector:
            self.detector.stop()
        if self.osquery:
            self.osquery.stop()
        if self.sysmon:
            self.sysmon.stop()
        if self.collector:
            self.collector.stop()
        
        # Wait for threads to finish
        for thread in self.threads:
            if thread.is_alive():
                thread.join(timeout=5)
        
        self.logger.info("EDR Agent stopped")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description="EDR Agent for Windows Endpoints")
    parser.add_argument('--config', default='config/agent_config.yaml',
                       help='Path to configuration file')
    parser.add_argument('--version', action='version', version='EDR Agent 1.0.0')
    
    args = parser.parse_args()
    
    # Check if running as administrator
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("WARNING: Agent is not running as Administrator. Some features may not work.")
    except Exception:
        pass
    
    # Create and start agent
    try:
        agent = EDRAgent(config_path=args.config)
        
        # Setup signal handlers
        def signal_handler(signum, frame):
            agent.logger.info(f"Received signal {signum}")
            agent.stop()
            sys.exit(0)
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Start agent
        agent.start()
        
    except Exception as e:
        print(f"FATAL: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
