"""
EDR Backend Server
FastAPI-based backend for EDR system
"""

import sys
from pathlib import Path
import logging
import yaml
from contextlib import asynccontextmanager

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
import uvicorn

from api import events, alerts, response, agents
from storage.elasticsearch import ElasticsearchManager
from detection.engine import DetectionEngine


# Load configuration
def load_config(config_path: str = "config/server_config.yaml") -> dict:
    """Load server configuration"""
    try:
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        logging.error(f"Configuration file not found: {config_path}")
        sys.exit(1)
    except yaml.YAMLError as e:
        logging.error(f"Invalid configuration file: {e}")
        sys.exit(1)


# Global configuration
config = load_config()


# Setup logging
def setup_logging():
    """Configure logging"""
    log_config = config.get('logging', {})
    log_file = log_config.get('file', 'logs/server.log')
    
    # Create logs directory
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    
    logging.basicConfig(
        level=getattr(logging, log_config.get('level', 'INFO')),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    )


setup_logging()
logger = logging.getLogger("EDRServer")


# Global instances
es_manager = None
detection_engine = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup and shutdown"""
    global es_manager, detection_engine
    
    logger.info("="*60)
    logger.info("EDR Backend Server Starting...")
    logger.info("="*60)
    
    # Initialize Elasticsearch
    try:
        es_config = config['elasticsearch']
        es_manager = ElasticsearchManager(es_config)
        await es_manager.initialize()
        logger.info("✓ Elasticsearch initialized")
    except Exception as e:
        logger.critical(f"Failed to initialize Elasticsearch: {e}")
        raise
    
    # Initialize detection engine
    try:
        detection_config = config['detection']
        detection_engine = DetectionEngine(detection_config, es_manager)
        await detection_engine.start()
        logger.info("✓ Detection engine initialized")
    except Exception as e:
        logger.error(f"Failed to initialize detection engine: {e}")
    
    logger.info("="*60)
    logger.info("EDR Backend Server READY")
    logger.info(f"Listening on {config['server']['host']}:{config['server']['port']}")
    logger.info("="*60)
    
    yield
    
    # Shutdown
    logger.info("Shutting down EDR Backend Server...")
    
    if detection_engine:
        await detection_engine.stop()
    
    if es_manager:
        await es_manager.close()
    
    logger.info("EDR Backend Server stopped")


# Create FastAPI app
app = FastAPI(
    title="EDR Backend API",
    description="Enterprise Endpoint Detection & Response System",
    version="1.0.0",
    lifespan=lifespan
)


# Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(GZipMiddleware, minimum_size=1000)


# Include API routers
app.include_router(events.router, prefix="/api/v1", tags=["Events"])
app.include_router(alerts.router, prefix="/api/v1", tags=["Alerts"])
app.include_router(response.router, prefix="/api/v1", tags=["Response"])
app.include_router(agents.router, prefix="/api/v1", tags=["Agents"])


# Health check endpoint
@app.get("/api/v1/health", tags=["System"])
async def health_check():
    """Health check endpoint"""
    es_status = await es_manager.health_check() if es_manager else False
    
    return {
        "status": "healthy" if es_status else "degraded",
        "elasticsearch": "connected" if es_status else "disconnected",
        "detection_engine": "running" if detection_engine else "stopped",
        "version": "1.0.0"
    }


# Metrics endpoint
@app.get("/api/v1/metrics", tags=["System"])
async def get_metrics():
    """Get system metrics"""
    es_metrics = await es_manager.get_metrics() if es_manager else {}
    detection_metrics = detection_engine.get_metrics() if detection_engine else {}
    
    return {
        "elasticsearch": es_metrics,
        "detection": detection_metrics
    }


# Root endpoint
@app.get("/", tags=["System"])
async def root():
    """Root endpoint"""
    return {
        "name": "EDR Backend API",
        "version": "1.0.0",
        "status": "operational",
        "docs": "/docs"
    }


# Dependency to get ES manager
def get_es_manager() -> ElasticsearchManager:
    """Dependency to get Elasticsearch manager"""
    if not es_manager:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Elasticsearch not available"
        )
    return es_manager


# Dependency to get detection engine
def get_detection_engine() -> DetectionEngine:
    """Dependency to get detection engine"""
    if not detection_engine:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection engine not available"
        )
    return detection_engine


def main():
    """Main entry point"""
    server_config = config['server']
    
    # SSL configuration
    ssl_config = {}
    if server_config.get('ssl_enabled', False):
        ssl_config = {
            'ssl_keyfile': server_config.get('ssl_key'),
            'ssl_certfile': server_config.get('ssl_cert')
        }
    
    # Run server
    uvicorn.run(
        "server:app",
        host=server_config.get('host', '0.0.0.0'),
        port=server_config.get('port', 8443),
        workers=server_config.get('workers', 4),
        log_level=server_config.get('log_level', 'info'),
        reload=server_config.get('reload', False),
        **ssl_config
    )


if __name__ == "__main__":
    main()
