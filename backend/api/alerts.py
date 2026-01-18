"""
Alerts API Endpoints
Handles alert management and investigation
"""

from fastapi import APIRouter, Depends, HTTPException, status, Header
from typing import List, Optional
from pydantic import BaseModel, Field
from datetime import datetime
from enum import Enum
import logging

logger = logging.getLogger("AlertsAPI")

router = APIRouter()


class AlertSeverity(str, Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    """Alert status"""
    NEW = "new"
    INVESTIGATING = "investigating"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


class Alert(BaseModel):
    """Alert model"""
    alert_id: str
    timestamp: str
    agent_id: str
    hostname: str
    rule_id: str
    rule_name: str
    description: str
    severity: AlertSeverity
    confidence: int = Field(ge=0, le=100)
    mitre_attack: List[str] = []
    category: str
    triggering_event: dict
    recommended_actions: List[str] = []
    false_positive_notes: str = ""


class AlertUpdate(BaseModel):
    """Alert update model"""
    status: Optional[AlertStatus] = None
    analyst_notes: Optional[str] = None
    assigned_to: Optional[str] = None


class AlertQuery(BaseModel):
    """Alert query parameters"""
    severity: Optional[AlertSeverity] = None
    status: Optional[AlertStatus] = None
    hostname: Optional[str] = None
    rule_name: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    limit: int = Field(default=100, le=1000)
    offset: int = 0


def verify_api_key(authorization: str = Header(...)):
    """Verify API key"""
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header"
        )
    
    api_key = authorization.replace("Bearer ", "")
    
    if not api_key or len(api_key) < 10:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )
    
    return api_key


@router.post("/alerts", status_code=status.HTTP_201_CREATED)
async def create_alert(
    alert: Alert,
    api_key: str = Depends(verify_api_key)
):
    """
    Create new alert from agent detection
    
    - **alert**: Alert data
    """
    try:
        logger.info(f"Alert created: {alert.rule_name} on {alert.hostname} (Severity: {alert.severity})")
        
        # In production, store in Elasticsearch and notify SOC
        
        return {
            "status": "created",
            "alert_id": alert.alert_id,
            "timestamp": datetime.utcnow().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error creating alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create alert"
        )


@router.post("/alerts/query")
async def query_alerts(
    query: AlertQuery,
    api_key: str = Depends(verify_api_key)
):
    """
    Query alerts
    
    - **severity**: Filter by severity
    - **status**: Filter by status
    - **hostname**: Filter by hostname
    - **rule_name**: Filter by rule name
    - **start_time**: Start time (ISO format)
    - **end_time**: End time (ISO format)
    - **limit**: Maximum results
    - **offset**: Pagination offset
    """
    try:
        # In production, query Elasticsearch
        
        return {
            "total": 0,
            "alerts": [],
            "query": query.dict()
        }
    
    except Exception as e:
        logger.error(f"Error querying alerts: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to query alerts"
        )


@router.get("/alerts/{alert_id}")
async def get_alert(
    alert_id: str,
    api_key: str = Depends(verify_api_key)
):
    """Get specific alert by ID"""
    try:
        # In production, fetch from Elasticsearch
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch alert"
        )


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    update: AlertUpdate,
    api_key: str = Depends(verify_api_key)
):
    """
    Update alert status and notes
    
    - **alert_id**: Alert identifier
    - **status**: New status
    - **analyst_notes**: Analyst investigation notes
    - **assigned_to**: Analyst assignment
    """
    try:
        logger.info(f"Alert {alert_id} updated: {update.dict(exclude_none=True)}")
        
        # In production, update in Elasticsearch
        
        return {
            "status": "updated",
            "alert_id": alert_id,
            "timestamp": datetime.utcnow().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error updating alert: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update alert"
        )


@router.get("/alerts/stats/summary")
async def get_alert_stats(
    api_key: str = Depends(verify_api_key)
):
    """Get alert statistics summary"""
    try:
        # In production, aggregate from Elasticsearch
        
        return {
            "total_alerts": 0,
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "by_status": {
                "new": 0,
                "investigating": 0,
                "confirmed": 0,
                "false_positive": 0,
                "resolved": 0
            },
            "top_rules": [],
            "top_hosts": []
        }
    
    except Exception as e:
        logger.error(f"Error fetching alert stats: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch alert statistics"
        )
