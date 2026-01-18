"""
Agents API Endpoints
Handles agent registration and management
"""

from fastapi import APIRouter, Depends, HTTPException, status, Header
from typing import List, Optional
from pydantic import BaseModel
from datetime import datetime
from enum import Enum
import logging

logger = logging.getLogger("AgentsAPI")

router = APIRouter()


class AgentStatus(str, Enum):
    """Agent status"""
    ONLINE = "online"
    OFFLINE = "offline"
    ISOLATED = "isolated"
    ERROR = "error"


class Agent(BaseModel):
    """Agent model"""
    agent_id: str
    hostname: str
    status: AgentStatus
    version: str
    tags: List[str] = []
    os_info: dict
    last_seen: str
    metrics: dict = {}


class Heartbeat(BaseModel):
    """Agent heartbeat"""
    agent_id: str
    hostname: str
    status: str
    timestamp: float
    version: str
    tags: List[str]
    metrics: dict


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


@router.post("/heartbeat", status_code=status.HTTP_200_OK)
async def agent_heartbeat(
    heartbeat: Heartbeat,
    api_key: str = Depends(verify_api_key)
):
    """
    Receive agent heartbeat
    
    - **agent_id**: Agent identifier
    - **hostname**: Endpoint hostname
    - **status**: Current agent status
    - **timestamp**: Heartbeat timestamp
    - **version**: Agent version
    - **tags**: Agent tags
    - **metrics**: Performance metrics
    """
    try:
        logger.debug(f"Heartbeat from {heartbeat.hostname} ({heartbeat.agent_id})")
        
        # In production, update agent status in database
        
        return {
            "status": "acknowledged",
            "timestamp": datetime.utcnow().isoformat()
        }
    
    except Exception as e:
        logger.error(f"Error processing heartbeat: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to process heartbeat"
        )


@router.get("/agents")
async def list_agents(
    status: Optional[AgentStatus] = None,
    limit: int = 100,
    offset: int = 0,
    api_key: str = Depends(verify_api_key)
):
    """
    List all registered agents
    
    - **status**: Filter by status
    - **limit**: Maximum results
    - **offset**: Pagination offset
    """
    try:
        # In production, query from database
        
        return {
            "total": 0,
            "agents": []
        }
    
    except Exception as e:
        logger.error(f"Error listing agents: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list agents"
        )


@router.get("/agents/{agent_id}")
async def get_agent(
    agent_id: str,
    api_key: str = Depends(verify_api_key)
):
    """Get agent details"""
    try:
        # In production, fetch from database
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found"
        )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching agent: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch agent"
        )


@router.get("/agents/{agent_id}/status")
async def get_agent_status(
    agent_id: str,
    api_key: str = Depends(verify_api_key)
):
    """Get agent status and metrics"""
    try:
        # In production, fetch from database
        
        return {
            "agent_id": agent_id,
            "status": AgentStatus.ONLINE,
            "last_seen": datetime.utcnow().isoformat(),
            "metrics": {}
        }
    
    except Exception as e:
        logger.error(f"Error fetching agent status: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch agent status"
        )


@router.get("/agents/stats/summary")
async def get_agent_stats(
    api_key: str = Depends(verify_api_key)
):
    """Get agent statistics summary"""
    try:
        # In production, aggregate from database
        
        return {
            "total_agents": 0,
            "by_status": {
                "online": 0,
                "offline": 0,
                "isolated": 0,
                "error": 0
            },
            "by_os": {},
            "by_version": {}
        }
    
    except Exception as e:
        logger.error(f"Error fetching agent stats: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to fetch agent statistics"
        )
