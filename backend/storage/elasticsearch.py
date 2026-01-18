"""
Elasticsearch Storage Manager
Handles all interactions with Elasticsearch
"""

import logging
from typing import Dict, List, Any, Optional
from elasticsearch import AsyncElasticsearch
from datetime import datetime


class ElasticsearchManager:
    """
    Manages Elasticsearch connection and operations
    """
    
    def __init__(self, config: dict):
        self.config = config
        self.logger = logging.getLogger("ElasticsearchManager")
        self.client = None
        
        # Index names
        self.events_index = config['indices']['events']
        self.alerts_index = config['indices']['alerts']
        self.agents_index = config['indices']['agents']
        self.commands_index = config['indices']['commands']
    
    async def initialize(self):
        """Initialize Elasticsearch connection"""
        try:
            # Create client
            self.client = AsyncElasticsearch(
                hosts=self.config['hosts'],
                basic_auth=(self.config['username'], self.config['password']),
                verify_certs=self.config.get('verify_certs', True),
                ca_certs=self.config.get('ca_certs')
            )
            
            # Test connection
            if not await self.client.ping():
                raise ConnectionError("Failed to connect to Elasticsearch")
            
            # Create indices if they don't exist
            await self._create_indices()
            
            self.logger.info("Elasticsearch connection established")
        
        except Exception as e:
            self.logger.error(f"Failed to initialize Elasticsearch: {e}")
            raise
    
    async def _create_indices(self):
        """Create indices with mappings"""
        try:
            # Events index
            if not await self.client.indices.exists(index=self.events_index):
                await self.client.indices.create(
                    index=self.events_index,
                    body={
                        "mappings": {
                            "properties": {
                                "event_id": {"type": "keyword"},
                                "timestamp": {"type": "date"},
                                "agent_id": {"type": "keyword"},
                                "hostname": {"type": "keyword"},
                                "source": {"type": "keyword"},
                                "event_type": {"type": "keyword"},
                                "severity": {"type": "keyword"},
                                "data": {"type": "object", "enabled": False},
                                "tags": {"type": "keyword"},
                                "mitre_attack": {"type": "keyword"}
                            }
                        },
                        "settings": {
                            "number_of_shards": 3,
                            "number_of_replicas": 1,
                            "refresh_interval": self.config.get('refresh_interval', '5s')
                        }
                    }
                )
                self.logger.info(f"Created index: {self.events_index}")
            
            # Alerts index
            if not await self.client.indices.exists(index=self.alerts_index):
                await self.client.indices.create(
                    index=self.alerts_index,
                    body={
                        "mappings": {
                            "properties": {
                                "alert_id": {"type": "keyword"},
                                "timestamp": {"type": "date"},
                                "agent_id": {"type": "keyword"},
                                "hostname": {"type": "keyword"},
                                "rule_id": {"type": "keyword"},
                                "rule_name": {"type": "text"},
                                "severity": {"type": "keyword"},
                                "confidence": {"type": "integer"},
                                "status": {"type": "keyword"},
                                "mitre_attack": {"type": "keyword"},
                                "category": {"type": "keyword"},
                                "analyst_notes": {"type": "text"},
                                "assigned_to": {"type": "keyword"}
                            }
                        },
                        "settings": {
                            "number_of_shards": 2,
                            "number_of_replicas": 1
                        }
                    }
                )
                self.logger.info(f"Created index: {self.alerts_index}")
            
            # Agents index
            if not await self.client.indices.exists(index=self.agents_index):
                await self.client.indices.create(
                    index=self.agents_index,
                    body={
                        "mappings": {
                            "properties": {
                                "agent_id": {"type": "keyword"},
                                "hostname": {"type": "keyword"},
                                "status": {"type": "keyword"},
                                "version": {"type": "keyword"},
                                "last_seen": {"type": "date"},
                                "tags": {"type": "keyword"}
                            }
                        }
                    }
                )
                self.logger.info(f"Created index: {self.agents_index}")
        
        except Exception as e:
            self.logger.error(f"Error creating indices: {e}")
            raise
    
    async def bulk_index_events(self, events: List[dict]):
        """Bulk index events"""
        try:
            if not events:
                return
            
            # Prepare bulk request
            operations = []
            for event in events:
                operations.append({
                    "index": {
                        "_index": self.events_index,
                        "_id": event.get('event_id')
                    }
                })
                operations.append(event)
            
            # Execute bulk request
            response = await self.client.bulk(operations=operations)
            
            if response['errors']:
                self.logger.error(f"Errors in bulk indexing: {response['errors']}")
            else:
                self.logger.debug(f"Indexed {len(events)} events")
        
        except Exception as e:
            self.logger.error(f"Error bulk indexing events: {e}")
    
    async def index_alert(self, alert: dict):
        """Index a single alert"""
        try:
            await self.client.index(
                index=self.alerts_index,
                id=alert.get('alert_id'),
                document=alert
            )
            self.logger.debug(f"Indexed alert: {alert.get('alert_id')}")
        
        except Exception as e:
            self.logger.error(f"Error indexing alert: {e}")
    
    async def update_alert(self, alert_id: str, updates: dict):
        """Update alert fields"""
        try:
            await self.client.update(
                index=self.alerts_index,
                id=alert_id,
                doc=updates
            )
            self.logger.debug(f"Updated alert: {alert_id}")
        
        except Exception as e:
            self.logger.error(f"Error updating alert: {e}")
    
    async def search_events(self, query: dict, size: int = 100, from_: int = 0) -> dict:
        """Search events"""
        try:
            response = await self.client.search(
                index=self.events_index,
                body=query,
                size=size,
                from_=from_
            )
            
            return {
                "total": response['hits']['total']['value'],
                "events": [hit['_source'] for hit in response['hits']['hits']]
            }
        
        except Exception as e:
            self.logger.error(f"Error searching events: {e}")
            return {"total": 0, "events": []}
    
    async def search_alerts(self, query: dict, size: int = 100, from_: int = 0) -> dict:
        """Search alerts"""
        try:
            response = await self.client.search(
                index=self.alerts_index,
                body=query,
                size=size,
                from_=from_
            )
            
            return {
                "total": response['hits']['total']['value'],
                "alerts": [hit['_source'] for hit in response['hits']['hits']]
            }
        
        except Exception as e:
            self.logger.error(f"Error searching alerts: {e}")
            return {"total": 0, "alerts": []}
    
    async def get_agent(self, agent_id: str) -> Optional[dict]:
        """Get agent by ID"""
        try:
            response = await self.client.get(
                index=self.agents_index,
                id=agent_id
            )
            return response['_source']
        
        except Exception as e:
            self.logger.debug(f"Agent not found: {agent_id}")
            return None
    
    async def upsert_agent(self, agent: dict):
        """Upsert agent document"""
        try:
            await self.client.index(
                index=self.agents_index,
                id=agent.get('agent_id'),
                document=agent
            )
        
        except Exception as e:
            self.logger.error(f"Error upserting agent: {e}")
    
    async def health_check(self) -> bool:
        """Check Elasticsearch health"""
        try:
            if not self.client:
                return False
            return await self.client.ping()
        except Exception:
            return False
    
    async def get_metrics(self) -> dict:
        """Get Elasticsearch metrics"""
        try:
            stats = await self.client.cluster.stats()
            
            return {
                "status": stats['status'],
                "nodes": stats['nodes']['count']['total'],
                "indices_count": stats['indices']['count'],
                "docs_count": stats['indices']['docs']['count'],
                "store_size": stats['indices']['store']['size_in_bytes']
            }
        
        except Exception as e:
            self.logger.error(f"Error getting metrics: {e}")
            return {}
    
    async def close(self):
        """Close Elasticsearch connection"""
        if self.client:
            await self.client.close()
            self.logger.info("Elasticsearch connection closed")
