from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime
import asyncpg
import os
from dotenv import load_dotenv
import json
import httpx
import logging
from contextlib import asynccontextmanager

# Load environment variables
load_dotenv(".env.development")

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database configuration
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://marhix_user:marhix_dev_password_2024@localhost:5432/marhix_db")
FLEET_URL = os.getenv("FLEET_URL", "http://localhost:8080")
FLEET_API_TOKEN = os.getenv("FLEET_API_TOKEN", "")

# Database connection pool
db_pool = None

# Pydantic models for data validation
class Device(BaseModel):
    hostname: str
    os_version: Optional[str] = None
    ip_address: Optional[str] = None
    fleet_node_key: Optional[str] = None
    status: str = "pending"

class FleetWebhookData(BaseModel):
    """Fleet/osquery webhook payload"""
    host: Dict[str, Any]
    queries: Optional[Dict[str, Any]] = None
    node_key: Optional[str] = None
    timestamp: Optional[datetime] = Field(default_factory=datetime.utcnow)

class Evidence(BaseModel):
    device_id: str
    query_name: str
    raw_data: Dict[str, Any]
    collected_at: datetime = Field(default_factory=datetime.utcnow)

# Lifespan context manager for startup/shutdown
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global db_pool
    logger.info("Starting up MarHix Backend...")
    try:
        db_pool = await asyncpg.create_pool(
            DATABASE_URL,
            min_size=5,
            max_size=20,
            command_timeout=60
        )
        logger.info("Database pool created successfully")
        
        # Test database connection
        async with db_pool.acquire() as connection:
            version = await connection.fetchval('SELECT version()')
            logger.info(f"Connected to PostgreSQL: {version[:50]}...")
            
    except Exception as e:
        logger.error(f"Failed to create database pool: {e}")
        raise
    
    yield
    # SHutdo
    if db_pool:
        await db_pool.close()
        logger.info("Database pool closed")

# Create FastAPI app
app = FastAPI(
    title="MarHix GRC Platform",
    description="Security Compliance Monitoring for Windows Endpoints",
    version="0.1.0",
    lifespan=lifespan
)

# Configure CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:3001"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database dependency
async def get_db():
    async with db_pool.acquire() as connection:
        yield connection

# Root endpoint
@app.get("/")
async def root():
    return {
        "name": "MarHix GRC Platform",
        "status": "operational",
        "version": "0.1.0",
        "endpoints": {
            "health": "/health",
            "docs": "/docs",
            "devices": "/api/v1/devices",
            "evidence": "/api/v1/evidence",
            "fleet_webhook": "/api/v1/fleet/webhook"
        }
    }

# Health check
@app.get("/health")
async def health_check(db: asyncpg.Connection = Depends(get_db)):
    try:
        # Check database
        await db.fetchval("SELECT 1")
        db_status = "healthy"
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        db_status = "unhealthy"
    
    # Check Fleet connection
    fleet_status = "unknown"
    if FLEET_API_TOKEN:
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{FLEET_URL}/api/latest/fleet/config",
                    headers={"Authorization": f"Bearer {FLEET_API_TOKEN}"},
                    timeout=5.0
                )
                fleet_status = "healthy" if response.status_code == 200 else "unhealthy"
        except Exception as e:
            logger.error(f"Fleet health check failed: {e}")
            fleet_status = "unhealthy"
    
    return {
        "status": "healthy" if db_status == "healthy" else "degraded",
        "timestamp": datetime.utcnow().isoformat(),
        "services": {
            "database": db_status,
            "fleet": fleet_status
        }
    }

# Fleet webhook endpoint - receives osquery data
@app.post("/api/v1/fleet/webhook")
async def fleet_webhook(
    data: Dict[str, Any],
    background_tasks: BackgroundTasks,
    db: asyncpg.Connection = Depends(get_db)
):
    """
    Receive webhook data from Fleet server
    Fleet sends data when osquery runs on endpoints
    """
    try:
        logger.info(f"Received Fleet webhook: {json.dumps(data)[:200]}...")
        
        # Process the webhook data in background
        background_tasks.add_task(process_fleet_data, data, db_pool)
        
        return {"status": "accepted", "timestamp": datetime.utcnow().isoformat()}
    
    except Exception as e:
        logger.error(f"Error processing Fleet webhook: {e}")
        raise HTTPException(status_code=500, detail=str(e))

async def process_fleet_data(data: Dict[str, Any], pool):
    """
    Background task to process Fleet data
    """
    async with pool.acquire() as connection:
        try:
            # Extract host information
            host_identifier = data.get("host_identifier", data.get("hostname"))
            
            if not host_identifier:
                logger.warning("No host identifier in Fleet data")
                return
            
            # Check if device exists, if not create it
            device = await connection.fetchrow(
                "SELECT id FROM marhix.devices WHERE hostname = $1",
                host_identifier
            )
            
            if not device:
                # Create new device
                device_id = await connection.fetchval(
                    """
                    INSERT INTO marhix.devices (hostname, status, last_seen)
                    VALUES ($1, 'online', $2)
                    RETURNING id
                    """,
                    host_identifier,
                    datetime.utcnow()
                )
                logger.info(f"Created new device: {host_identifier}")
            else:
                device_id = device['id']
                # Update last seen
                await connection.execute(
                    "UPDATE marhix.devices SET last_seen = $1, status = 'online' WHERE id = $2",
                    datetime.utcnow(),
                    device_id
                )
            
            # Store raw evidence data
            if "queries" in data:
                for query_name, query_data in data["queries"].items():
                    await connection.execute(
                        """
                        INSERT INTO marhix.evidence (device_id, query_name, raw_data, collected_at)
                        VALUES ($1, $2, $3, $4)
                        """,
                        device_id,
                        query_name,
                        json.dumps(query_data),
                        datetime.utcnow()
                    )
                    logger.info(f"Stored evidence for {host_identifier}: {query_name}")
                    
        except Exception as e:
            logger.error(f"Error processing Fleet data: {e}")

# Get all devices
@app.get("/api/v1/devices")
async def get_devices(db: asyncpg.Connection = Depends(get_db)):
    """Get all enrolled devices"""
    try:
        devices = await db.fetch(
            """
            SELECT id, hostname, os_version, ip_address, status, last_seen, created_at
            FROM marhix.devices
            ORDER BY created_at DESC
            """
        )
        
        return {
            "devices": [dict(d) for d in devices],
            "count": len(devices)
        }
    except Exception as e:
        logger.error(f"Error fetching devices: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# Get device by ID Hierbij 
@app.get("/api/v1/devices/{device_id}")
async def get_device(device_id: str, db: asyncpg.Connection = Depends(get_db)):
    """Get specific device details"""
    try:
        device = await db.fetchrow(
            "SELECT * FROM marhix.devices WHERE id = $1",
            device_id
        )
        
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        
        # Get recent evidence for this device
        evidence = await db.fetch(
            """
            SELECT query_name, raw_data, collected_at
            FROM marhix.evidence
            WHERE device_id = $1
            ORDER BY collected_at DESC
            LIMIT 10
            """,
            device_id
        )
        
        return {
            "device": dict(device),
            "recent_evidence": [dict(e) for e in evidence]
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching device {device_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# Get evidence
@app.get("/api/v1/evidence")
async def get_evidence(
    limit: int = 100,
    device_id: Optional[str] = None,
    db: asyncpg.Connection = Depends(get_db)
):
    """Get collected evidence"""
    try:
        query = """
            SELECT e.*, d.hostname 
            FROM marhix.evidence e
            JOIN marhix.devices d ON e.device_id = d.id
        """
        params = []
        
        if device_id:
            query += " WHERE e.device_id = $1"
            params.append(device_id)
        
        query += " ORDER BY e.collected_at DESC LIMIT $" + str(len(params) + 1)
        params.append(limit)
        
        evidence = await db.fetch(query, *params)
        
        return {
            "evidence": [dict(e) for e in evidence],
            "count": len(evidence)
        }
        
    except Exception as e:
        logger.error(f"Error fetching evidence: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# Export evidence as CSV (basic implementation)
@app.get("/api/v1/evidence/export")
async def export_evidence(db: asyncpg.Connection = Depends(get_db)):
    """Export evidence as CSV data"""
    try:
        evidence = await db.fetch(
            """
            SELECT 
                d.hostname,
                e.query_name,
                e.raw_data,
                e.collected_at
            FROM marhix.evidence e
            JOIN marhix.devices d ON e.device_id = d.id
            ORDER BY e.collected_at DESC
            LIMIT 1000
            """
        )
        
        # Create CSV-like structure
        csv_data = "hostname,query_name,data,collected_at\n"
        for row in evidence:
            csv_data += f"{row['hostname']},{row['query_name']},{json.dumps(row['raw_data'])},{row['collected_at']}\n"
        
        return {
            "csv_data": csv_data,
            "row_count": len(evidence)
        }
        
    except Exception as e:
        logger.error(f"Error exporting evidence: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# Test Fleet connection
@app.get("/api/v1/fleet/test")
async def test_fleet_connection():
    """Test connection to Fleet server"""
    if not FLEET_API_TOKEN:
        return {"status": "error", "message": "Fleet API token not configured"}
    
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{FLEET_URL}/api/latest/fleet/config",
                headers={"Authorization": f"Bearer {FLEET_API_TOKEN}"},
                timeout=10.0
            )
            
            if response.status_code == 200: 
                return {
                    "status": "success",
                    "message": "Connected to Fleet successfully",
                    "fleet_version": response.json().get("server_settings", {}).get("server_url")
                }
            else:
                return {
                    "status": "error",
                    "message": f"Fleet returned status {response.status_code}"
                }
                
    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
