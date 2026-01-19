#!/usr/bin/env python3
"""
Fleet MySQL Connector - Extracts query results from Fleet and stores in PostgreSQL
Uses direct MySQL access to Fleet's database
"""

import pymysql
import psycopg2
from psycopg2.extras import Json
from datetime import datetime, timedelta
import time
import logging
import sys
import json

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/home/marhix/marhix-grc-platform/logs/fleet_mysql_connector.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Configuration
FLEET_MYSQL_CONFIG = {
    'host': '192.168.50.145',
    'port': 3306,
    'user': 'fleet_user',
    'password': 'fleet_dev_password_2024',
    'database': 'fleet'
}

POSTGRES_CONFIG = {
    'host': '192.168.50.145',
    'port': 5432,
    'database': 'compliance_monitoring',
    'user': 'marhix_user',
    'password': 'marhix2024'
}

POLL_INTERVAL = 300  # 5 minutes
DEFAULT_TENANT_ID = 1

# Track last processed result ID
last_processed_id = 0


def get_fleet_mysql_connection():
    """Connect to Fleet's MySQL database"""
    return pymysql.connect(
        **FLEET_MYSQL_CONFIG,
        cursorclass=pymysql.cursors.DictCursor
    )


def get_postgres_connection():
    """Connect to PostgreSQL"""
    return psycopg2.connect(**POSTGRES_CONFIG)


def ensure_device_exists(conn, device_id, hostname, tenant_id=DEFAULT_TENANT_ID):
    """Ensure device exists in devices table"""
    try:
        cursor = conn.cursor()
        query = """
        INSERT INTO marhix.devices 
        (device_id, tenant_id, hostname, status, is_active, created_at, updated_at, last_seen)
        VALUES (%s, %s, %s, 'online', true, NOW(), NOW(), NOW())
        ON CONFLICT (device_id) 
        DO UPDATE SET 
            hostname = EXCLUDED.hostname,
            status = 'online',
            last_seen = NOW(),
            updated_at = NOW()
        """
        cursor.execute(query, (device_id, tenant_id, hostname))
        conn.commit()
        cursor.close()
        return True
    except Exception as e:
        logger.error(f"Error ensuring device exists: {e}")
        return False


def insert_evidence(tenant_id, device_id, hostname, query_name, data):
    """Insert query results into evidence_raw table"""
    try:
        conn = get_postgres_connection()
        
        # Ensure device exists
        if not ensure_device_exists(conn, device_id, hostname, tenant_id):
            conn.close()
            return False
        
        cursor = conn.cursor()
        
        query = """
        INSERT INTO marhix.evidence_raw 
        (tenant_id, device_id, hostname, query_name, collected_at, data, created_at)
        VALUES (%s, %s, %s, %s, NOW(), %s, NOW())
        RETURNING id
        """
        
        cursor.execute(query, (
            tenant_id,
            device_id,
            hostname,
            query_name,
            Json(data)
        ))
        
        row_id = cursor.fetchone()[0]
        conn.commit()
        cursor.close()
        conn.close()
        
        logger.info(f"  ✓ Inserted evidence ID {row_id}: {query_name} for {hostname}")
        return True
        
    except Exception as e:
        logger.error(f"Failed to insert evidence: {e}")
        return False


def get_query_name_mapping():
    """Get mapping of query_id to query name from Fleet MySQL"""
    try:
        fleet_conn = get_fleet_mysql_connection()
        cursor = fleet_conn.cursor()
        
        # Direct from queries table (no scheduled_queries needed!)
        cursor.execute("SELECT id, name FROM queries")
        
        mapping = {}
        for row in cursor.fetchall():
            mapping[row['id']] = {
                'name': row['name'],
                'interval': 3600  # default hourly
            }
        
        cursor.close()
        fleet_conn.close()
        
        logger.info(f"Loaded {len(mapping)} query mappings")
        return mapping
        
    except Exception as e:
        logger.error(f"Error getting query mapping: {e}")
        return {}


def poll_fleet_mysql():
    """
    Poll Fleet MySQL for new query results
    Extract results and insert into PostgreSQL
    """
    global last_processed_id
    
    logger.info("=" * 70)
    logger.info("Polling Fleet MySQL for query results...")
    logger.info(f"Last processed ID: {last_processed_id}")
    logger.info("=" * 70)
    
    try:
        # Get query name mapping
        query_mapping = get_query_name_mapping()
        
        # Connect to Fleet MySQL
        fleet_conn = get_fleet_mysql_connection()
        cursor = fleet_conn.cursor()
        
        # Get NEW query results (since last check)
        cursor.execute("""
            SELECT 
                qr.id,
                qr.query_id,
                qr.host_id,
                qr.data,
                qr.last_fetched,
                h.hostname,
                h.hardware_serial
            FROM query_results qr
            JOIN hosts h ON qr.host_id = h.id
            WHERE qr.id > %s
            ORDER BY qr.id ASC
            LIMIT 1000
        """, (last_processed_id,))
        
        results = cursor.fetchall()
        logger.info(f"Found {len(results)} new results")
        
        if len(results) == 0:
            logger.info("No new results to process")
            cursor.close()
            fleet_conn.close()
            return
        
        # Process each result
        processed_count = 0
        for result in results:
            result_id = result['id']
            query_id = result['query_id']
            hostname = result['hostname']
            device_id = result['hardware_serial'] or hostname
            data = result['data']
            last_fetched = result['last_fetched']
            
            # Get query name from mapping
            query_info = query_mapping.get(query_id, {})
            query_name = query_info.get('name', f'query_{query_id}')
            
            # Skip if no data
            if not data:
                last_processed_id = result_id
                continue
            
            # Prepare data payload
            data_payload = {
                'query_name': query_name,
                'hostname': hostname,
                'snapshot': [data],
                'row_count': 1,
                'source': 'fleet_mysql',
                'fleet_query_id': query_id,
                'fleet_result_id': result_id,
                'collected_at': last_fetched.isoformat() if last_fetched else None
            }
            
            # Insert into PostgreSQL
            success = insert_evidence(
                tenant_id=DEFAULT_TENANT_ID,
                device_id=device_id,
                hostname=hostname,
                query_name=query_name,
                data=data_payload
            )
            
            if success:
                processed_count += 1
                last_processed_id = result_id
        
        cursor.close()
        fleet_conn.close()
        
        logger.info(f"Processed {processed_count} results")
        logger.info(f"New last_processed_id: {last_processed_id}")
        logger.info("=" * 70)
        
    except Exception as e:
        logger.error(f"Error polling Fleet MySQL: {e}")
        import traceback
        logger.error(traceback.format_exc())


def main():
    """Main entry point"""
    global last_processed_id
    
    logger.info("╔" + "=" * 68 + "╗")
    logger.info("║" + " " * 18 + "Fleet MySQL Connector" + " " * 29 + "║")
    logger.info("╚" + "=" * 68 + "╝")
    logger.info(f"Fleet MySQL: {FLEET_MYSQL_CONFIG['host']}:{FLEET_MYSQL_CONFIG['port']}/{FLEET_MYSQL_CONFIG['database']}")
    logger.info(f"PostgreSQL: {POSTGRES_CONFIG['host']}:{POSTGRES_CONFIG['port']}/{POSTGRES_CONFIG['database']}")
    logger.info(f"Poll interval: {POLL_INTERVAL} seconds")
    logger.info("")
    
    # Test connections
    try:
        fleet_conn = get_fleet_mysql_connection()
        fleet_conn.close()
        logger.info("✓ Fleet MySQL connection OK")
    except Exception as e:
        logger.error(f"❌ Fleet MySQL connection failed: {e}")
        sys.exit(1)
    
    try:
        pg_conn = get_postgres_connection()
        pg_conn.close()
        logger.info("✓ PostgreSQL connection OK")
    except Exception as e:
        logger.error(f"❌ PostgreSQL connection failed: {e}")
        sys.exit(1)
    
    # Get latest result ID from Fleet to start from
    try:
        fleet_conn = get_fleet_mysql_connection()
        cursor = fleet_conn.cursor()
        cursor.execute("SELECT MAX(id) as max_id FROM query_results")
        result = cursor.fetchone()
        last_processed_id = result['max_id'] or 0
        cursor.close()
        fleet_conn.close()
        logger.info(f"✓ Starting from result ID: {last_processed_id}")
    except Exception as e:
        logger.warning(f"Could not get latest result ID: {e}")
        last_processed_id = 0
    
    logger.info("\n🚀 Starting polling loop...\n")
    
    cycle = 0
    while True:
        try:
            cycle += 1
            logger.info(f"\n{'=' * 70}")
            logger.info(f"CYCLE #{cycle} - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            logger.info(f"{'=' * 70}")
            
            poll_fleet_mysql()
            
            logger.info(f"\n💤 Sleeping {POLL_INTERVAL}s until next cycle...\n")
            time.sleep(POLL_INTERVAL)
            
        except KeyboardInterrupt:
            logger.info("\n\n⏹ Shutting down gracefully...")
            break
        except Exception as e:
            logger.error(f"Error in main loop: {e}")
            import traceback
            logger.error(traceback.format_exc())
            logger.info(f"Retrying in {POLL_INTERVAL} seconds...")
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
