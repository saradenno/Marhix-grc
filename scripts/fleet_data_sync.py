#!/usr/bin/env python3
"""
Fleet Data Sync Script - MarHix GRC Platform
Syncs query results from Fleet to PostgreSQL for compliance analysis
"""

import requests
import psycopg2
import json
from datetime import datetime, timezone
import logging
from typing import Dict, List, Any

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class FleetDataSyncer:
    def __init__(self, fleet_url: str, api_token: str, db_config: Dict):
        self.fleet_url = fleet_url.rstrip('/')
        self.headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        self.db_config = db_config
        
    def get_hosts(self) -> List[Dict]:
        """Get all enrolled hosts from Fleet"""
        try:
            response = requests.get(f'{self.fleet_url}/api/v1/fleet/hosts', headers=self.headers)
            response.raise_for_status()
            return response.json()['hosts']
        except Exception as e:
            logger.error(f"Failed to get hosts: {e}")
            return []
    
    def run_live_query(self, query: str, host_ids: List[int]) -> Dict:
        """Run a live query against specific hosts"""
        payload = {
            "query": query,
            "selected": {
                "hosts": host_ids
            }
        }
        
        try:
            # Create query campaign
            response = requests.post(f'{self.fleet_url}/api/v1/fleet/queries/run', 
                                   headers=self.headers, json=payload)
            response.raise_for_status()
            campaign = response.json()['campaign']
            
            # Wait for results (simplified - in production you'd poll)
            import time
            time.sleep(10) 
            
            # Get results
            response = requests.get(f'{self.fleet_url}/api/v1/fleet/campaigns/{campaign["id"]}/results',
                                  headers=self.headers)
            response.raise_for_status()
            return response.json()
            
        except Exception as e:
            logger.error(f"Failed to run live query: {e}")
            return {}
    
    def sync_hosts_to_db(self):
        """Sync Fleet hosts to PostgreSQL devices table"""
        hosts = self.get_hosts()
        logger.info(f"Fetched {len(hosts)} hosts from Fleet")

        if not hosts:
            logger.warning("No hosts found in Fleet")
            return
            
        conn = psycopg2.connect(**self.db_config)
        cursor = conn.cursor()
        
        try:
            for host in hosts:
                fleet_key = host.get('uuid') or str(host.get('id'))
                logger.info(f"Preparing insert for host: "
                            f"hostname={host.get('hostname')}, "
                            f"fleet_node_key={fleet_key}, "
                            f"status={host.get('status')}, "
                            f"seen_time={host.get('seen_time')}")

                try:
                    cursor.execute("""
                        INSERT INTO marhix.devices (
                            id, hostname, os_version, fleet_node_key, ip_address,
                            status, last_seen, enrolled_at
                        ) VALUES (
                            uuid_generate_v4(), %s, %s, %s, %s, %s, %s, %s
                        )
                        ON CONFLICT (fleet_node_key)
                        DO UPDATE SET
                            hostname = EXCLUDED.hostname,
                            status = EXCLUDED.status,
                            last_seen = EXCLUDED.last_seen,
                            updated_at = CURRENT_TIMESTAMP;
                    """, (
                        host.get('hostname'),
                        f"{host.get('platform')} {host.get('os_version', '')}".strip(),
                        fleet_key,
                        host.get('primary_ip') or host.get('public_ip') or None,
                        host.get('status'),
                        host.get('seen_time'),
                        host.get('created_at')
                    ))
                except Exception as e:
                    logger.error(f"Insert failed for host {host.get('hostname')}: {e}")
                    continue

            conn.commit()
            logger.info("✅ Host sync finished")
            
        except Exception as e:
            conn.rollback()
            logger.error(f"Error syncing hosts: {e}")
        finally:
            cursor.close()
            conn.close()


    
    def collect_security_evidence(self):
        """Collect security evidence from Windows hosts"""
        hosts = self.get_hosts()
        windows_hosts = [h for h in hosts if h.get('platform') == 'windows']
        
        if not windows_hosts:
            logger.warning("No Windows hosts found")
            return
            
        # Security queries to collect evidence
        security_queries = {
            'windows_defender': """
                SELECT type, name, state, real_time_protection_enabled, definitions_status
                FROM windows_security_products WHERE type = 'Antivirus'
            """,
            'bitlocker_status': """
                SELECT device_id, drive_letter, protection_status, encryption_method
                FROM bitlocker_info
            """,
            'firewall_status': """
                SELECT domain_enabled, private_enabled, public_enabled
                FROM windows_firewall
            """,
            'system_info': """
                SELECT hostname, cpu_brand, physical_memory, computer_name, uuid
                FROM system_info
            """
        }
        
        conn = psycopg2.connect(**self.db_config)
        cursor = conn.cursor()
        
        try:
            for query_name, query_sql in security_queries.items():
                logger.info(f"Collecting evidence for: {query_name}")
                
                host_ids = [h['id'] for h in windows_hosts]
                results = self.run_live_query(query_sql, host_ids)
                
                # Store results as evidence
                for host_id, host_results in results.get('results', {}).items():
                    # Get device_id from our database
                    cursor.execute("""
                        SELECT id FROM marhix.devices 
                        WHERE fleet_node_key = %s OR hostname = %s
                    """, (str(host_id), f"host_{host_id}"))
                    
                    device_record = cursor.fetchone()
                    if not device_record:
                        logger.warning(f"Device not found for host_id: {host_id}")
                        continue
                        
                    device_id = device_record[0]
                    
                    # Insert evidence
                    cursor.execute("""
                        INSERT INTO marhix.evidence (
                            device_id, query_name, query_pack, raw_data, collected_at
                        ) VALUES (%s, %s, %s, %s, %s)
                    """, (
                        device_id,
                        query_name,
                        'windows_security_pack',
                        json.dumps(host_results),
                        datetime.now(timezone.utc)
                    ))
            
            conn.commit()
            logger.info("Security evidence collection completed")
            
        except Exception as e:
            conn.rollback()
            logger.error(f"Error collecting evidence: {e}")
        finally:
            cursor.close()
            conn.close()
            

# --- END OF CLASS FleetDataSyncer ---
# Make sure the line below is completely unindented (no spaces)
def main():
    """Main execution function"""
    import os
    from dotenv import load_dotenv

    # Load environment variables
    load_dotenv('.env.remote')  # or just .env

    logger.info("=" * 60)
    logger.info("🚀 MarHix Fleet Data Sync - REMOTE AWS MODE")
    logger.info("=" * 60)

    # Configuration from environment
    FLEET_URL = os.getenv('FLEET_URL', 'http://localhost:8080')
    API_TOKEN = os.getenv('FLEET_API_TOKEN')

    DB_CONFIG = {
        'host': os.getenv('DB_HOST', '3.253.43.191'),
        'port': int(os.getenv('DB_PORT', 5432)),
        'database': os.getenv('DB_NAME', 'compliance_monitoring'),
        'user': os.getenv('DB_USER', 'marhix_user'),
        'password': os.getenv('DB_PASSWORD')
    }

    if not API_TOKEN:
        logger.error("❌ FLEET_API_TOKEN not set!")
        return

    if not DB_CONFIG['password']:
        logger.error("❌ DB_PASSWORD not set!")
        return

    logger.info(f"🔌 Fleet URL: {FLEET_URL}")
    logger.info(f"🗄️  Database: {DB_CONFIG['host']}:{DB_CONFIG['port']}/{DB_CONFIG['database']}")

    try:
        syncer = FleetDataSyncer(FLEET_URL, API_TOKEN, DB_CONFIG)

        logger.info("\n📥 Step 1: Syncing hosts...")
        syncer.sync_hosts_to_db()

        logger.info("\n🔐 Step 2: Collecting evidence...")
        syncer.collect_security_evidence()

        logger.info("\n✅ Sync completed!")

    except Exception as e:
        logger.error(f"❌ Sync failed: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()

   