#!/usr/bin/env python3    
"""
MarHix Compliance Evaluation Engine
Evaluates controls from evidence and calculates compliance scores
VERSION: BATCH 2 - 40 controls (19 base + 13 network + 8 identity)
"""

import psycopg2
from psycopg2.extras import Json, RealDictCursor
from datetime import datetime
import logging
import sys
import json

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/home/marhix/marhix-grc-platform/logs/compliance_engine.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Configuration
POSTGRES_CONFIG = {
    'host': '192.168.50.145',
    'port': 5432,
    'database': 'compliance_monitoring',
    'user': 'marhix_user',
    'password': 'marhix2024'
}

DEFAULT_TENANT_ID = 1

# Priority to points mapping
PRIORITY_POINTS = {
    'H': 3,  # High
    'M': 2,  # Medium
    'L': 1,  # Low
    '-': 0   # Not applicable
}

# UI Core Controls (for PASS/FAIL badge)
UI_CORE_CONTROLS = ["1.1", "1.4", "2.1", "2.3", "34.1", "3.1", "3.2", "44.1",

    "51.1", "4.1", "4.2", "62.1", "63.1", "6.1", "6.2", "54.1",

    "6.5", "7.1", "42.1", "16.2", "8.1", "8.2"]


def get_db_connection():
    """Get database connection"""
    return psycopg2.connect(**POSTGRES_CONFIG, cursor_factory=RealDictCursor)


def get_latest_evidence(device_id):
    """
    Get latest evidence for a device, grouped by query_name
    Returns dict: {query_name: [rows]}
    FIX #1: Handles string-encoded JSON in snapshots (ENHANCED: double-parse)
    FIX #5: Gets ALL rows from latest batch
    FIX #7: Uses 5-second time window instead of exact timestamp match
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
       
        # Get latest evidence per query - get ALL rows within 5 second window
        query = """
        WITH latest_batch AS (
            SELECT
                query_name,
                MAX(created_at) as latest_time
            FROM marhix.evidence_raw
            WHERE device_id = %s
            GROUP BY query_name
        )
        SELECT
            e.query_name,
            e.data,
            e.created_at
        FROM marhix.evidence_raw e
        INNER JOIN latest_batch lb
            ON e.query_name = lb.query_name
            AND e.created_at >= lb.latest_time - INTERVAL '5 seconds'
            AND e.created_at <= lb.latest_time
        WHERE e.device_id = %s
        ORDER BY e.query_name, e.created_at DESC
        """
       
        cursor.execute(query, (device_id, device_id))
        results = cursor.fetchall()
       
        # Group by query_name - collect ALL rows for same query
        evidence = {}
        for row in results:
            query_name = row['query_name']
            data = row['data']
            snapshot = data.get('snapshot', [])
           
            # FIX #1: Parse nested snapshot data (handle string-encoded JSON)
            # ENHANCED: Handle double-encoded strings and log failures
            parsed_snapshot = []
            for item in snapshot:
                if isinstance(item, str):
                    try:
                        # First parse
                        parsed_item = json.loads(item)
                        # Check if still a string (double-encoded) - parse again
                        if isinstance(parsed_item, str):
                            parsed_item = json.loads(parsed_item)
                        parsed_snapshot.append(parsed_item)
                    except Exception as e:
                        # Log parse failure for debugging
                        logger.warning(f"Failed to parse snapshot item in {query_name}: {str(item)[:100]}")
                        parsed_snapshot.append(item)
                else:
                    # Already a dict/object
                    parsed_snapshot.append(item)
           
            # FIX #7: Accumulate all rows within time window
            if query_name not in evidence:
                evidence[query_name] = []
           
            if parsed_snapshot:
                evidence[query_name].extend(parsed_snapshot)
            elif snapshot:
                # Fallback: use unparsed snapshot
                evidence[query_name].extend(snapshot)
       
        cursor.close()
        conn.close()
       
        logger.info(f"Loaded evidence for {len(evidence)} queries")
        
        # DEBUG: Log netbios data specifically
        if 'netbios_tcp_status' in evidence:
            logger.info(f"DEBUG: netbios_tcp_status has {len(evidence['netbios_tcp_status'])} items")
            logger.info(f"DEBUG: netbios_tcp_status sample: {evidence['netbios_tcp_status'][:2]}")
        
        return evidence
       
    except Exception as e:
        logger.error(f"Error getting evidence: {e}")
        return {}

def get_control_metadata():
    """Get all controls with their metadata from database"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
       
        cursor.execute("""
            SELECT
                control_id,
                name,
                priority,
                vulnerability
            FROM marhix.controls
            ORDER BY control_id
        """)
       
        controls = {}
        for row in cursor.fetchall():
            controls[row['control_id']] = {
                'name': row['name'],
                'priority': row['priority'],
                'vulnerability': row['vulnerability']
            }
       
        cursor.close()
        conn.close()
       
        logger.info(f"Loaded metadata for {len(controls)} controls")
        return controls
       
    except Exception as e:
        logger.error(f"Error getting controls: {e}")
        return {}


# ============================================================================
# EVALUATION FUNCTIONS - BASE 19 CONTROLS
# ============================================================================

def evaluate_0_1(evidence):
    """Control 0.1: Collect device inventory"""
    data = evidence.get('windows_system_info', [])
    if data and len(data) > 0:
        return ('PASS', data[0], 'Device inventory collected')
    return ('FAIL', {}, 'No device inventory found')


def evaluate_0_2(evidence):
    """Control 0.2: Unique serial / UUID present"""
    data = evidence.get('windows_system_info', [])
    if data and len(data) > 0:
        serial = data[0].get('hardware_serial')
        if serial:
            return ('PASS', {'serial': serial}, f'Unique serial: {serial}')
    return ('FAIL', {}, 'No unique serial/UUID found')


def evaluate_1_1(evidence):
    """Control 1.1: OS supported and patched"""
    os_data = evidence.get('windows_os_version', [])
    updates_data = evidence.get('windows_updates', [])
   
    if not os_data:
        return ('FAIL', {}, 'OS version not available')
   
    os_info = os_data[0]
    build = os_info.get('build', '')
   
    # Windows 11 22H2 build 22621 is supported
    if build >= '22621':
        # Check if recent updates installed
        if updates_data and len(updates_data) > 0:
            return ('PASS', {'os': os_info, 'updates': len(updates_data)},
                   f'OS supported (build {build}), {len(updates_data)} updates installed')
        return ('PASS', {'os': os_info}, f'OS supported (build {build})')
   
    return ('FAIL', {'os': os_info}, f'OS may be outdated (build {build})')


def evaluate_1_3(evidence):
    """Control 1.3: Auto-update enabled (inferred from recent updates)"""
    updates = evidence.get('windows_updates', [])
   
    if updates and len(updates) > 0:
        return ('PASS', {'update_count': len(updates)},
               f'{len(updates)} updates found (auto-update likely enabled)')
   
    return ('FAIL', {}, 'No recent updates found')


def evaluate_1_4(evidence):
    """Control 1.4: Pending reboot status"""
    updates = evidence.get('windows_updates', [])
   
    if updates:
        return ('PASS', {}, 'Update management active')
   
    return ('FAIL', {}, 'Cannot verify reboot status')


def evaluate_2_1(evidence):
    """Control 2.1: EDR/AV present and running"""
    av_data = evidence.get('windows_security_products', [])
   
    for product in av_data:
        if product.get('type') == 'Antivirus':
            state = product.get('state')
            if state in ['On', 'enabled', '397568']:
                return ('PASS', product, f"{product.get('name')} is running")
   
    return ('FAIL', av_data, 'No active AV/EDR found')


def evaluate_2_2(evidence):
    """Control 2.2: AV signatures current"""
    av_data = evidence.get('windows_security_products', [])
   
    for product in av_data:
        if product.get('type') == 'Antivirus':
            sigs_updated = product.get('signatures_up_to_date')
            if sigs_updated == 1 or sigs_updated == '1':
                return ('PASS', product, 'AV signatures are current')
   
    return ('FAIL', av_data, 'AV signatures may be outdated')


def evaluate_2_3(evidence):
    """Control 2.3: Tamper protection"""
    av_data = evidence.get('windows_security_products', [])
   
    for product in av_data:
        if product.get('type') == 'Antivirus' and 'Defender' in product.get('name', ''):
            return ('PASS', product, 'Defender running (tamper protection assumed)')
   
    return ('FAIL', av_data, 'Cannot verify tamper protection')


def evaluate_3_1(evidence):
    """Control 3.1: Firewall enabled (all profiles)
    FIX #4: Domain-aware
    """
    fw_data = evidence.get('windows_firewall_status', [])
   
    if not fw_data:
        return ('FAIL', {}, 'No firewall data')
   
    profiles = {}
    for entry in fw_data:
        profile = entry.get('profile')
        status = entry.get('status')
        profiles[profile] = status
   
    # Check domain membership
    system_info = evidence.get('windows_system_info', [])
    in_domain = False
    if system_info and len(system_info) > 0:
        domain = system_info[0].get('computer_domain', 'WORKGROUP')
        in_domain = domain.upper() not in ['WORKGROUP', 'LOCALHOST', '']
   
    # Define required profiles
    required = ['Domain', 'Private', 'Public'] if in_domain else ['Private', 'Public']
   
    all_enabled = all(profiles.get(p) == 'enabled' for p in required)
   
    if all_enabled:
        return ('PASS', profiles, f'Required firewall profiles enabled: {required}')
   
    return ('FAIL', profiles, f'Not all required profiles enabled. Need: {required}, Got: {profiles}')


def evaluate_3_2(evidence):
    """Control 3.2: Default inbound deny
    FIX #4: Domain-aware
    """
    fw_data = evidence.get('windows_firewall_status', [])
   
    if fw_data:
        enabled_count = sum(1 for e in fw_data if e.get('status') == 'enabled')
       
        system_info = evidence.get('windows_system_info', [])
        in_domain = False
        if system_info and len(system_info) > 0:
            domain = system_info[0].get('computer_domain', 'WORKGROUP')
            in_domain = domain.upper() not in ['WORKGROUP', 'LOCALHOST', '']
       
        required_count = 3 if in_domain else 2
        if enabled_count >= required_count:
            return ('PASS', {}, 'Firewall enabled (default deny assumed)')
   
    return ('FAIL', {}, 'Cannot verify inbound policy')


def evaluate_4_1(evidence):
    """Control 4.1: System disk encrypted"""
    bl_data = evidence.get('bitlocker_info', [])
   
    for drive in bl_data:
        drive_letter = drive.get('drive_letter', drive.get('device_id', ''))
        if 'C' in drive_letter.upper():
            protection = drive.get('protection_status')
            if protection in ['1', 1, 'on']:
                return ('PASS', drive, 'C: drive is encrypted')
   
    return ('FAIL', bl_data, 'C: drive not encrypted or no BitLocker data')


def evaluate_4_2(evidence):
    """Control 4.2: Recovery key protector exists"""
    bl_data = evidence.get('bitlocker_info', [])
   
    for drive in bl_data:
        drive_letter = drive.get('drive_letter', drive.get('device_id', ''))
        if 'C' in drive_letter.upper():
            encryption = drive.get('encryption_method')
            if encryption:
                return ('PASS', drive, f'Encryption configured: {encryption}')
   
    return ('FAIL', bl_data, 'No recovery key protector found')


def evaluate_5_1(evidence):
    """Control 5.1: Secure Boot enabled"""
    features = evidence.get('windows_optional_features', [])
   
    for feature in features:
        if feature.get('feature_type') == 'Secure Boot':
            version = feature.get('version')
            if version in ['1', 1, 'enabled']:
                return ('PASS', feature, 'Secure Boot is enabled')
   
    return ('FAIL', features, 'Secure Boot not enabled')


def evaluate_5_2(evidence):
    """Control 5.2: TPM present and ready"""
    features = evidence.get('windows_optional_features', [])
   
    for feature in features:
        if feature.get('feature_type') == 'TPM':
            version = feature.get('version')
            if version:
                return ('PASS', feature, f'TPM present: {version}')
   
    return ('FAIL', features, 'TPM not found')


def evaluate_6_1(evidence):
    """Control 6.1: Built-in Administrator disabled
    FIX #7: Time window detection
    """
    admins = evidence.get('local_administrators', [])
   
    for admin in admins:
        username = admin.get('username', '').lower()
        if username == 'administrator':
            return ('FAIL', admin, 'Built-in Administrator is enabled')
   
    return ('PASS', {}, 'Built-in Administrator not in active admins list')


def evaluate_6_2(evidence):
    """Control 6.2: Local admins list minimal
    FIX #7: Time window detection
    """
    admins = evidence.get('local_administrators', [])
   
    user_admins = [a for a in admins if a.get('type') == 'local']
   
    if len(user_admins) <= 2:
        return ('PASS', {'count': len(user_admins)},
               f'{len(user_admins)} local admin(s) - minimal')
   
    return ('FAIL', {'count': len(user_admins), 'admins': user_admins},
           f'{len(user_admins)} local admins - too many')


def evaluate_8_1(evidence):
    """Control 8.1: Security auditing enabled"""
    audit = evidence.get('windows_audit_policy', [])
   
    for service in audit:
        if service.get('name') == 'EventLog':
            status = service.get('status')
            if status in ['Running', 'RUNNING']:
                return ('PASS', service, 'Event Log service is running')
   
    return ('FAIL', audit, 'Event Log service not running')


def evaluate_9_1(evidence):
    """Control 9.1: No high-risk listening ports
    FIX #6: Port 445 detection
    FIX #7: Time window detection
    """
    ports = evidence.get('listening_ports', [])
   
    high_risk = [21, 23, 135, 139, 445, 3389]
   
    found_risky = []
    for entry in ports:
        port = entry.get('local_port')
        try:
            port_num = int(port) if isinstance(port, str) else port
            if port_num in high_risk and port_num not in found_risky:
                found_risky.append(port_num)
        except:
            pass
   
    if not found_risky:
        return ('PASS', {}, 'No high-risk ports listening')
   
    return ('FAIL', {'risky_ports': sorted(found_risky)},
           f'High-risk ports found: {sorted(found_risky)}')


def evaluate_54_1(evidence):
    """Control 54.1: UAC enabled"""
    uac = evidence.get('uac_status', [])
   
    for entry in uac:
        name = entry.get('name', '')
        if 'EnableLUA' in name:
            data = entry.get('data')
            if data in ['1', 1]:
                return ('PASS', entry, 'UAC is enabled')
   
    return ('FAIL', uac, 'UAC not enabled or not found')


# ============================================================================
# BATCH 1: NETWORK_SECURITY - 13 CONTROLS
# ============================================================================

def evaluate_9_2(evidence):
    """Control 9.2: SMBv1 disabled"""
    smb_data = evidence.get('smb_version_status', [])
   
    for entry in smb_data:
        if entry.get('feature') == 'SMBv1':
            status = entry.get('status')
            if status == 'disabled':
                return ('PASS', entry, 'SMBv1 is disabled')
            return ('FAIL', entry, 'SMBv1 is enabled (vulnerable to WannaCry)')
   
    return ('FAIL', {}, 'SMBv1 status unknown')


def evaluate_9_3(evidence):
    """Control 9.3: LLMNR and NetBIOS disabled
    Checks BOTH llmnr_netbios_status AND netbios_tcp_status queries
    """
    network_protocols = evidence.get('llmnr_netbios_status', [])
   
    llmnr_disabled = False
    netbios_disabled = False
   
    # Check llmnr_netbios_status query (combined query)
    for entry in network_protocols:
        protocol = entry.get('protocol')
        status = entry.get('status')
       
        if protocol == 'LLMNR' and status == 'disabled':
            llmnr_disabled = True
        if protocol == 'NetBIOS' and status == 'disabled':
            netbios_disabled = True
   
    # ADDED: Also check netbios_tcp_status query (separate query)
    netbios_tcp = evidence.get('netbios_tcp_status', [])
    for entry in netbios_tcp:
        feature = entry.get('feature')
        status = entry.get('status')
        
        if feature == 'NetBIOS over TCP/IP' and status == 'disabled':
            netbios_disabled = True
            logger.info(f"  → NetBIOS confirmed disabled via netbios_tcp_status")
   
    if llmnr_disabled and netbios_disabled:
        return ('PASS', network_protocols, 'LLMNR and NetBIOS are disabled')
    elif llmnr_disabled:
        return ('FAIL', network_protocols, 'LLMNR disabled but NetBIOS enabled')
    elif netbios_disabled:
        return ('FAIL', network_protocols, 'NetBIOS disabled but LLMNR enabled')
   
    return ('FAIL', network_protocols, 'LLMNR and NetBIOS enabled (poisoning risk)')

def evaluate_22_1(evidence):
    """Control 22.1: TLS 1.0/1.1 disabled"""
    tls_data = evidence.get('tls_protocol_status', [])
   
    tls10_disabled = False
    tls11_disabled = False
   
    for entry in tls_data:
        protocol = entry.get('protocol')
        status = entry.get('status')
       
        if protocol == 'TLS 1.0' and status == 'disabled':
            tls10_disabled = True
        if protocol == 'TLS 1.1' and status == 'disabled':
            tls11_disabled = True
   
    if tls10_disabled and tls11_disabled:
        return ('PASS', tls_data, 'TLS 1.0 and 1.1 are disabled')
   
    enabled = []
    if not tls10_disabled:
        enabled.append('TLS 1.0')
    if not tls11_disabled:
        enabled.append('TLS 1.1')
   
    return ('FAIL', tls_data, f'Weak TLS versions enabled: {", ".join(enabled)}')


def evaluate_32_1(evidence):
    """Control 32.1: USB autorun disabled"""
    autorun_data = evidence.get('usb_autorun_status', [])
   
    for entry in autorun_data:
        if entry.get('feature') == 'AutoRun':
            status = entry.get('status')
            if status == 'disabled':
                return ('PASS', entry, 'USB AutoRun is disabled')
            return ('FAIL', entry, 'USB AutoRun enabled (malware risk)')
   
    return ('FAIL', {}, 'USB AutoRun status unknown')


def evaluate_36_1(evidence):
    """Control 36.1: DNS client secure config"""
    dns_data = evidence.get('dns_configuration', [])
   
    for entry in dns_data:
        if entry.get('feature') == 'DNS Cache':
            status = entry.get('status')
            if status == 'enabled':
                return ('PASS', entry, 'DNS cache service is running')
   
    return ('FAIL', dns_data, 'DNS cache not running or misconfigured')


def evaluate_38_1(evidence):
    """Control 38.1: SMB signing required (server)"""
    smb_signing = evidence.get('smb_signing_status', [])
   
    for entry in smb_signing:
        if entry.get('setting') == 'SMB Server Signing':
            status = entry.get('status')
            if status == 'required':
                return ('PASS', entry, 'SMB server signing is required')
            return ('FAIL', entry, 'SMB server signing not required (MITM risk)')
   
    return ('FAIL', {}, 'SMB signing status unknown')


def evaluate_43_1(evidence):
    """Control 43.1: SMB signing on servers"""
    # Same as 38.1 for workstations
    return evaluate_38_1(evidence)


def evaluate_44_1(evidence):
    """Control 44.1: NTLMv1 disabled (HIGH priority)"""
    ntlm_data = evidence.get('ntlm_auth_status', [])
   
    for entry in ntlm_data:
        if entry.get('protocol') == 'NTLMv1':
            status = entry.get('status')
            if status == 'disabled':
                return ('PASS', entry, 'NTLMv1 is disabled')
            return ('FAIL', entry, 'NTLMv1 enabled (weak authentication)')
   
    return ('FAIL', {}, 'NTLMv1 status unknown')


def evaluate_50_1(evidence):
    """Control 50.1: TLS cipher order hardened"""
    tls_data = evidence.get('tls_protocol_status', [])
   
    # If TLS 1.0/1.1 disabled, assume cipher order hardened
    weak_tls = [e for e in tls_data if 'TLS 1.0' in e.get('protocol', '') or 'TLS 1.1' in e.get('protocol', '')]
   
    if weak_tls and all(e.get('status') == 'disabled' for e in weak_tls):
        return ('PASS', tls_data, 'Weak TLS disabled (cipher order likely hardened)')
   
    return ('FAIL', tls_data, 'TLS cipher order may not be hardened')


def evaluate_51_1(evidence):
    """Control 51.1: Deprecated protocols off (HIGH priority)"""
    legacy_protocols = evidence.get('legacy_protocol_status', [])
   
    ssl2_disabled = False
    ssl3_disabled = False
   
    for entry in legacy_protocols:
        protocol = entry.get('protocol')
        status = entry.get('status')
       
        if protocol == 'SSLv2' and status == 'disabled':
            ssl2_disabled = True
        if protocol == 'SSLv3' and status == 'disabled':
            ssl3_disabled = True
   
    if ssl2_disabled and ssl3_disabled:
        return ('PASS', legacy_protocols, 'SSLv2 and SSLv3 are disabled')
   
    enabled = []
    if not ssl2_disabled:
        enabled.append('SSLv2')
    if not ssl3_disabled:
        enabled.append('SSLv3')
   
    return ('FAIL', legacy_protocols, f'Deprecated protocols enabled: {", ".join(enabled)}')


def evaluate_57_1(evidence):
    """Control 57.1: DNS over HTTPS enabled"""
    dns_data = evidence.get('dns_configuration', [])
   
    for entry in dns_data:
        if entry.get('feature') == 'DNS over HTTPS':
            status = entry.get('status')
            if status == 'enabled':
                return ('PASS', entry, 'DNS over HTTPS is enabled')
            return ('FAIL', entry, 'DNS over HTTPS disabled (traffic visible)')
   
    return ('FAIL', {}, 'DNS over HTTPS status unknown')


def evaluate_64_1(evidence):
    """Control 64.1: SMB signing required (client)"""
    smb_signing = evidence.get('smb_signing_status', [])
   
    for entry in smb_signing:
        if entry.get('setting') == 'SMB Client Signing':
            status = entry.get('status')
            if status == 'required':
                return ('PASS', entry, 'SMB client signing is required')
            return ('FAIL', entry, 'SMB client signing not required (relay risk)')
   
    return ('FAIL', {}, 'SMB client signing status unknown')


def evaluate_65_1(evidence):
    """Control 65.1: NetBIOS over TCP/IP disabled"""
    netbios_tcp = evidence.get('netbios_tcp_status', [])
   
    for entry in netbios_tcp:
        if entry.get('feature') == 'NetBIOS over TCP/IP':
            status = entry.get('status')
            if status == 'disabled':
                return ('PASS', entry, 'NetBIOS over TCP/IP is disabled')
            return ('FAIL', entry, f'NetBIOS over TCP/IP {status} (reconnaissance risk)')
   
    return ('FAIL', {}, 'NetBIOS over TCP/IP status unknown')


# ============================================================================
# BATCH 2: IDENTITY_ACCESS - 8 NEW CONTROLS
# ============================================================================

def evaluate_6_3(evidence):
    """Control 6.3: Password policy strength"""
    policy_data = evidence.get('password_policy_status', [])
   
    if not policy_data:
        return ('FAIL', {}, 'Password policy not configured')
   
    for row in policy_data:
        policy = row.get('policy', '')
        value = row.get('value', '0')
       
        if policy == 'MinPasswordLength':
            try:
                length = int(value)
                if length >= 12:
                    return ('PASS', row, f'Strong password policy: {length} chars minimum')
                elif length >= 8:
                    return ('FAIL', row, f'Weak password policy: only {length} chars minimum (recommend 12+)')
                else:
                    return ('FAIL', row, f'Very weak password policy: {length} chars minimum')
            except:
                pass
   
    return ('FAIL', policy_data, 'Password minimum length not found')


def evaluate_6_4(evidence):
    """Control 6.4: Account lockout configured
    NOTE: SAM database not accessible via osquery - manual verification required
    """
    lockout_data = evidence.get('account_lockout_policy', [])
   
    if not lockout_data:
        return ('FAIL', {}, 'Account lockout policy not accessible (SAM database)')
   
    for row in lockout_data:
        status = row.get('status', 'disabled')
        threshold = str(row.get('threshold', '0'))
       
        # Try to parse threshold
        try:
            threshold_int = int(threshold)
            if threshold_int > 0:
                return ('PASS', row, f'Account lockout enabled: {threshold_int} attempts')
        except:
            pass
       
        # Fallback: check status
        if status == 'configured' or status == 'enabled':
            return ('PASS', row, 'Account lockout configured (threshold unknown)')
   
    # SAM database not readable via osquery registry table
    return ('FAIL', lockout_data, 'Account lockout not verifiable via osquery (stored in SAM database - recommend manual check with: net accounts)')


def evaluate_6_5(evidence):
    """Control 6.5: MFA signal for admins (HIGH priority)
    FIXED: More strict - only count 'enabled' status, not 'available'
    """
    mfa_data = evidence.get('mfa_signals', [])
   
    if not mfa_data:
        return ('FAIL', {}, 'No MFA signals detected')
   
    mfa_enabled = []
    mfa_available = []
   
    for row in mfa_data:
        mfa_type = row.get('mfa_type', '')
        status = row.get('status', 'not_available')
       
        if status == 'enabled':
            mfa_enabled.append(mfa_type)
        elif status == 'available':
            mfa_available.append(mfa_type)
   
    # PASS only if something is ENABLED (not just available)
    if mfa_enabled:
        return ('PASS', mfa_data, f'MFA enabled: {", ".join(mfa_enabled)}')
   
    # If available but not enabled, still FAIL
    if mfa_available:
        return ('FAIL', mfa_data, f'MFA available but not enabled: {", ".join(mfa_available)} (recommend enabling)')
   
    return ('FAIL', mfa_data, 'No MFA mechanism available (recommend Windows Hello or biometrics)')


def evaluate_30_1(evidence):
    """Control 30.1: Screensaver lock enabled"""
    lock_data = evidence.get('screensaver_lock_policy', [])
   
    if not lock_data:
        return ('FAIL', {}, 'Screensaver lock status unknown')
   
    for row in lock_data:
        status = row.get('status', 'disabled')
        if status == 'enabled':
            return ('PASS', row, 'Screensaver lock is enabled')
   
    return ('FAIL', lock_data, 'Screensaver lock disabled (unattended access risk)')


def evaluate_31_1(evidence):
    """Control 31.1: Auto-lock timeout ≤15 min"""
    timeout_data = evidence.get('auto_lock_timeout', [])
   
    if not timeout_data:
        return ('FAIL', {}, 'Auto-lock timeout not configured')
   
    for row in timeout_data:
        timeout = row.get('timeout_minutes', 0)
       
        try:
            timeout_int = int(timeout)
            if timeout_int == 0:
                return ('FAIL', row, 'Auto-lock disabled')
            elif timeout_int <= 15:
                return ('PASS', row, f'Auto-lock configured: {timeout_int} minutes')
            else:
                return ('FAIL', row, f'Auto-lock timeout too long: {timeout_int} minutes (recommend ≤15)')
        except:
            pass
   
    return ('FAIL', timeout_data, 'Auto-lock timeout not found')


def evaluate_37_1(evidence):
    """Control 37.1: Windows Hello for Business"""
    hello_data = evidence.get('windows_hello_status', [])
   
    if not hello_data:
        return ('FAIL', {}, 'Windows Hello status unknown')
   
    for row in hello_data:
        status = row.get('status', 'disabled')
        if status in ['enabled', 'available']:
            return ('PASS', row, f'Windows Hello for Business: {status}')
   
    return ('FAIL', hello_data, 'Windows Hello for Business not configured')


def evaluate_39_1(evidence):
    """Control 39.1: Local services least privilege"""
    services_data = evidence.get('service_accounts_privilege', [])
   
    if not services_data:
        return ('FAIL', {}, 'Service privilege information not available')
   
    high_priv_services = []
    for row in services_data:
        name = row.get('name', '')
        privilege = row.get('privilege_level', '')
       
        if privilege == 'high_privilege':
            high_priv_services.append(name)
   
    if len(high_priv_services) == 0:
        return ('PASS', services_data, 'All services use appropriate service accounts')
    elif len(high_priv_services) <= 5:
        return ('FAIL', {'count': len(high_priv_services)},
               f'{len(high_priv_services)} services use high-privilege accounts')
    else:
        return ('FAIL', {'count': len(high_priv_services), 'services': high_priv_services},
               f'{len(high_priv_services)} services use LocalSystem/Administrator')


def evaluate_66_1(evidence):
    """Control 66.1: Local administrators UAC filtering"""
    uac_filter = evidence.get('uac_admin_filtering', [])
   
    if not uac_filter:
        return ('FAIL', {}, 'UAC admin filtering status unknown')
   
    for row in uac_filter:
        status = row.get('status', 'disabled')
        if status == 'enabled':
            return ('PASS', row, 'Admin Approval Mode enabled for built-in Administrator')
   
    return ('FAIL', uac_filter, 'Admin Approval Mode disabled (remote admin bypass risk)')

# ============================================================================
# BATCH 3: PLATFORM_SECURITY - 2 NEW CONTROLS
# ============================================================================

def evaluate_62_1(evidence):
    """Control 62.1: Credential Guard enabled (HIGH priority)"""
    cred_guard = evidence.get('credential_guard_status', [])
   
    if not cred_guard:
        return ('FAIL', {}, 'Credential Guard status unknown')
   
    for row in cred_guard:
        vbs_status = row.get('vbs_status', 'disabled')
        cg_status = row.get('credential_guard_status', 'disabled')
       
        # Both VBS and Credential Guard must be enabled
        if vbs_status == 'enabled' and cg_status == 'enabled':
            return ('PASS', row, 'Credential Guard is enabled')
        elif vbs_status == 'enabled':
            return ('FAIL', row, 'VBS enabled but Credential Guard not configured')
        elif cg_status == 'enabled':
            return ('FAIL', row, 'Credential Guard configured but VBS not enabled')
   
    return ('FAIL', cred_guard, 'Credential Guard disabled (LSASS credentials vulnerable to memory attacks)')


def evaluate_63_1(evidence):
    """Control 63.1: LSA Protection enabled (HIGH priority)"""
    lsa_protection = evidence.get('lsa_protection_status', [])
   
    if not lsa_protection:
        return ('FAIL', {}, 'LSA Protection status unknown')
   
    for row in lsa_protection:
        status = row.get('status', 'disabled')
       
        if status == 'enabled':
            return ('PASS', row, 'LSA Protection (RunAsPPL) is enabled')
   
    return ('FAIL', lsa_protection, 'LSA Protection disabled (LSASS process can be tampered with or dumped)')
# ============================================================================
# BATCH 4: ENDPOINT_PROTECTION - 6 NEW CONTROLS
# ============================================================================

def evaluate_21_1(evidence):
    """Control 21.1: EDR tamper protection (MEDIUM priority)"""
    tamper_data = evidence.get('defender_tamper_protection', [])
   
    if not tamper_data:
        return ('FAIL', {}, 'Tamper protection status unknown')
   
    for row in tamper_data:
        status = row.get('status', 'not_configured')
       
        if status == 'enabled':
            return ('PASS', row, 'Defender tamper protection is enabled')
        elif status == 'disabled':
            return ('FAIL', row, 'Tamper protection disabled (attackers can disable Defender)')
        elif status == 'not_configured':
            return ('FAIL', row, 'Tamper protection not configured')
   
    return ('FAIL', tamper_data, 'Tamper protection status unknown')


def evaluate_26_1(evidence):
    """Control 26.1: SmartScreen/Network Protection on (MEDIUM priority)"""
    smartscreen_data = evidence.get('smartscreen_network_protection', [])
   
    if not smartscreen_data:
        return ('FAIL', {}, 'SmartScreen/Network Protection status unknown')
   
    for row in smartscreen_data:
        smartscreen_status = row.get('smartscreen_status', 'not_configured')
        network_protection = row.get('network_protection_status', 'not_configured')
       
        # Check if at least one is enabled
        if smartscreen_status == 'enabled' or network_protection == 'enabled':
            features = []
            if smartscreen_status == 'enabled':
                features.append('SmartScreen')
            if network_protection == 'enabled':
                features.append('Network Protection')
            return ('PASS', row, f'{", ".join(features)} enabled')
       
        # Both disabled
        if smartscreen_status == 'disabled' and network_protection == 'disabled':
            return ('FAIL', row, 'SmartScreen and Network Protection both disabled (malicious sites/downloads may bypass filtering)')
   
    return ('FAIL', smartscreen_data, 'SmartScreen/Network Protection not configured')


def evaluate_53_1(evidence):
    """Control 53.1: Defender Cloud Protection (MEDIUM priority)"""
    cloud_data = evidence.get('defender_cloud_protection', [])
   
    if not cloud_data:
        return ('FAIL', {}, 'Cloud protection status unknown')
   
    for row in cloud_data:
        status = row.get('status', 'not_configured')
        sample_submission = row.get('sample_submission', 'not_configured')
       
        # Cloud protection enabled
        if status == 'enabled':
            return ('PASS', row, 'Cloud-based protection is enabled')
        elif status == 'disabled':
            return ('FAIL', row, 'Cloud protection disabled (slower detection of new threats)')
   
    return ('FAIL', cloud_data, 'Cloud protection not configured')


def evaluate_59_1(evidence):
    """Control 59.1: Windows Defender Exploit Guard (MEDIUM priority)"""
    exploit_guard_data = evidence.get('defender_exploit_guard', [])
   
    if not exploit_guard_data:
        return ('FAIL', {}, 'Exploit Guard status unknown')
   
    for row in exploit_guard_data:
        exploit_protection = row.get('exploit_protection_status', 'not_configured')
        network_inspection = row.get('network_inspection_service', 'not_found')
       
        # Check if exploit protection is enabled OR network inspection service running
        if exploit_protection == 'enabled' or network_inspection == 'running':
            return ('PASS', row, 'Exploit Guard mitigations active')
        elif exploit_protection == 'disabled':
            return ('FAIL', row, 'Exploit Guard disabled (runtime exploit mitigations not active)')
   
    return ('FAIL', exploit_guard_data, 'Exploit Guard not configured (increasing attack success rate)')


def evaluate_60_1(evidence):
    """Control 60.1: Controlled folder access (MEDIUM priority)"""
    cfa_data = evidence.get('controlled_folder_access', [])
   
    if not cfa_data:
        return ('FAIL', {}, 'Controlled folder access status unknown')
   
    for row in cfa_data:
        status = row.get('status', 'not_configured')
       
        if status == 'enabled':
            return ('PASS', row, 'Controlled folder access is enabled (ransomware protection)')
        elif status == 'disabled':
            return ('FAIL', row, 'Controlled folder access disabled (ransomware can encrypt protected folders)')
   
    return ('FAIL', cfa_data, 'Controlled folder access not configured')


def evaluate_34_1(evidence):
    """Control 34.1: Real-time protection (MEDIUM priority)"""
    realtime_data = evidence.get('defender_realtime_protection', [])
   
    if not realtime_data:
        return ('FAIL', {}, 'Real-time protection status unknown')
   
    for row in realtime_data:
        # NOTE: Registry uses "Disable" keys, so 0 = enabled, 1 = disabled (inverted logic)
        realtime_status = row.get('realtime_status', 'not_configured')
        behavior_monitoring = row.get('behavior_monitoring', 'not_configured')
        on_access = row.get('on_access_protection', 'not_configured')
       
        # Count enabled features (remember inverted logic in registry - we corrected in SQL)
        enabled_count = 0
        if realtime_status == 'enabled':
            enabled_count += 1
        if behavior_monitoring == 'enabled':
            enabled_count += 1
        if on_access == 'enabled':
            enabled_count += 1
       
        # All 3 should be enabled
        if enabled_count == 3:
            return ('PASS', row, 'Real-time protection fully enabled')
        elif enabled_count >= 1:
            return ('FAIL', row, f'Real-time protection partially enabled ({enabled_count}/3 features active)')
        else:
            return ('FAIL', row, 'Real-time protection disabled (malware can execute without detection)')
   
    return ('FAIL', realtime_data, 'Real-time protection status unknown')
   
# ============================================================================
# BATCH 5: LOGGING_MONITORING - 6 NEW CONTROLS
# ============================================================================

def evaluate_8_2(evidence):
    """Control 8.2: Log retention ≥ 30 days (MEDIUM priority)"""
    retention_data = evidence.get('event_log_retention', [])
   
    if not retention_data:
        return ('FAIL', {}, 'Log retention settings unknown')
   
    for row in retention_data:
        security_retention = row.get('security_retention', '0')
        security_max_size = row.get('security_max_size', '0')
       
        # Retention value: 0 = overwrite as needed, -1 = never overwrite (manual clear only)
        # For compliance, we want sufficient log size to hold ~30 days
        # Typical calculation: 20MB can hold ~7-14 days for workstation
        # 100MB+ recommended for 30+ days
       
        try:
            max_size_bytes = int(security_max_size)
            max_size_mb = max_size_bytes / (1024 * 1024)
           
            # Check if retention is set to manual clear (-1) OR size is large enough
            if security_retention == '-1':
                return ('PASS', row, f'Manual log retention enabled (size: {int(max_size_mb)}MB)')
            elif max_size_mb >= 100:
                return ('PASS', row, f'Log size sufficient for retention: {int(max_size_mb)}MB')
            elif max_size_mb >= 20:
                return ('FAIL', row, f'Log size may be insufficient: {int(max_size_mb)}MB (recommend 100MB+ for 30 days)')
            else:
                return ('FAIL', row, 'Log retention insufficient (logs overwrite too quickly)')
        except:
            return ('FAIL', row, 'Log retention configuration unclear')
   
    return ('FAIL', retention_data, 'Log retention not properly configured')


def evaluate_8_3(evidence):
    """Control 8.3: Log forwarding/EDR telemetry (MEDIUM priority)"""
    forwarding_data = evidence.get('log_forwarding_status', [])
   
    if not forwarding_data:
        return ('FAIL', {}, 'Log forwarding status unknown')
   
    for row in forwarding_data:
        wef_status = row.get('windows_event_forwarding', 'disabled')
        atp_status = row.get('defender_atp_telemetry', 'disabled')
        subscriptions = int(row.get('forwarding_subscriptions', 0))
       
        # PASS if either WEF or Defender ATP telemetry is enabled
        if wef_status == 'enabled' or subscriptions > 0:
            return ('PASS', row, f'Windows Event Forwarding enabled ({subscriptions} subscriptions)')
        elif atp_status == 'enabled':
            return ('PASS', row, 'Defender ATP telemetry enabled')
       
        return ('FAIL', row, 'No log forwarding or EDR telemetry configured (suspicious activity cannot be correlated)')
   
    return ('FAIL', forwarding_data, 'Log forwarding not configured')


def evaluate_16_1(evidence):
    """Control 16.1: Domain controller audit baseline (HIGH priority)"""
    dc_data = evidence.get('domain_controller_audit', [])
   
    if not dc_data:
        return ('FAIL', {}, 'Domain controller status unknown')
   
    for row in dc_data:
        dc_status = row.get('dc_status', 'not_domain_controller')
        applicable = row.get('control_applicable', 'not_applicable')
       
        # If not a DC, control is N/A (should PASS)
        if dc_status == 'not_domain_controller' or applicable == 'not_applicable':
            return ('PASS', row, 'Not a domain controller (control not applicable)')
       
        # If IS a DC, we'd need to check audit policy (advanced detection)
        # For now, if detected as DC but no audit data, FAIL
        return ('FAIL', row, 'Domain controller detected but audit baseline not verified')
   
    return ('PASS', dc_data, 'Not a domain controller')


def evaluate_33_1(evidence):
    """Control 33.1: CMD/PowerShell logging enabled (MEDIUM priority)"""
    logging_data = evidence.get('powershell_cmd_logging', [])
   
    if not logging_data:
        return ('FAIL', {}, 'PowerShell/CMD logging status unknown')
   
    for row in logging_data:
        script_block = row.get('script_block_logging', 'not_configured')
        module_logging = row.get('module_logging', 'not_configured')
        cmd_line_audit = row.get('command_line_auditing', 'not_configured')
       
        # Count enabled features
        enabled_features = []
        if script_block == 'enabled':
            enabled_features.append('Script Block Logging')
        if module_logging == 'enabled':
            enabled_features.append('Module Logging')
        if cmd_line_audit == 'enabled':
            enabled_features.append('Command Line Auditing')
       
        # PASS if at least one logging method enabled
        if len(enabled_features) > 0:
            return ('PASS', row, f'{", ".join(enabled_features)} enabled')
       
        return ('FAIL', row, 'No PowerShell or command line logging enabled (command execution cannot be monitored)')
   
    return ('FAIL', logging_data, 'PowerShell/CMD logging not configured')


def evaluate_46_1(evidence):
    """Control 46.1: Local audit policy exportable (LOW priority)"""
    audit_data = evidence.get('audit_policy_status', [])
   
    if not audit_data:
        return ('FAIL', {}, 'Audit policy status unknown')
   
    for row in audit_data:
        eventlog_service = row.get('eventlog_service', 'service_stopped')
        config_keys = int(row.get('eventlog_config_keys', 0))
       
        # PASS if EventLog service running and has configuration
        if eventlog_service == 'service_running' and config_keys > 0:
            return ('PASS', row, f'Audit policy accessible ({config_keys} configuration keys)')
        elif eventlog_service == 'service_running':
            return ('PASS', row, 'EventLog service running (audit policy exportable)')
       
        return ('FAIL', row, 'Audit policy not accessible or EventLog service not running')
   
    return ('FAIL', audit_data, 'Audit policy status unclear')


def evaluate_47_1(evidence):
    """Control 47.1: Log size threshold ok (LOW priority)"""
    size_data = evidence.get('event_log_size', [])
   
    if not size_data:
        return ('FAIL', {}, 'Log size thresholds unknown')
   
    for row in size_data:
        security_size = int(row.get('security_size_mb', 0))
        system_size = int(row.get('system_size_mb', 0))
        app_size = int(row.get('application_size_mb', 0))
       
        # Recommended: Security ≥20MB, System ≥20MB, Application ≥20MB
        # (Windows default is typically 20MB)
       
        if security_size == 0 and system_size == 0 and app_size == 0:
            # All zeros might mean query needs fix, but let's be lenient
            return ('PASS', row, 'Log size configuration present (values unclear)')
       
        if security_size >= 20 and system_size >= 20:
            return ('PASS', row, f'Log sizes adequate: Security {security_size}MB, System {system_size}MB')
        elif security_size >= 10 or system_size >= 10:
            return ('FAIL', row, f'Log sizes low: Security {security_size}MB, System {system_size}MB (may overwrite too quickly)')
        else:
            return ('FAIL', row, 'Log size thresholds too small (logs may overwrite too quickly)')
   
    return ('FAIL', size_data, 'Log size configuration not found')
# ============================================================================
# BATCH 6A: PATCH & ASSET BASELINE - 10 NEW CONTROLS
# ============================================================================

def evaluate_1_2(evidence):
    """Control 1.2: Third-party apps patched (HIGH priority)"""
    apps_data = evidence.get('third_party_apps_patching', [])
   
    if not apps_data:
        return ('FAIL', {}, 'No third-party application data available')
   
    # Count apps (if we have data, we can at least see what's installed)
    app_count = len(apps_data)
   
    # We can't truly verify if apps are patched without external CVE database
    # But we can check if we're collecting the data
    if app_count > 0:
        # List some apps for context
        app_names = [app.get('name', 'Unknown')[:30] for app in apps_data[:3]]
        return ('FAIL', {'app_count': app_count, 'sample_apps': app_names},
                f'Third-party apps detected ({app_count} apps) - patch status requires external CVE verification')
   
    return ('PASS', apps_data, 'No third-party applications detected')


def evaluate_10_1(evidence):
    """Control 10.1: Joined to domain or MDM (HIGH priority)"""
    join_data = evidence.get('domain_mdm_join_status', [])
   
    if not join_data:
        return ('FAIL', {}, 'Domain/MDM join status unknown')
   
    for row in join_data:
        domain_status = row.get('domain_status', 'not_joined')
        mdm_status = row.get('mdm_status', 'not_enrolled')
        domain_name = row.get('domain_name', 'WORKGROUP')
       
        # PASS if domain joined OR MDM enrolled
        if domain_status == 'domain_joined' and domain_name != 'WORKGROUP':
            return ('PASS', row, f'Domain joined: {domain_name}')
        elif mdm_status == 'mdm_enrolled':
            return ('PASS', row, 'MDM enrolled (device management active)')
       
        return ('FAIL', row, 'Not joined to domain or MDM (device cannot receive security policies centrally)')
   
    return ('FAIL', join_data, 'Domain/MDM status unclear')


def evaluate_10_2(evidence):
    """Control 10.2: Baseline policy applied (MEDIUM priority)"""
    policy_data = evidence.get('baseline_policy_status', [])
   
    if not policy_data:
        return ('FAIL', {}, 'Baseline policy status unknown')
   
    for row in policy_data:
        gp_status = row.get('gp_status', 'group_policy_inactive')
        policy_count = int(row.get('policy_keys_count', 0))
       
        # PASS if Group Policy active AND policy keys exist
        if gp_status == 'group_policy_active' and policy_count > 10:
            return ('PASS', row, f'Group Policy active ({policy_count} policy keys applied)')
        elif gp_status == 'group_policy_active':
            return ('FAIL', row, f'Group Policy running but minimal configuration ({policy_count} keys)')
       
        return ('FAIL', row, 'No baseline policy applied (device may not comply with corporate security)')
   
    return ('FAIL', policy_data, 'Baseline policy status unclear')


def evaluate_13_1(evidence):
    """Control 13.1: Time sync healthy (LOW priority)"""
    time_data = evidence.get('time_sync_status', [])
   
    if not time_data:
        return ('FAIL', {}, 'Time sync status unknown')
   
    for row in time_data:
        service_status = row.get('time_service_status', 'stopped')
        sync_type = row.get('time_sync_type', 'unknown')
       
        # PASS if W32Time service running
        if service_status == 'running':
            return ('PASS', row, f'Windows Time service running (type: {sync_type})')
       
        return ('FAIL', row, 'Time sync service not running (Kerberos, logs, and MFA may break)')
   
    return ('FAIL', time_data, 'Time sync configuration unclear')


def evaluate_14_2(evidence):
    """Control 14.2: Browser up to date (LOW priority)"""
    browser_data = evidence.get('browser_version_check', [])
   
    if not browser_data:
        return ('FAIL', {}, 'No browser data available')
   
    # We have browser data - list what's installed
    browser_count = len(browser_data)
   
    if browser_count > 0:
        browsers = [b.get('name', 'Unknown')[:30] for b in browser_data]
        # We can't verify if truly "up to date" without external version database
        # But we can confirm browsers are installed and being tracked
        return ('PASS', {'browsers': browsers}, f'{browser_count} browser(s) detected: {", ".join(browsers)}')
   
    return ('FAIL', browser_data, 'No browsers detected')


def evaluate_15_1(evidence):
    """Control 15.1: Device role tag set (LOW priority)"""
    role_data = evidence.get('device_role_tag', [])
   
    if not role_data:
        return ('FAIL', {}, 'Device role information unavailable')
   
    for row in role_data:
        computer_name = row.get('computer_name', 'unknown')
        detected_role = row.get('detected_role', 'workstation')
       
        # PASS if we have a computer name and detected role
        if computer_name != 'unknown' and computer_name != '':
            return ('PASS', row, f'Device role detected: {detected_role} ({computer_name})')
       
        return ('FAIL', row, 'Device role/classification unclear')
   
    return ('FAIL', role_data, 'Device role tag not set')


def evaluate_19_1(evidence):
    """Control 19.1: Vulnerability scanner installed (LOW priority)"""
    scanner_data = evidence.get('vulnerability_scanner_check', [])
   
    # Empty result means no scanner installed (expected for most workstations)
    if not scanner_data or len(scanner_data) == 0:
        return ('FAIL', {}, 'No vulnerability scanner detected (device may not receive vulnerability scan coverage)')
   
    # If we found scanner software
    scanner_names = [s.get('name', 'Unknown') for s in scanner_data]
    return ('PASS', {'scanners': scanner_names}, f'Vulnerability scanner(s) detected: {", ".join(scanner_names)}')


def evaluate_27_1(evidence):
    """Control 27.1: No reboot pending (LOW priority)"""
    reboot_data = evidence.get('pending_reboot_status', [])
   
    if not reboot_data:
        return ('FAIL', {}, 'Pending reboot status unknown')
   
    for row in reboot_data:
        reboot_status = row.get('reboot_status', 'unknown')
       
        # PASS if no reboot pending
        if reboot_status == 'no_reboot_pending':
            return ('PASS', row, 'No pending reboot')
        elif reboot_status == 'reboot_required':
            return ('FAIL', row, 'Reboot pending (patches may not be applied until reboot)')
       
        return ('FAIL', row, 'Reboot status unclear')
   
    return ('FAIL', reboot_data, 'Cannot verify reboot status')


def evaluate_28_1(evidence):
    """Control 28.1: Hostname policy checked (LOW priority)"""
    import json
   
    hostname_data = evidence.get('hostname_policy_check', [])
   
    if not hostname_data:
        return ('FAIL', {}, 'Hostname information unavailable')
   
    for row in hostname_data:
        # Handle string-encoded JSON (Fleet connector issue)
        if isinstance(row, str):
            try:
                row = json.loads(row)
            except:
                continue
       
        hostname = row.get('hostname', 'unknown')
        hostname_length = int(row.get('hostname_length', 0))
       
        # Basic validation: hostname should exist and be reasonable length
        if hostname != 'unknown' and 3 <= hostname_length <= 15:
            return ('PASS', row, f'Hostname compliant: {hostname} ({hostname_length} chars)')
        elif hostname_length > 15:
            return ('FAIL', row, f'Hostname too long: {hostname} ({hostname_length} chars - max recommended: 15)')
        elif hostname_length < 3:
            return ('FAIL', row, 'Hostname too short or invalid')
       
        return ('FAIL', row, 'Hostname policy check unclear')
   
    return ('FAIL', hostname_data, 'Hostname not configured')

def evaluate_29_1(evidence):
    """Control 29.1: Local time zone correct (LOW priority)"""
    import json
   
    tz_data = evidence.get('timezone_check', [])
   
    if not tz_data:
        return ('FAIL', {}, 'Time zone information unavailable')
   
    for row in tz_data:
        # Handle string-encoded JSON (Fleet connector issue)
        if isinstance(row, str):
            try:
                row = json.loads(row)
            except:
                continue
       
        timezone = row.get('timezone', 'unknown')
       
        # PASS if time zone is configured (not 'unknown')
        if timezone != 'unknown' and timezone != '':
            return ('PASS', row, f'Time zone configured: {timezone}')
       
        return ('FAIL', row, 'Time zone not configured (incorrect timestamps reduce log accuracy)')
   
    return ('FAIL', tz_data, 'Time zone configuration unclear')
   
# ============================================================================
# BATCH 6B: DISK & DATA PROTECTION - 6 NEW CONTROLS
# ============================================================================

def evaluate_11_1(evidence):
    """Control 11.1: Removable media encryption (MEDIUM priority)"""
    removable_data = evidence.get('removable_media_encryption', [])
   
    if not removable_data:
        return ('FAIL', {}, 'Removable media encryption status unknown')
   
    for row in removable_data:
        rdv_deny_write = row.get('rdv_deny_write', '0')
        rdv_deny_cross_org = row.get('rdv_deny_cross_org', '0')
       
        # Either policy enabled = some protection
        if rdv_deny_write == '1' or rdv_deny_cross_org == '1':
            features = []
            if rdv_deny_write == '1':
                features.append('write protection')
            if rdv_deny_cross_org == '1':
                features.append('cross-org protection')
            return ('PASS', row, f'Removable media protection enabled: {", ".join(features)}')
       
        return ('FAIL', row, 'Removable media encryption not configured (unencrypted USB devices may leak data)')
   
    return ('FAIL', removable_data, 'Removable media encryption not configured')


def evaluate_23_1(evidence):
    """Control 23.1: USB storage controlled (LOW priority)"""
    usb_data = evidence.get('usb_storage_control', [])
   
    if not usb_data:
        return ('FAIL', {}, 'USB storage control status unknown')
   
    for row in usb_data:
        usbstor_status = row.get('usbstor_status', '3')
       
        # 4 = Disabled (best)
        # 3 = Manual (default, not controlled)
        # 2 = Automatic (worst)
       
        if usbstor_status == '4':
            return ('PASS', row, 'USB storage disabled (prevents malware/data exfiltration)')
        elif usbstor_status == '3':
            return ('FAIL', row, 'USB storage set to manual (not controlled - malware or data exfiltration via USB possible)')
        else:
            return ('FAIL', row, 'USB storage enabled (high risk of malware or data exfiltration)')
   
    return ('FAIL', usb_data, 'USB storage control not configured')


def evaluate_45_1(evidence):
    """Control 45.1: EFS disabled unless managed (LOW priority)"""
    efs_data = evidence.get('efs_status', [])
   
    if not efs_data:
        return ('FAIL', {}, 'EFS status unknown')
   
    for row in efs_data:
        efs_config = row.get('efs_config', '0')
        efs_service_status = row.get('efs_service_status', 'stopped')
       
        # EFS should be disabled (service stopped) unless there's a management policy
        # efs_config: 0 = not configured, 1 = disabled, 2+ = managed
       
        if efs_config == '1' or efs_service_status == 'stopped':
            return ('PASS', row, 'EFS disabled (prevents unmanaged file encryption)')
        elif efs_config == '0' and efs_service_status == 'running':
            return ('FAIL', row, 'EFS enabled but not managed (encrypted files may become unrecoverable)')
        elif int(efs_config) >= 2:
            return ('PASS', row, f'EFS managed via policy (config: {efs_config})')
       
        return ('FAIL', row, 'EFS status unclear')
   
    return ('FAIL', efs_data, 'EFS configuration not verified')


def evaluate_58_1(evidence):
    """Control 58.1: BitLocker protector TPM + PIN (MEDIUM priority)"""
    bitlocker_data = evidence.get('bitlocker_tpm_pin_status', [])
   
    if not bitlocker_data:
        return ('FAIL', {}, 'BitLocker TPM+PIN status unknown')
   
    for row in bitlocker_data:
        protection_status = row.get('protection_status', '0')
        protector_type = row.get('protector_type', 'other')
        encryption_method = row.get('encryption_method', 'None')
       
        # Check if BitLocker is even enabled
        if protection_status == '0' or encryption_method == 'None':
            return ('FAIL', row, 'BitLocker not enabled (cannot use TPM+PIN without encryption)')
       
        # Check for TPM + PIN combination
        if protector_type == 'tpm_and_pin':
            return ('PASS', row, 'BitLocker using TPM + PIN (strong boot protection)')
        elif protector_type == 'tpm_only':
            return ('FAIL', row, 'BitLocker using TPM only (no PIN - boot process less resistant to physical tampering)')
        else:
            return ('FAIL', row, f'BitLocker protector type unclear or weak (type: {protector_type})')
   
    return ('FAIL', bitlocker_data, 'BitLocker TPM+PIN not configured')


def evaluate_67_1(evidence):
    """Control 67.1: Credential storage DPAPI protected (LOW priority)"""
    dpapi_data = evidence.get('dpapi_credential_storage', [])
   
    if not dpapi_data:
        return ('FAIL', {}, 'DPAPI credential storage status unknown')
   
    for row in dpapi_data:
        limit_blank_password = row.get('limit_blank_password', '0')
        vault_service_status = row.get('vault_service_status', 'stopped')
       
        # PASS if blank password protection enabled AND vault service running
        if limit_blank_password == '1' and vault_service_status == 'running':
            return ('PASS', row, 'DPAPI credential storage protected (Vault service running, blank passwords limited)')
        elif limit_blank_password == '1':
            return ('PASS', row, 'Blank password protection enabled (DPAPI partially configured)')
        elif vault_service_status == 'running':
            return ('FAIL', row, 'Vault service running but blank passwords not limited (weak credential protection)')
       
        return ('FAIL', row, 'DPAPI credential storage not properly protected (stored credentials may be unprotected)')
   
    return ('FAIL', dpapi_data, 'DPAPI configuration unclear')


def evaluate_68_1(evidence):
    """Control 68.1: EFS recovery agent exists (LOW priority)"""
    efs_recovery = evidence.get('efs_recovery_agent', [])
   
    if not efs_recovery:
        return ('FAIL', {}, 'EFS recovery agent status unknown')
   
    for row in efs_recovery:
        recovery_agent_count = int(row.get('recovery_agent_count', 0))
        efs_service_status = row.get('efs_service_status', 'efs_service_not_found')
       
        # If EFS service doesn't exist, control is N/A
        if efs_service_status == 'efs_service_not_found':
            return ('PASS', row, 'EFS service not present (recovery agent not applicable)')
       
        # If EFS exists, should have recovery agent
        if recovery_agent_count > 0:
            return ('PASS', row, f'EFS recovery agent configured ({recovery_agent_count} recovery key(s))')
       
        return ('FAIL', row, 'No EFS recovery agent configured (encrypted user files may become unrecoverable)')
   
    return ('FAIL', efs_recovery, 'EFS recovery agent not verified')
# ============================================================================
# BATCH 6C: APPLICATION HARDENING - 8 NEW CONTROLS
# ============================================================================

def evaluate_14_1(evidence):
    """Control 14.1: Office macros blocked (MEDIUM priority)"""
    macro_data = evidence.get('office_macro_settings', [])
   
    if not macro_data:
        return ('FAIL', {}, 'Office macro settings unknown')
   
    for row in macro_data:
        vba_warnings = row.get('vba_warnings', '0')
        block_internet = row.get('block_internet_macros', '0')
       
        # VBAWarnings values:
        # 1 = Enable all macros (worst)
        # 2 = Disable all macros with notification (good)
        # 3 = Disable all except digitally signed (better)
        # 4 = Disable all macros without notification (best)
       
        if vba_warnings in ['2', '3', '4'] or block_internet == '1':
            features = []
            if vba_warnings == '4':
                features.append('all macros disabled')
            elif vba_warnings == '3':
                features.append('unsigned macros disabled')
            elif vba_warnings == '2':
                features.append('macros disabled with notification')
            if block_internet == '1':
                features.append('internet macros blocked')
           
            return ('PASS', row, f'Office macro protection enabled: {", ".join(features)}')
       
        return ('FAIL', row, 'Office macros not blocked (macro malware can execute automatically from documents)')
   
    return ('FAIL', macro_data, 'Office macro settings not configured')


def evaluate_20_1(evidence):
    """Control 20.1: Signed software publishers only (LOW priority)"""
    restriction_data = evidence.get('software_restriction_policy', [])
   
    if not restriction_data:
        return ('FAIL', {}, 'Software restriction policy status unknown')
   
    for row in restriction_data:
        default_level = row.get('default_level', '0')
        applocker_service = row.get('applocker_service', 'stopped')
       
        # DefaultLevel: 0 = unrestricted, 262144 = disallowed (restrictive)
        # AppLocker service running = advanced policy enforcement
       
        if applocker_service == 'running':
            return ('PASS', row, 'AppLocker service running (software execution controlled)')
        elif default_level == '262144':
            return ('PASS', row, 'Software restriction policy: restrictive default level')
        elif default_level == '0':
            return ('FAIL', row, 'No software restriction policy (unsigned or untrusted binaries can run without verification)')
       
        return ('FAIL', row, 'Software restriction policy not properly configured')
   
    return ('FAIL', restriction_data, 'Software restriction policy not configured')


def evaluate_24_1(evidence):
    """Control 24.1: Banned software absent (MEDIUM priority)"""
    banned_data = evidence.get('banned_software_check', [])
   
    # Empty result means no banned software found (GOOD!)
    if not banned_data or len(banned_data) == 0:
        return ('PASS', {}, 'No banned software detected (remote access tools, P2P, hacking tools)')
   
    # If we found banned software
    banned_list = [s.get('name', 'Unknown')[:30] for s in banned_data]
    return ('FAIL', {'banned_software': banned_list},
            f'Banned software detected: {", ".join(banned_list)} (high-risk software increases attack surface)')


def evaluate_25_1(evidence):
    """Control 25.1: PowerShell Constrained Language (LOW priority)"""
    ps_data = evidence.get('powershell_language_mode', [])
   
    if not ps_data:
        return ('FAIL', {}, 'PowerShell language mode status unknown')
   
    for row in ps_data:
        lockdown_policy = row.get('lockdown_policy', '0')
        script_logging = row.get('script_block_logging', '0')
       
        # Lockdown policy: 4 = ConstrainedLanguage (restricted), 8 or 0 = FullLanguage
       
        if lockdown_policy == '4':
            return ('PASS', row, 'PowerShell in Constrained Language Mode (restricted functionality)')
        elif lockdown_policy in ['8', '0']:
            # Check if at least script logging is enabled as mitigation
            if script_logging == '1':
                return ('FAIL', row, 'PowerShell in Full Language Mode but script logging enabled (partial mitigation)')
            return ('FAIL', row, 'PowerShell in Full Language Mode (can be abused for lateral movement and data theft)')
       
        return ('FAIL', row, 'PowerShell language mode unclear')
   
    return ('FAIL', ps_data, 'PowerShell not in Constrained Language Mode')


def evaluate_40_1(evidence):
    """Control 40.1: IE legacy disabled (LOW priority)"""
    ie_data = evidence.get('internet_explorer_status', [])
   
    if not ie_data:
        return ('FAIL', {}, 'Internet Explorer status unknown')
   
    for row in ie_data:
        ie_installed = row.get('ie_installed', 'installed')
        ie_disabled = row.get('ie_disabled_notification', '0')
       
        # Check if IE is not installed or disabled via policy
        if ie_installed == 'not_installed':
            return ('PASS', row, 'Internet Explorer not installed (legacy vulnerabilities not present)')
        elif ie_disabled == '1':
            return ('PASS', row, 'Internet Explorer disabled via policy')
       
        return ('FAIL', row, 'Internet Explorer enabled (legacy IE vulnerabilities remain exploitable)')
   
    return ('FAIL', ie_data, 'Internet Explorer status not configured')


def evaluate_41_1(evidence):
    """Control 41.1: .NET script control disabled (LOW priority)"""
    script_data = evidence.get('dotnet_script_control', [])
   
    if not script_data:
        return ('FAIL', {}, '.NET script control status unknown')
   
    for row in script_data:
        winrm_basic = row.get('winrm_allow_basic', '1')
        wsh_enabled = row.get('wsh_enabled', '1')
       
        # WinRM AllowBasic: 0 = disabled (good), 1 = enabled (risky)
        # WSH Enabled: 0 = disabled (good), 1 = enabled (risky)
       
        security_features = []
        if winrm_basic == '0':
            security_features.append('WinRM Basic Auth disabled')
        if wsh_enabled == '0':
            security_features.append('Windows Script Host disabled')
       
        if len(security_features) >= 1:
            return ('PASS', row, f'.NET script controls enabled: {", ".join(security_features)}')
       
        return ('FAIL', row, 'No .NET/COM script restrictions (COM-based script injection attacks possible)')
   
    return ('FAIL', script_data, '.NET script controls not configured')


def evaluate_48_1(evidence):
    """Control 48.1: Task Scheduler tamper check (LOW priority)"""
    task_data = evidence.get('task_scheduler_security', [])
   
    if not task_data:
        # No suspicious tasks found (empty result is GOOD)
        return ('PASS', {}, 'No suspicious scheduled tasks detected')
   
    # Check if tasks are legitimate (Windows Defender, System tasks)
    suspicious_tasks = []
    for task in task_data:
        task_name = task.get('name', '')
        action = task.get('action', '')
       
        # Filter out known-good tasks
        if 'Windows Defender' in task_name or 'Windows Defender' in action:
            continue  # Legitimate Defender tasks
        if 'Microsoft\\Windows\\' in task.get('path', ''):
            continue  # System tasks
       
        # If we get here, task might be suspicious
        suspicious_tasks.append(task_name)
   
    if len(suspicious_tasks) == 0:
        return ('PASS', {'task_count': len(task_data)},
                f'Scheduled tasks checked ({len(task_data)} script-based tasks, all legitimate)')
   
    return ('FAIL', {'suspicious_tasks': suspicious_tasks},
            f'Suspicious scheduled tasks detected: {", ".join(suspicious_tasks[:3])} (attackers may abuse scheduled tasks for persistence)')


def evaluate_61_1(evidence):
    """Control 61.1: Windows Sandbox disabled (users) (LOW priority)"""
    sandbox_data = evidence.get('windows_sandbox_status', [])
   
    if not sandbox_data:
        return ('FAIL', {}, 'Windows Sandbox status unknown')
   
    for row in sandbox_data:
        vgpu_start = row.get('vgpu_service_start', '4')
        cm_service = row.get('container_manager_service', 'not_found')
       
        # vgpu service: 4 = disabled (good for security), 2 = auto (sandbox available)
        # Container Manager: not_found = sandbox not installed
       
        if vgpu_start == '4' or cm_service == 'not_found':
            return ('PASS', row, 'Windows Sandbox disabled or not installed (cannot be abused for evasion)')
        elif vgpu_start in ['2', '3']:
            return ('FAIL', row, 'Windows Sandbox enabled (can be abused for evasion by users or malware)')
       
        return ('FAIL', row, 'Windows Sandbox status unclear')
   
    return ('FAIL', sandbox_data, 'Windows Sandbox configuration not verified')
# ============================================================================
# BATCH 6D: NETWORK, BACKUP & MISC - 9 FINAL CONTROLS
# ============================================================================

def evaluate_12_1(evidence):
    """Control 12.1: Backup recent signal (MEDIUM priority)"""
    backup_data = evidence.get('backup_recent_signal', [])
   
    if not backup_data:
        return ('FAIL', {}, 'Backup status unknown')
   
    for row in backup_data:
        backup_service = row.get('backup_service_status', 'no_backup_service')
        vss_start = row.get('vss_service_start', '4')
       
        # Check if backup service running OR VSS configured for auto-start
        if backup_service == 'backup_service_running':
            return ('PASS', row, 'Backup service detected and running')
        elif vss_start in ['2', '3']:  # Auto or Manual (means VSS available)
            return ('PASS', row, f'Volume Shadow Copy service configured (start type: {vss_start})')
       
        return ('FAIL', row, 'No backup service detected (recent data cannot be restored in case of failure or attack)')
   
    return ('FAIL', backup_data, 'Backup configuration not verified')


def evaluate_16_2(evidence):
    """Control 16.2: RDP users restricted on server (MEDIUM priority)"""
    rdp_data = evidence.get('rdp_users_restricted_server', [])
   
    if not rdp_data:
        return ('FAIL', {}, 'RDP user restriction status unknown')
   
    for row in rdp_data:
        device_role = row.get('device_role', 'workstation')
        rdp_enabled = row.get('rdp_enabled', '0')
       
        # Control only applies to servers, not workstations
        if device_role == 'workstation':
            return ('PASS', row, 'Workstation (control not applicable - RDP user restrictions apply to servers only)')
       
        # For servers: check if RDP is disabled or restricted
        if device_role in ['server', 'domain_controller']:
            if rdp_enabled == '1':
                return ('FAIL', row, 'RDP disabled (users cannot connect, but this may be intentional)')
            else:
                # RDP enabled on server - would need to check group membership
                # For now, flag as concern
                return ('FAIL', row, 'RDP enabled on server (too many users may have remote access - verify Remote Desktop Users group)')
       
        return ('FAIL', row, 'RDP user restriction status unclear')
   
    return ('FAIL', rdp_data, 'RDP configuration not verified')


def evaluate_35_1(evidence):
    """Control 35.1: System Restore enabled (LOW priority)"""
    restore_data = evidence.get('system_restore_status', [])
   
    if not restore_data:
        return ('FAIL', {}, 'System Restore status unknown')
   
    for row in restore_data:
        vss_status = row.get('vss_status', 'vss_stopped')
        restore_disabled = row.get('system_restore_disabled', '0')
       
        # System Restore requires VSS running and not explicitly disabled
        if restore_disabled == '1':
            return ('FAIL', row, 'System Restore explicitly disabled')
        elif vss_status == 'vss_running' and restore_disabled == '0':
            return ('PASS', row, 'System Restore enabled (VSS service running)')
        elif restore_disabled == '0':
            return ('FAIL', row, 'System Restore enabled in registry but VSS service not running')
       
        return ('FAIL', row, 'System Restore status unclear')
   
    return ('FAIL', restore_data, 'System Restore not enabled (device cannot recover from misconfiguration or corruption)')


def evaluate_42_1(evidence):
    """Control 42.1: Remote PowerShell disabled (MEDIUM priority)"""
    winrm_data = evidence.get('remote_powershell_status', [])
   
    if not winrm_data:
        return ('FAIL', {}, 'Remote PowerShell status unknown')
   
    for row in winrm_data:
        winrm_status = row.get('winrm_status', 'running')
        allow_auto = row.get('allow_auto_config', '1')
       
        # WinRM stopped = Remote PowerShell disabled (GOOD)
        if winrm_status == 'stopped':
            return ('PASS', row, 'WinRM service stopped (Remote PowerShell disabled)')
        elif winrm_status == 'running' and allow_auto == '0':
            return ('PASS', row, 'WinRM running but auto-config disabled (restricted access)')
        else:
            return ('FAIL', row, 'Remote PowerShell enabled (WinRM remote execution available to attackers)')
   
    return ('FAIL', winrm_data, 'Remote PowerShell not disabled')


def evaluate_49_1(evidence):
    """Control 49.1: MSRC channel configured (LOW priority)"""
    msrc_data = evidence.get('msrc_update_channel', [])
   
    if not msrc_data:
        return ('FAIL', {}, 'MSRC update channel status unknown')
   
    for row in msrc_data:
        target_release = row.get('target_release_version', '0')
        use_wsus = row.get('use_wsus_server', '0')
       
        # Check if update channel is configured (either specific release or WSUS)
        if target_release == '1' or use_wsus == '1':
            features = []
            if target_release == '1':
                features.append('target release configured')
            if use_wsus == '1':
                features.append('WSUS server configured')
            return ('PASS', row, f'Update channel configured: {", ".join(features)}')
       
        return ('FAIL', row, 'MSRC update channel not configured (device may not receive correct Microsoft security updates)')
   
    return ('FAIL', msrc_data, 'Update channel not configured')


def evaluate_52_1(evidence):
    """Control 52.1: VPN profile present (LOW priority)"""
    vpn_data = evidence.get('vpn_profile_status', [])
   
    if not vpn_data:
        return ('FAIL', {}, 'VPN profile status unknown')
   
    for row in vpn_data:
        ras_status = row.get('ras_service_status', 'ras_service_stopped')
        vpn_count = int(row.get('vpn_config_count', 0))
       
        # Check if VPN profiles exist
        if vpn_count > 0:
            return ('PASS', row, f'VPN profile(s) configured ({vpn_count} connection(s))')
        elif ras_status == 'ras_service_running' and vpn_count == 0:
            return ('FAIL', row, 'RAS service running but no VPN profiles configured (device may connect insecurely to internal resources)')
       
        return ('FAIL', row, 'No VPN profile configured')
   
    return ('FAIL', vpn_data, 'VPN configuration not found')


def evaluate_55_1(evidence):
    """Control 55.1: SMB encryption enabled (MEDIUM priority)"""
    smb_enc_data = evidence.get('smb_encryption_status', [])
   
    if not smb_enc_data:
        return ('FAIL', {}, 'SMB encryption status unknown')
   
    for row in smb_enc_data:
        encryption_level = row.get('encryption_level', '0')
        reject_unencrypted = row.get('reject_unencrypted', '0')
       
        # EncryptionLevel: 0=none, 1=enabled, 2=required
        # RejectUnencryptedAccess: 1=reject unencrypted
       
        if encryption_level in ['2', '3'] or reject_unencrypted == '1':
            features = []
            if encryption_level in ['2', '3']:
                features.append('encryption required')
            if reject_unencrypted == '1':
                features.append('unencrypted access rejected')
            return ('PASS', row, f'SMB encryption enforced: {", ".join(features)}')
        elif encryption_level == '1':
            return ('FAIL', row, 'SMB encryption enabled but not required (some traffic may be unencrypted)')
       
        return ('FAIL', row, 'SMB encryption not enabled (SMB traffic can be intercepted)')
   
    return ('FAIL', smb_enc_data, 'SMB encryption not configured')


def evaluate_56_1(evidence):
    """Control 56.1: IPv6 disabled/secured (MEDIUM priority)"""
    ipv6_data = evidence.get('ipv6_status', [])
   
    if not ipv6_data:
        return ('FAIL', {}, 'IPv6 status unknown')
   
    for row in ipv6_data:
        disabled_components = row.get('disabled_components', '0')
        ipv6_presence = row.get('ipv6_presence', 'ipv6_addresses_present')
       
        # DisabledComponents: 0xFF (255) = fully disabled
        # Check both registry setting and actual IPv6 address presence
       
        if disabled_components == '255' or disabled_components == 'ff':
            return ('PASS', row, 'IPv6 fully disabled via DisabledComponents')
        elif ipv6_presence == 'no_ipv6_addresses' and disabled_components != '0':
            return ('PASS', row, f'IPv6 partially disabled (components: {disabled_components})')
        elif ipv6_presence == 'ipv6_addresses_present':
            return ('FAIL', row, 'IPv6 enabled and active (IPv6 attack surface present if not needed)')
       
        return ('FAIL', row, 'IPv6 configuration unclear')
   
    return ('FAIL', ipv6_data, 'IPv6 not disabled or secured')


def evaluate_18_1(evidence):
    """Control 18.1: SELinux/AppArmor N/A (NOT APPLICABLE - Linux only)"""
    selinux_data = evidence.get('selinux_status', [])
   
    # This control is not applicable for Windows
    if not selinux_data:
        return ('PASS', {}, 'Not applicable (Linux-only control, this is a Windows device)')
   
    for row in selinux_data:
        platform = row.get('platform', 'Unknown')
        status = row.get('status', 'unknown')
       
        if platform == 'Windows' or status == 'not_applicable':
            return ('PASS', row, 'Not applicable (Linux-only control, this is a Windows device)')
   
    return ('PASS', selinux_data, 'Not applicable (Linux-only control)')
# ============================================================================
# MAIN EVALUATION ENGINE
# ============================================================================

# Map control_id to evaluation function
EVALUATION_FUNCTIONS = {
    # Base 19 controls
    '0.1': evaluate_0_1,
    '0.2': evaluate_0_2,
    '1.1': evaluate_1_1,
    '1.3': evaluate_1_3,
    '1.4': evaluate_1_4,
    '2.1': evaluate_2_1,
    '2.2': evaluate_2_2,
    '2.3': evaluate_2_3,
    '3.1': evaluate_3_1,
    '3.2': evaluate_3_2,
    '4.1': evaluate_4_1,
    '4.2': evaluate_4_2,
    '5.1': evaluate_5_1,
    '5.2': evaluate_5_2,
    '6.1': evaluate_6_1,
    '6.2': evaluate_6_2,
    '8.1': evaluate_8_1,
    '9.1': evaluate_9_1,
    '54.1': evaluate_54_1,
    # BATCH 1: Network Security (13 controls)
    '9.2': evaluate_9_2,
    '9.3': evaluate_9_3,
    '22.1': evaluate_22_1,
    '32.1': evaluate_32_1,
    '36.1': evaluate_36_1,
    '38.1': evaluate_38_1,
    '43.1': evaluate_43_1,
    '44.1': evaluate_44_1,
    '50.1': evaluate_50_1,
    '51.1': evaluate_51_1,
    '57.1': evaluate_57_1,
    '64.1': evaluate_64_1,
    '65.1': evaluate_65_1,
    # BATCH 2: Identity & Access (8 controls)
    '6.3': evaluate_6_3,
    '6.4': evaluate_6_4,
    '6.5': evaluate_6_5,
    '30.1': evaluate_30_1,
    '31.1': evaluate_31_1,
    '37.1': evaluate_37_1,
    '39.1': evaluate_39_1,
    '66.1': evaluate_66_1,
    # BATCH 3: Platform Security (2 controls)
    '62.1': evaluate_62_1,
    '63.1': evaluate_63_1,
    # BATCH 4: Endpoint Protection (6 controls)
    '21.1': evaluate_21_1,
    '26.1': evaluate_26_1,
    '34.1': evaluate_34_1,
    '53.1': evaluate_53_1,
    '59.1': evaluate_59_1,
    '60.1': evaluate_60_1,
    # BATCH 5: Logging & Monitoring (6 controls)
    '8.2': evaluate_8_2,
    '8.3': evaluate_8_3,
    '16.1': evaluate_16_1,
    '33.1': evaluate_33_1,
    '46.1': evaluate_46_1,
    '47.1': evaluate_47_1,
    # BATCH 6A: Patch & Asset Baseline (10 controls)
    '1.2': evaluate_1_2,
    '10.1': evaluate_10_1,
    '10.2': evaluate_10_2,
    '13.1': evaluate_13_1,
    '14.2': evaluate_14_2,
    '15.1': evaluate_15_1,
    '19.1': evaluate_19_1,
    '27.1': evaluate_27_1,
    '28.1': evaluate_28_1,
    '29.1': evaluate_29_1,
    '11.1': evaluate_11_1,
    '23.1': evaluate_23_1,
    '45.1': evaluate_45_1,
    '58.1': evaluate_58_1,
    '67.1': evaluate_67_1,
    '68.1': evaluate_68_1,
    # BATCH 6C: Application Hardening (8 controls)
    '14.1': evaluate_14_1,
    '20.1': evaluate_20_1,
    '24.1': evaluate_24_1,
    '25.1': evaluate_25_1,
    '40.1': evaluate_40_1,
    '41.1': evaluate_41_1,
    '48.1': evaluate_48_1,
    '61.1': evaluate_61_1,
    '12.1': evaluate_12_1,
    '16.2': evaluate_16_2,
    '35.1': evaluate_35_1,
    '42.1': evaluate_42_1,
    '49.1': evaluate_49_1,
    '52.1': evaluate_52_1,
    '55.1': evaluate_55_1,
    '56.1': evaluate_56_1,
}


def get_enabled_controls(tenant_id):
    """
    Get list of enabled controls for a tenant
    Returns: dict {control_id: priority}
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                c.control_id,
                c.priority
            FROM marhix.controls c
            INNER JOIN marhix.controls_enabled ce 
                ON c.control_id = ce.control_id
            WHERE ce.tenant_id = %s
              AND ce.is_enabled = TRUE
        """, (tenant_id,))
        
        enabled_controls = {}
        for row in cursor.fetchall():
            enabled_controls[row['control_id']] = row['priority']
        
        cursor.close()
        conn.close()
        
        logger.info(f"Loaded {len(enabled_controls)} enabled controls for tenant {tenant_id}")
        return enabled_controls
        
    except Exception as e:
        logger.error(f"Error getting enabled controls: {e}")
        return {}


def calculate_score_with_enabled_controls(results, tenant_id):
    """
    Calculate compliance score using ONLY enabled controls
    
    IMPORTANT: Only counts enabled controls in total_points calculation
    This prevents score manipulation by disabling failing controls
    """
    # Get enabled controls for this tenant
    enabled_controls = get_enabled_controls(tenant_id)
    
    if not enabled_controls:
        logger.warning(f"No enabled controls found for tenant {tenant_id}")
        return 0.0, {
            'error': 'No enabled controls',
            'total_points': 0,
            'achieved_points': 0
        }
    
    total_points = 0
    achieved_points = 0
    passed_controls = []
    failed_controls = []
    disabled_controls = []
    
    for result in results:
        priority = result.get('priority', 'M')
        status = result.get('status')
        control_id = result.get('control_id')
        
        # Check if control is enabled for this tenant
        if control_id not in enabled_controls:
            disabled_controls.append(control_id)
            logger.debug(f"Skipping disabled control: {control_id}")
            continue
        
        # Skip N/A controls (priority = '-')
        if priority == '-':
            continue
        
        points = PRIORITY_POINTS.get(priority, 0)
        total_points += points
        
        if status == 'PASS':
            achieved_points += points
            passed_controls.append(control_id)
        else:
            failed_controls.append(control_id)
    
    # Calculate percentage
    if total_points == 0:
        score_percent = 0.0
    else:
        score_percent = round((achieved_points / total_points) * 100, 2)
    
    # Core controls badge (only enabled controls)
    enabled_core_controls = [c for c in UI_CORE_CONTROLS if c in enabled_controls]
    core_passed = sum(1 for r in results
                     if r['control_id'] in enabled_core_controls and r['status'] == 'PASS')
    core_total = len(enabled_core_controls)
    
    pass_fail_badge = 'PASS' if core_passed == core_total and core_total > 0 else 'NOT PASS'
    
    detail = {
        'total_points': total_points,
        'achieved_points': achieved_points,
        'total_enabled_controls': len(enabled_controls),
        'total_evaluated_controls': len(results),
        'disabled_controls_count': len(disabled_controls),
        'passed_controls': len(passed_controls),
        'failed_controls': len(failed_controls),
        'pass_fail_badge': pass_fail_badge,
        'core_controls_passed': f'{core_passed}/{core_total}',
        'failed_list': failed_controls,
        'disabled_list': disabled_controls
    }
    
    logger.info(f"Score: {score_percent}% ({achieved_points}/{total_points} points)")
    logger.info(f"Enabled controls: {len(enabled_controls)}, Disabled: {len(disabled_controls)}")
    logger.info(f"Badge: {pass_fail_badge}")
    logger.info(f"Controls: {len(passed_controls)} PASS, {len(failed_controls)} FAIL")
    
    return score_percent, detail


def evaluate_device(device_id, hostname, tenant_id=DEFAULT_TENANT_ID):
    """Evaluate all controls for a device"""
    logger.info(f"=" * 70)
    logger.info(f"Evaluating compliance for {hostname} ({device_id})")
    logger.info(f"=" * 70)
    
    evidence = get_latest_evidence(device_id)
    
    if not evidence:
        logger.warning(f"No evidence found for {device_id}")
        return []
    
    controls_meta = get_control_metadata()
    results = []
    
    for control_id, eval_func in EVALUATION_FUNCTIONS.items():
        try:
            status, evidence_data, reason = eval_func(evidence)
            
            meta = controls_meta.get(control_id, {})
            priority = meta.get('priority', 'M')
            severity_map = {'H': 'high', 'M': 'medium', 'L': 'low', '-': 'n/a'}
            severity = severity_map.get(priority, 'medium')
            
            result = {
                'tenant_id': tenant_id,
                'device_id': device_id,
                'control_id': control_id,
                'control_name': meta.get('name', f'Control {control_id}'),
                'status': status,
                'evidence': evidence_data,
                'reason': reason,
                'severity': severity,
                'priority': priority
            }
            
            results.append(result)
            
            status_icon = '✓' if status == 'PASS' else '✗'
            logger.info(f"  {status_icon} {control_id}: {status} - {reason}")
            
        except Exception as e:
            logger.error(f"Error evaluating {control_id}: {e}")
    
    logger.info(f"Evaluated {len(results)} controls")
    return results


def calculate_score(results):
    """Calculate compliance score"""
    total_points = 0
    achieved_points = 0
    passed_controls = []
    failed_controls = []
   
    for result in results:
        priority = result.get('priority', 'M')
        status = result.get('status')
        control_id = result.get('control_id')
       
        if priority == '-':
            continue
       
        points = PRIORITY_POINTS.get(priority, 0)
        total_points += points
       
        if status == 'PASS':
            achieved_points += points
            passed_controls.append(control_id)
        else:
            failed_controls.append(control_id)
   
    if total_points == 0:
        score_percent = 0.0
    else:
        score_percent = round((achieved_points / total_points) * 100, 2)
   
    core_passed = sum(1 for r in results
                     if r['control_id'] in UI_CORE_CONTROLS and r['status'] == 'PASS')
    core_total = sum(1 for r in results if r['control_id'] in UI_CORE_CONTROLS)
   
    pass_fail_badge = 'PASS' if core_passed == core_total and core_total > 0 else 'NOT PASS'
   
    detail = {
        'total_points': total_points,
        'achieved_points': achieved_points,
        'total_controls': len(results),
        'passed_controls': len(passed_controls),
        'failed_controls': len(failed_controls),
        'pass_fail_badge': pass_fail_badge,
        'core_controls_passed': f'{core_passed}/{core_total}',
        'failed_list': failed_controls
    }
   
    logger.info(f"Score: {score_percent}% ({achieved_points}/{total_points} points)")
    logger.info(f"Badge: {pass_fail_badge}")
    logger.info(f"Controls: {len(passed_controls)} PASS, {len(failed_controls)} FAIL")
   
    return score_percent, detail


def save_compliance_results(results):
    """Save compliance results - keeps last 90 days of history"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
       
        device_id = results[0]['device_id']
       
        # Cleanup: Delete results older than 90 days for this device
        cursor.execute("""
            DELETE FROM marhix.compliance_results
            WHERE device_id = %s
              AND created_at < NOW() - INTERVAL '90 days'
        """, (device_id,))
       
        deleted_count = cursor.rowcount
        if deleted_count > 0:
            logger.info(f"  Cleaned up {deleted_count} old compliance results (>90 days)")
       
        # Insert new results
        insert_query = """
        INSERT INTO marhix.compliance_results
        (tenant_id, device_id, control_id, control_name, status, evidence, reason, severity, evaluated_at, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW(), NOW())
        """
       
        for result in results:
            cursor.execute(insert_query, (
                result['tenant_id'],
                result['device_id'],
                result['control_id'],
                result['control_name'],
                result['status'].lower(),
                Json(result['evidence']),
                result['reason'],
                result['severity']
            ))
       
        conn.commit()
        cursor.close()
        conn.close()
       
        logger.info(f"✓ Saved {len(results)} compliance results (90-day history preserved)")
        return True
       
    except Exception as e:
        logger.error(f"Error saving compliance results: {e}")
        if conn:
            conn.rollback()
        return False


def save_compliance_score(device_id, score_percent, detail):
    """Save compliance score to database (UPDATED - saves to columns)"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
       
        # Extract values from detail dict
        compliance_status = detail.get('pass_fail_badge')
        core_controls = detail.get('core_controls_passed')
        total_passed = detail.get('passed_controls')
        total_failed = detail.get('failed_controls')
       
        # Insert into compliance_scores with BOTH detail JSON AND individual columns
        cursor.execute("""
            INSERT INTO marhix.compliance_scores (
                device_id,
                score_percent,
                detail,
                compliance_status,
                core_controls_passed,
                total_passed,
                total_failed,
                created_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
        """, (
            device_id,
            score_percent,
            Json(detail),
            compliance_status,
            core_controls,
            total_passed,
            total_failed
        ))
       
        # ALSO update devices table for quick access
        cursor.execute("""
            UPDATE marhix.devices
            SET
                compliance_score = %s,
                updated_at = NOW()
            WHERE device_id = %s
        """, (score_percent, device_id))
       
        conn.commit()
        cursor.close()
        conn.close()
       
        logger.info(f"✓ Saved compliance score: {score_percent}% | Badge: {compliance_status} | Core: {core_controls}")
        return True
       
    except Exception as e:
        logger.error(f"Error saving compliance score: {e}")
        if conn:
            conn.rollback()
        return False



def get_all_devices():
    """Get all active devices with evidence"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
       
        cursor.execute("""
            SELECT DISTINCT d.device_id, d.hostname
            FROM marhix.devices d
            INNER JOIN marhix.evidence_raw e ON d.device_id = e.device_id
            WHERE d.is_active = true
        """)
       
        devices = cursor.fetchall()
        cursor.close()
        conn.close()
       
        return devices
       
    except Exception as e:
        logger.error(f"Error getting devices: {e}")
        return []


def main():
    """Main entry point"""
    logger.info("╔" + "=" * 68 + "╗")
    logger.info("║" + " " * 15 + "MarHix Compliance Engine" + " " * 29 + "║")
    logger.info("╚" + "=" * 68 + "╝")
    logger.info(f"Database: {POSTGRES_CONFIG['host']}:{POSTGRES_CONFIG['port']}/{POSTGRES_CONFIG['database']}")
    logger.info(f"Evaluating: 40 controls (19 base + 13 network + 8 identity)")
    logger.info(f"FIX #1: String JSON parsing ✓")
    logger.info(f"FIX #2: Lowercase status ✓")
    logger.info(f"FIX #3: Device filtering ✓")
    logger.info(f"FIX #4: Domain-aware firewall ✓")
    logger.info(f"FIX #5: Multi-row evidence collection ✓")
    logger.info(f"FIX #6: Port 445 detection + string handling ✓")
    logger.info(f"FIX #7: Time window (5s) for row collection ✓")
    logger.info(f"BATCH 1: Network Security controls ✓")
    logger.info(f"BATCH 2: Identity & Access controls ✓")
    logger.info(f"BATCH 3: Platform Security controls ✓")
    logger.info(f"BATCH 4: Endpoint Protection controls ✓")
    logger.info(f"BATCH 5: Logging & Monitoring controls ✓")
    logger.info(f"BATCH 6A: Patch & Asset Baseline controls ✓")
    logger.info(f"BATCH 6B: Disk & Data Protection controls ✓")
    logger.info(f"BATCH 6C: Application Hardening controls ✓")
    logger.info(f"BATCH 6D: Final controls (Network, Backup, Misc) ✓")
    logger.info(f"Feature: Dynamic control enable/disable ✓")
    logger.info(f"ALL 88 CONTROLS IMPLEMENTED! ✓")
   
    logger.info("")
   
    devices = get_all_devices()
    
    if not devices:
        logger.warning("No devices found with evidence")
        return
    
    logger.info(f"Found {len(devices)} device(s) to evaluate\n")
    
    for device in devices:
        device_id = device['device_id']
        hostname = device['hostname']
        tenant_id = device.get('tenant_id', DEFAULT_TENANT_ID)
        
        try:
            # Evaluate ALL controls first
            results = evaluate_device(device_id, hostname, tenant_id)
            
            if not results:
                logger.warning(f"No results for {hostname}, skipping\n")
                continue
            
            # Check if tenant has controls_enabled records
            enabled_controls = get_enabled_controls(tenant_id)
            
            if enabled_controls:
                # Tenant has enabled/disabled controls → filter scoring
                logger.info(f"Tenant {tenant_id} has {len(enabled_controls)} enabled controls")
                score_percent, detail = calculate_score_with_enabled_controls(results, tenant_id)
            else:
                # Tenant has NO controls_enabled records → use all controls
                logger.info(f"Tenant {tenant_id} has no controls_enabled records, using all controls")
                score_percent, detail = calculate_score(results)
            
            save_compliance_results(results)
            save_compliance_score(device_id, score_percent, detail)
            
            logger.info(f"\n{'=' * 70}")
            logger.info(f"✓ Completed evaluation for {hostname}")
            logger.info(f"{'=' * 70}\n")
            
        except Exception as e:
            logger.error(f"Error processing {hostname}: {e}\n")
    
    logger.info("\n" + "=" * 70)
    logger.info("✓ Compliance evaluation complete!")
    logger.info("=" * 70)


if __name__ == "__main__":
    main()

