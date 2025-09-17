-- MarHix GRC Platform - Initial Database Schema
-- PostgreSQL initialization script

-- Create schema for better organization
CREATE SCHEMA IF NOT EXISTS marhix;

-- Set search path
SET search_path TO marhix, public;

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create ENUM types
CREATE TYPE device_status AS ENUM ('online', 'offline', 'pending', 'error');
CREATE TYPE scan_status AS ENUM ('pending', 'running', 'completed', 'failed');
CREATE TYPE control_severity AS ENUM ('critical', 'high', 'medium', 'low');

-- Devices/Endpoints table
CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    hostname VARCHAR(255) NOT NULL,
    os_version VARCHAR(100),
    fleet_node_key VARCHAR(255) UNIQUE,
    ip_address INET,
    status device_status DEFAULT 'pending',
    last_seen TIMESTAMP WITH TIME ZONE,
    enrolled_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Evidence collection table (raw data from osquery)
CREATE TABLE evidence (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID REFERENCES devices(id) ON DELETE CASCADE,
    query_name VARCHAR(255) NOT NULL,
    query_pack VARCHAR(100),
    raw_data JSONB NOT NULL,
    collected_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Compliance controls table
CREATE TABLE controls (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    control_id VARCHAR(50) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    framework VARCHAR(50), -- NIS2, ISO27001, CIS
    severity control_severity DEFAULT 'medium',
    query_name VARCHAR(255),
    scoring_logic JSONB, -- Rules for pass/fail
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Compliance scores table
CREATE TABLE compliance_scores (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    device_id UUID REFERENCES devices(id) ON DELETE CASCADE,
    control_id UUID REFERENCES controls(id) ON DELETE CASCADE,
    score DECIMAL(5,2),
    status VARCHAR(20), -- pass, fail, error, not_applicable
    evidence_id UUID REFERENCES evidence(id),
    details JSONB, -- Additional scoring details
    scored_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_id, control_id, scored_at)
);

-- Scans table for tracking scan jobs
CREATE TABLE scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255),
    device_ids UUID[],
    status scan_status DEFAULT 'pending',
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    results JSONB,
    created_by VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for better query performance
CREATE INDEX idx_devices_status ON devices(status);
CREATE INDEX idx_devices_hostname ON devices(hostname);
CREATE INDEX idx_evidence_device_id ON evidence(device_id);
CREATE INDEX idx_evidence_collected_at ON evidence(collected_at);
CREATE INDEX idx_compliance_scores_device ON compliance_scores(device_id);
CREATE INDEX idx_compliance_scores_control ON compliance_scores(control_id);
CREATE INDEX idx_compliance_scores_scored_at ON compliance_scores(scored_at);

-- Create update trigger for updated_at columns
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE TRIGGER update_devices_updated_at BEFORE UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_controls_updated_at BEFORE UPDATE ON controls
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Insert sample controls for POC
INSERT INTO controls (control_id, name, description, framework, severity, query_name, scoring_logic) VALUES
('NIS2-AV-001', 'Antivirus Status', 'Windows Defender must be enabled and up-to-date', 'NIS2', 'critical', 'windows_security_products', '{"check": "antivirus_enabled", "pass_value": true}'),
('NIS2-ENC-001', 'Disk Encryption', 'BitLocker must be enabled on system drives', 'NIS2', 'critical', 'bitlocker_info', '{"check": "encryption_enabled", "pass_value": true}'),
('NIS2-FW-001', 'Firewall Status', 'Windows Firewall must be enabled', 'NIS2', 'high', 'windows_firewall', '{"check": "firewall_enabled", "pass_value": true}'),
('NIS2-UPD-001', 'System Updates', 'Critical updates must be installed within 30 days', 'NIS2', 'high', 'windows_update_history', '{"check": "days_since_update", "pass_value": "<=30"}');

-- Grant permissions (adjust as needed)
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA marhix TO marhix_user;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA marhix TO marhix_user;
