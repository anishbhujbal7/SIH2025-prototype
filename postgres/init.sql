-- PostgreSQL initialization script for Vault Trust system
-- This script sets up the database schema for production use

-- Create database and user
CREATE DATABASE vault_trust;
CREATE USER vault_trust WITH PASSWORD 'vault_trust_secure_password';
GRANT ALL PRIVILEGES ON DATABASE vault_trust TO vault_trust;

-- Connect to vault_trust database
\c vault_trust;

-- Create audit log table
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    index INTEGER NOT NULL,
    timestamp BIGINT NOT NULL,
    type VARCHAR(50) NOT NULL,
    domain VARCHAR(255),
    data JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create bindings table
CREATE TABLE IF NOT EXISTS bindings (
    domain VARCHAR(255) PRIMARY KEY,
    spki_pin VARCHAR(255) NOT NULL,
    ephemeral_pub TEXT NOT NULL,
    server_random TEXT NOT NULL,
    signing_pub TEXT NOT NULL,
    valid_until BIGINT NOT NULL,
    policy JSONB,
    sig_server TEXT NOT NULL,
    vault_sig TEXT NOT NULL,
    log_index INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_audit_log_index ON audit_log(index);
CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_type ON audit_log(type);
CREATE INDEX IF NOT EXISTS idx_bindings_valid_until ON bindings(valid_until);

-- Grant permissions
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO vault_trust;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO vault_trust;

-- Create functions for audit log
CREATE OR REPLACE FUNCTION append_audit_log(
    p_index INTEGER,
    p_timestamp BIGINT,
    p_type VARCHAR(50),
    p_domain VARCHAR(255),
    p_data JSONB
) RETURNS INTEGER AS $$
BEGIN
    INSERT INTO audit_log (index, timestamp, type, domain, data)
    VALUES (p_index, p_timestamp, p_type, p_domain, p_data);
    RETURN p_index;
END;
$$ LANGUAGE plpgsql;

-- Create functions for bindings
CREATE OR REPLACE FUNCTION set_binding(
    p_domain VARCHAR(255),
    p_spki_pin VARCHAR(255),
    p_ephemeral_pub TEXT,
    p_server_random TEXT,
    p_signing_pub TEXT,
    p_valid_until BIGINT,
    p_policy JSONB,
    p_sig_server TEXT,
    p_vault_sig TEXT,
    p_log_index INTEGER
) RETURNS VOID AS $$
BEGIN
    INSERT INTO bindings (
        domain, spki_pin, ephemeral_pub, server_random,
        signing_pub, valid_until, policy, sig_server,
        vault_sig, log_index
    ) VALUES (
        p_domain, p_spki_pin, p_ephemeral_pub, p_server_random,
        p_signing_pub, p_valid_until, p_policy, p_sig_server,
        p_vault_sig, p_log_index
    ) ON CONFLICT (domain) DO UPDATE SET
        spki_pin = EXCLUDED.spki_pin,
        ephemeral_pub = EXCLUDED.ephemeral_pub,
        server_random = EXCLUDED.server_random,
        signing_pub = EXCLUDED.signing_pub,
        valid_until = EXCLUDED.valid_until,
        policy = EXCLUDED.policy,
        sig_server = EXCLUDED.sig_server,
        vault_sig = EXCLUDED.vault_sig,
        log_index = EXCLUDED.log_index,
        updated_at = CURRENT_TIMESTAMP;
END;
$$ LANGUAGE plpgsql;

-- Create function to get binding
CREATE OR REPLACE FUNCTION get_binding(p_domain VARCHAR(255))
RETURNS TABLE (
    domain VARCHAR(255),
    spki_pin VARCHAR(255),
    ephemeral_pub TEXT,
    server_random TEXT,
    signing_pub TEXT,
    valid_until BIGINT,
    policy JSONB,
    sig_server TEXT,
    vault_sig TEXT,
    log_index INTEGER
) AS $$
BEGIN
    RETURN QUERY
    SELECT b.domain, b.spki_pin, b.ephemeral_pub, b.server_random,
           b.signing_pub, b.valid_until, b.policy, b.sig_server,
           b.vault_sig, b.log_index
    FROM bindings b
    WHERE b.domain = p_domain;
END;
$$ LANGUAGE plpgsql;

-- Create function to get audit log
CREATE OR REPLACE FUNCTION get_audit_log(p_start_index INTEGER)
RETURNS TABLE (
    id INTEGER,
    index INTEGER,
    timestamp BIGINT,
    type VARCHAR(50),
    domain VARCHAR(255),
    data JSONB
) AS $$
BEGIN
    RETURN QUERY
    SELECT al.id, al.index, al.timestamp, al.type, al.domain, al.data
    FROM audit_log al
    WHERE al.index >= p_start_index
    ORDER BY al.index;
END;
$$ LANGUAGE plpgsql;

-- Create function to get stats
CREATE OR REPLACE FUNCTION get_vault_stats()
RETURNS TABLE (
    log_entries BIGINT,
    bindings BIGINT,
    last_entry JSONB
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        (SELECT COUNT(*) FROM audit_log) as log_entries,
        (SELECT COUNT(*) FROM bindings) as bindings,
        (SELECT to_jsonb(al) FROM audit_log al ORDER BY al.index DESC LIMIT 1) as last_entry;
END;
$$ LANGUAGE plpgsql;
