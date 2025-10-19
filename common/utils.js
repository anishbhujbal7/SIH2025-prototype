import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

/**
 * Deterministic JSON serializer for canonical payloads
 * Sorts object keys lexicographically and ensures stable field order
 * Used for all canonical payloads to ensure consistent signing
 */
export function canonicalJSONStringify(obj) {
  if (obj === null || obj === undefined) {
    return 'null';
  }
  
  if (typeof obj === 'string') {
    return JSON.stringify(obj);
  }
  
  if (typeof obj === 'number' || typeof obj === 'boolean') {
    return JSON.stringify(obj);
  }
  
  if (Array.isArray(obj)) {
    const items = obj.map(item => canonicalJSONStringify(item));
    return '[' + items.join(',') + ']';
  }
  
  if (typeof obj === 'object') {
    const keys = Object.keys(obj).sort();
    const pairs = keys.map(key => {
      const value = canonicalJSONStringify(obj[key]);
      return JSON.stringify(key) + ':' + value;
    });
    return '{' + pairs.join(',') + '}';
  }
  
  return JSON.stringify(obj);
}

/**
 * Returns current epoch seconds as Number
 */
export function nowEpochSeconds() {
  return Math.floor(Date.now() / 1000);
}

/**
 * Extract SubjectPublicKeyInfo DER from certificate and return sha256/<base64>
 * @param {Buffer|Uint8Array} certRaw - DER certificate (Node cert.raw)
 * @returns {string} - sha256/<base64> SPKI pin
 */
export function computeSpkiPinFromCertRaw(certRaw) {
  try {
    // Convert to Buffer if needed
    const certBuffer = Buffer.isBuffer(certRaw) ? certRaw : Buffer.from(certRaw);
    
    // Parse the certificate to extract public key
    const cert = new crypto.X509Certificate(certBuffer);
    const publicKey = cert.publicKey;
    
    // Export as SPKI DER
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    
    // Compute SHA256 hash
    const hash = crypto.createHash('sha256').update(spkiDer).digest();
    
    // Return as base64
    return 'sha256/' + hash.toString('base64');
  } catch (error) {
    throw new Error(`Failed to compute SPKI pin: ${error.message}`);
  }
}

/**
 * Create canonical server binding with exact field ordering
 * @param {Object} payload - Server binding payload
 * @returns {string} - Canonical JSON string
 */
export function canonicalServerBinding(payload) {
  const binding = {
    domain: payload.domain,
    ephemeral_pub: payload.ephemeral_pub,
    server_random: payload.server_random,
    valid_until: payload.valid_until,
    algorithm: "X25519"
  };
  return canonicalJSONStringify(binding);
}

/**
 * Create canonical vault binding with exact field ordering
 * @param {Object} binding - Vault binding object
 * @returns {string} - Canonical JSON string
 */
export function canonicalVaultBinding(binding) {
  const canonical = {
    domain: binding.domain,
    spki_pin: binding.spki_pin,
    ephemeral_pub: binding.ephemeral_pub,
    server_random: binding.server_random,
    signing_pub: binding.signing_pub,
    valid_until: binding.valid_until,
    policy: binding.policy
  };
  return canonicalJSONStringify(canonical);
}

/**
 * Read base64 key from file
 * @param {string} filePath - Path to key file
 * @returns {string} - Base64 key string
 */
export function readBase64Key(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf8').trim();
    return content;
  } catch (error) {
    throw new Error(`Failed to read key file ${filePath}: ${error.message}`);
  }
}

/**
 * Write base64 key to file
 * @param {string} filePath - Path to key file
 * @param {string} key - Base64 key string
 */
export function writeBase64Key(filePath, key) {
  try {
    // Ensure directory exists
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    
    fs.writeFileSync(filePath, key + '\n', 'utf8');
  } catch (error) {
    throw new Error(`Failed to write key file ${filePath}: ${error.message}`);
  }
}

/**
 * Generate random bytes and return as base64
 * @param {number} length - Number of bytes to generate
 * @returns {string} - Base64 encoded random bytes
 */
export function generateRandomBytes(length) {
  const bytes = crypto.randomBytes(length);
  return bytes.toString('base64');
}

/**
 * Validate that a timestamp is in the future
 * @param {number} timestamp - Epoch seconds timestamp
 * @returns {boolean} - True if timestamp is in the future
 */
export function isValidTimestamp(timestamp) {
  return timestamp > nowEpochSeconds();
}

/**
 * Create a canonical join group payload for client authentication
 * @param {Object} payload - Join group data
 * @returns {string} - Canonical JSON string
 */
export function canonicalJoinGroup(payload) {
  const canonical = {
    group: payload.group,
    client_pub: payload.client_pub,
    timestamp: payload.timestamp
  };
  return canonicalJSONStringify(canonical);
}

/**
 * Create a canonical message payload for message signing
 * @param {Object} payload - Message data
 * @returns {string} - Canonical JSON string
 */
export function canonicalMessage(payload) {
  const canonical = {
    group: payload.group,
    payload: payload.payload,
    from: payload.from,
    timestamp: payload.timestamp
  };
  return canonicalJSONStringify(canonical);
}

// Production warnings
console.warn('⚠️  PRODUCTION WARNING: This demo uses file-based key storage.');
console.warn('⚠️  In production, use HSM (Hardware Security Module) for private keys.');
console.warn('⚠️  Implement secure key storage and rotation policies.');
console.warn('⚠️  Use mTLS for Vault API authentication in production.');
