import sodium from 'libsodium-wrappers-sumo';
import fs from 'fs';
import path from 'path';
import { writeBase64Key } from '../../common/utils.js';

/**
 * Initialize Vault Ed25519 keypair
 * Generates deterministic Ed25519 keypair if keys are missing
 * Stores keys as base64 strings in vault/keys directory
 */
async function initVaultKeys() {
  try {
    // Wait for sodium to be ready
    await sodium.ready;
    
    const keysDir = './vault/keys';
    const privateKeyPath = path.join(keysDir, 'vault_ed25519_private.key');
    const publicKeyPath = path.join(keysDir, 'vault_ed25519_public.key');
    
    // Check if keys already exist
    if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
      console.log('✅ Vault keys already exist');
      console.log(`📁 Private key: ${privateKeyPath}`);
      console.log(`📁 Public key: ${publicKeyPath}`);
      
      // Display public key for client configuration
      const publicKey = fs.readFileSync(publicKeyPath, 'utf8').trim();
      console.log(`🔑 Vault public key: ${publicKey}`);
      return;
    }
    
    console.log('🔐 Generating Vault Ed25519 keypair...');
    
    // Generate Ed25519 keypair
    const keypair = sodium.crypto_sign_keypair();
    
    // Convert to base64
    const privateKeyBase64 = sodium.to_base64(keypair.privateKey, sodium.base64_variants.ORIGINAL);
    const publicKeyBase64 = sodium.to_base64(keypair.publicKey, sodium.base64_variants.ORIGINAL);
    
    // Ensure keys directory exists
    if (!fs.existsSync(keysDir)) {
      fs.mkdirSync(keysDir, { recursive: true });
    }
    
    // Write keys to files
    writeBase64Key(privateKeyPath, privateKeyBase64);
    writeBase64Key(publicKeyPath, publicKeyBase64);
    
    console.log('✅ Vault keys generated successfully');
    console.log(`📁 Private key: ${privateKeyPath}`);
    console.log(`📁 Public key: ${publicKeyPath}`);
    console.log(`🔑 Vault public key: ${publicKeyBase64}`);
    
    // Security warnings
    console.warn('⚠️  SECURITY WARNING: Private key stored in plain text file!');
    console.warn('⚠️  In production, use HSM (Hardware Security Module) for private key storage.');
    console.warn('⚠️  Implement proper key rotation and backup procedures.');
    console.warn('⚠️  Restrict file permissions: chmod 600 vault/keys/vault_ed25519_private.key');
    
  } catch (error) {
    console.error('❌ Failed to initialize Vault keys:', error.message);
    process.exit(1);
  }
}

/**
 * Load Vault private key from file
 * @returns {Uint8Array} - Private key bytes
 */
export async function loadVaultPrivateKey() {
  await sodium.ready;
  
  const privateKeyPath = './vault/keys/vault_ed25519_private.key';
  
  if (!fs.existsSync(privateKeyPath)) {
    throw new Error('Vault private key not found. Run npm run init:vault first.');
  }
  
  const privateKeyBase64 = fs.readFileSync(privateKeyPath, 'utf8').trim();
  return sodium.from_base64(privateKeyBase64, sodium.base64_variants.ORIGINAL);
}

/**
 * Load Vault public key from file
 * @returns {Uint8Array} - Public key bytes
 */
export async function loadVaultPublicKey() {
  await sodium.ready;
  
  const publicKeyPath = './vault/keys/vault_ed25519_public.key';
  
  if (!fs.existsSync(publicKeyPath)) {
    throw new Error('Vault public key not found. Run npm run init:vault first.');
  }
  
  const publicKeyBase64 = fs.readFileSync(publicKeyPath, 'utf8').trim();
  return sodium.from_base64(publicKeyBase64, sodium.base64_variants.ORIGINAL);
}

/**
 * Sign data with Vault private key
 * @param {Uint8Array} data - Data to sign
 * @param {Uint8Array} privateKey - Vault private key
 * @returns {string} - Base64 signature
 */
export async function signWithVaultKey(data, privateKey) {
  await sodium.ready;
  
  const signature = sodium.crypto_sign_detached(data, privateKey);
  return sodium.to_base64(signature, sodium.base64_variants.ORIGINAL);
}

/**
 * Verify signature with Vault public key
 * @param {Uint8Array} data - Original data
 * @param {string} signature - Base64 signature
 * @param {Uint8Array} publicKey - Vault public key
 * @returns {boolean} - True if signature is valid
 */
export async function verifyVaultSignature(data, signature, publicKey) {
  await sodium.ready;
  
  try {
    const signatureBytes = sodium.from_base64(signature, sodium.base64_variants.ORIGINAL);
    return sodium.crypto_sign_verify_detached(signatureBytes, data, publicKey);
  } catch (error) {
    return false;
  }
}

// Run initialization if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  initVaultKeys();
}
