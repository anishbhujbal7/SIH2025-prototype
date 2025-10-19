import express from 'express';
import sodium from 'libsodium-wrappers-sumo';
import { VaultStorage } from './storage.js';
import { 
  loadVaultPrivateKey, 
  loadVaultPublicKey, 
  signWithVaultKey,
  verifyVaultSignature 
} from './keys/init_vault_keys.js';
import { 
  canonicalServerBinding, 
  canonicalVaultBinding, 
  nowEpochSeconds 
} from '../common/utils.js';

const PORT = process.env.VAULT_PORT || 4000;
const app = express();

// Middleware
app.use(express.json({ limit: '10mb' }));

// Global variables
let vaultStorage;
let vaultPrivateKey;
let vaultPublicKey;

/**
 * Initialize Vault server
 */
async function init() {
  try {
    console.log('🔐 Initializing Vault server...');
    
    // Wait for sodium to be ready
    await sodium.ready;
    console.log('✅ Sodium crypto library ready');
    
    // Load Vault keys
    vaultPrivateKey = await loadVaultPrivateKey();
    vaultPublicKey = await loadVaultPublicKey();
    console.log('✅ Vault keys loaded');
    
    // Initialize storage
    vaultStorage = new VaultStorage();
    console.log('✅ Vault storage initialized');
    
    // Start server
    app.listen(PORT, () => {
      console.log(`🚀 Vault server running on port ${PORT}`);
      console.log(`📡 Vault API: http://localhost:${PORT}`);
      console.log('⚠️  PRODUCTION WARNING: Vault API is unauthenticated for demo!');
      console.warn('⚠️  In production, require mTLS or API token authentication.');
    });
    
  } catch (error) {
    console.error('❌ Failed to initialize Vault server:', error.message);
    process.exit(1);
  }
}

/**
 * GET /.well-known/vault-pubkey
 * Returns Vault public key for client bootstrap
 */
app.get('/.well-known/vault-pubkey', async (req, res) => {
  try {
    const publicKeyBase64 = sodium.to_base64(vaultPublicKey, sodium.base64_variants.ORIGINAL);
    
    res.json({
      algorithm: "Ed25519",
      public_key: publicKeyBase64
    });
  } catch (error) {
    console.error('Error serving vault public key:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/**
 * POST /register
 * Register a server binding with the Vault
 */
app.post('/register', async (req, res) => {
  try {
    const {
      domain,
      signing_pub,
      spki_pin,
      ephemeral_pub,
      server_random,
      sig_server,
      valid_until,
      policy
    } = req.body;
    
    // Validate required fields
    if (!domain || !signing_pub || !spki_pin || !ephemeral_pub || !server_random || !sig_server || !valid_until) {
      return res.status(400).json({ 
        error: 'Missing required fields: domain, signing_pub, spki_pin, ephemeral_pub, server_random, sig_server, valid_until' 
      });
    }
    
    // Validate timestamp
    if (valid_until <= nowEpochSeconds()) {
      return res.status(400).json({ 
        error: 'Binding has expired or is invalid' 
      });
    }
    
    // Create canonical server binding for verification
    const serverBinding = {
      domain,
      ephemeral_pub,
      server_random,
      valid_until
    };
    
    const canonicalServer = canonicalServerBinding(serverBinding);
    const canonicalServerBytes = new TextEncoder().encode(canonicalServer);
    
    // Verify server signature
    const signingPubBytes = sodium.from_base64(signing_pub, sodium.base64_variants.ORIGINAL);
    const sigServerBytes = sodium.from_base64(sig_server, sodium.base64_variants.ORIGINAL);
    
    const isValidServerSig = sodium.crypto_sign_verify_detached(
      sigServerBytes,
      canonicalServerBytes,
      signingPubBytes
    );
    
    if (!isValidServerSig) {
      return res.status(400).json({ 
        error: 'Invalid server signature' 
      });
    }
    
    // Create binding object
    const binding = {
      domain,
      spki_pin,
      ephemeral_pub,
      server_random,
      signing_pub,
      valid_until,
      policy: policy || {
        allowed_ciphers: ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'],
        min_tls_version: '1.3',
        allow_dns_resolution: true,
        allowed_ips: []
      },
      sig_server
    };
    
    // Create canonical vault binding
    const canonicalVault = canonicalVaultBinding(binding);
    const canonicalVaultBytes = new TextEncoder().encode(canonicalVault);
    
    // Sign with Vault private key
    const vaultSig = await signWithVaultKey(canonicalVaultBytes, vaultPrivateKey);
    
    // Append to log
    const logEntry = {
      type: 'server_registration',
      domain,
      spki_pin,
      signing_pub,
      valid_until,
      policy: binding.policy
    };
    
    const logIndex = vaultStorage.appendLog(logEntry);
    
    // Add vault signature and log index to binding
    binding.vault_sig = vaultSig;
    binding.log_index = logIndex;
    
    // Store binding
    vaultStorage.setBinding(domain, binding);
    
    console.log(`✅ Server registered: ${domain} (log index: ${logIndex})`);
    
    res.json({
      ok: true,
      log_index: logIndex
    });
    
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Registration failed' });
  }
});

/**
 * GET /binding/:domain
 * Return stored binding for domain (exactly as saved)
 */
app.get('/binding/:domain', async (req, res) => {
  try {
    const { domain } = req.params;
    
    const binding = vaultStorage.getBinding(domain);
    
    if (!binding) {
      return res.status(404).json({ error: 'Binding not found' });
    }
    
    // Return binding exactly as stored (including vault_sig and log_index)
    res.json(binding);
    
  } catch (error) {
    console.error('Error retrieving binding:', error);
    res.status(500).json({ error: 'Failed to retrieve binding' });
  }
});

/**
 * GET /log/:start
 * Return log entries from starting index
 */
app.get('/log/:start', async (req, res) => {
  try {
    const startIndex = parseInt(req.params.start);
    
    if (isNaN(startIndex) || startIndex < 0) {
      return res.status(400).json({ error: 'Invalid start index' });
    }
    
    const entries = vaultStorage.getLogFrom(startIndex);
    
    res.json({
      start: startIndex,
      entries
    });
    
  } catch (error) {
    console.error('Error retrieving log:', error);
    res.status(500).json({ error: 'Failed to retrieve log' });
  }
});

/**
 * GET /stats
 * Return Vault statistics
 */
app.get('/stats', async (req, res) => {
  try {
    const stats = vaultStorage.getStats();
    res.json(stats);
  } catch (error) {
    console.error('Error retrieving stats:', error);
    res.status(500).json({ error: 'Failed to retrieve stats' });
  }
});

/**
 * GET /health
 * Health check endpoint
 */
app.get('/health', (req, res) => {
  res.json({ 
    status: 'healthy',
    timestamp: nowEpochSeconds(),
    version: '1.0.0'
  });
});

// Error handling middleware
app.use((error, req, res, next) => {
  console.error('Vault server error:', error);
  res.status(500).json({ error: 'Internal server error' });
});

// Start server
init();
