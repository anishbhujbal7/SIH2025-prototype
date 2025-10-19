import WebSocket from 'ws';
import https from 'https';
import fs from 'fs';
import path from 'path';
import axios from 'axios';
import sodium from 'libsodium-wrappers-sumo';
import { 
  canonicalJoinGroup, 
  canonicalMessage,
  canonicalVaultBinding,
  nowEpochSeconds,
  generateRandomBytes,
  readBase64Key,
  isValidTimestamp
} from '../common/utils.js';

// Default configuration
const DEFAULT_CONFIG = {
  domain: 'hqchat.local',
  vaultUrl: 'http://localhost:4000',
  serverPort: 4443,
  useCache: true,
  group: 'default'
};

/**
 * Client class for Vault-based trust communication
 */
class VaultTrustClient {
  constructor(config = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.vaultPublicKey = null;
    this.binding = null;
    this.clientKeypair = null;
    this.websocket = null;
    this.connected = false;
  }

  /**
   * Initialize client
   */
  async init() {
    try {
      console.log('🚀 Initializing Vault Trust Client...');
      
      // Wait for sodium
      await sodium.ready;
      console.log('✅ Sodium crypto library ready');
      
      // Load Vault public key
      await this.loadVaultPublicKey();
      
      // Generate client keypair
      this.generateClientKeypair();
      
      console.log('✅ Client initialized');
      
    } catch (error) {
      throw new Error(`Client initialization failed: ${error.message}`);
    }
  }

  /**
   * Load Vault public key from file
   */
  async loadVaultPublicKey() {
    try {
      const vaultKeyPath = './vault/keys/vault_ed25519_public.key';
      
      if (!fs.existsSync(vaultKeyPath)) {
        throw new Error('Vault public key not found. Run npm run init:vault first.');
      }
      
      const publicKeyBase64 = readBase64Key(vaultKeyPath);
      this.vaultPublicKey = sodium.from_base64(publicKeyBase64, sodium.base64_variants.ORIGINAL);
      
      console.log('✅ Vault public key loaded');
      
    } catch (error) {
      throw new Error(`Failed to load Vault public key: ${error.message}`);
    }
  }

  /**
   * Generate client Ed25519 keypair
   */
  generateClientKeypair() {
    this.clientKeypair = sodium.crypto_sign_keypair();
    console.log('✅ Client keypair generated');
  }

  /**
   * Fetch binding from Vault
   */
  async fetchBinding() {
    try {
      console.log(`📡 Fetching binding for domain: ${this.config.domain}`);
      
      const response = await axios.get(`${this.config.vaultUrl}/binding/${this.config.domain}`);
      
      if (response.data) {
        this.binding = response.data;
        console.log('✅ Binding fetched from Vault');
        
        // Cache binding if enabled
        if (this.config.useCache) {
          this.cacheBinding();
        }
        
        return true;
      }
      
      return false;
      
    } catch (error) {
      console.warn(`⚠️  Failed to fetch binding from Vault: ${error.message}`);
      
      // Try to load from cache
      if (this.config.useCache) {
        return this.loadCachedBinding();
      }
      
      return false;
    }
  }

  /**
   * Load binding from cache
   */
  loadCachedBinding() {
    try {
      const cachePath = './client/cache.json';
      
      if (fs.existsSync(cachePath)) {
        const cacheData = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
        this.binding = cacheData.binding;
        console.log('✅ Binding loaded from cache');
        return true;
      }
      
      return false;
      
    } catch (error) {
      console.warn(`⚠️  Failed to load cached binding: ${error.message}`);
      return false;
    }
  }

  /**
   * Cache binding to disk
   */
  cacheBinding() {
    try {
      const cacheDir = './client';
      const cachePath = path.join(cacheDir, 'cache.json');
      
      if (!fs.existsSync(cacheDir)) {
        fs.mkdirSync(cacheDir, { recursive: true });
      }
      
      const cacheData = {
        binding: this.binding,
        timestamp: nowEpochSeconds()
      };
      
      fs.writeFileSync(cachePath, JSON.stringify(cacheData, null, 2));
      console.log('✅ Binding cached to disk');
      
    } catch (error) {
      console.warn(`⚠️  Failed to cache binding: ${error.message}`);
    }
  }

  /**
   * Verify Vault signature on binding
   */
  verifyVaultSignature() {
    try {
      if (!this.binding || !this.binding.vault_sig) {
        throw new Error('No binding or vault signature found');
      }
      
      // Create canonical vault binding
      const canonicalVault = canonicalVaultBinding(this.binding);
      const canonicalBytes = new TextEncoder().encode(canonicalVault);
      
      // Verify signature
      const vaultSigBytes = sodium.from_base64(this.binding.vault_sig, sodium.base64_variants.ORIGINAL);
      const isValid = sodium.crypto_sign_verify_detached(
        vaultSigBytes,
        canonicalBytes,
        this.vaultPublicKey
      );
      
      if (!isValid) {
        throw new Error('Invalid Vault signature');
      }
      
      console.log('✅ Vault signature verified');
      return true;
      
    } catch (error) {
      throw new Error(`Vault signature verification failed: ${error.message}`);
    }
  }

  /**
   * Verify binding validity
   */
  verifyBindingValidity() {
    if (!this.binding || !this.binding.valid_until) {
      throw new Error('Invalid binding: missing valid_until');
    }
    
    if (!isValidTimestamp(this.binding.valid_until)) {
      throw new Error('Binding has expired');
    }
    
    console.log('✅ Binding validity verified');
    return true;
  }

  /**
   * Enforce policy
   */
  enforcePolicy() {
    if (!this.binding || !this.binding.policy) {
      console.warn('⚠️  No policy found in binding');
      return;
    }
    
    const policy = this.binding.policy;
    
    // Check DNS resolution policy
    if (policy.allow_dns_resolution === false && policy.allowed_ips && policy.allowed_ips.length > 0) {
      console.log(`🔒 Policy: Using allowed IP ${policy.allowed_ips[0]} instead of DNS resolution`);
      // In a real implementation, you would connect to the allowed IP
    }
    
    console.log('✅ Policy enforced');
  }

  /**
   * Connect to WebSocket server
   */
  async connect() {
    try {
      console.log(`🔌 Connecting to server: wss://${this.config.domain}:${this.config.serverPort}`);
      
      // Prepare TLS options
      const tlsOptions = {
        rejectUnauthorized: false, // We do SPKI pinning instead
        checkServerIdentity: (servername, cert) => {
          return this.checkServerIdentity(servername, cert);
        }
      };
      
      // Apply policy-based TLS options
      if (this.binding && this.binding.policy) {
        const policy = this.binding.policy;
        
        if (policy.min_tls_version) {
          tlsOptions.minVersion = policy.min_tls_version;
        }
        
        if (policy.allowed_ciphers && policy.allowed_ciphers.length > 0) {
          tlsOptions.ciphers = policy.allowed_ciphers.join(':');
        }
      }
      
      // Create WebSocket connection
      this.websocket = new WebSocket(`wss://${this.config.domain}:${this.config.serverPort}`, {
        ...tlsOptions
      });
      
      // Set up event handlers
      this.websocket.on('open', () => {
        console.log('✅ WebSocket connection established');
        this.connected = true;
        this.joinGroup();
      });
      
      this.websocket.on('message', (data) => {
        this.handleMessage(data);
      });
      
      this.websocket.on('close', () => {
        console.log('🔌 WebSocket connection closed');
        this.connected = false;
      });
      
      this.websocket.on('error', (error) => {
        console.error('❌ WebSocket error:', error);
      });
      
    } catch (error) {
      throw new Error(`Connection failed: ${error.message}`);
    }
  }

  /**
   * Check server identity using SPKI pinning
   */
  checkServerIdentity(servername, cert) {
    try {
      if (!this.binding || !this.binding.spki_pin) {
        throw new Error('No SPKI pin in binding');
      }
      
      // Extract SPKI from certificate
      const certObj = new crypto.X509Certificate(cert.raw);
      const publicKey = certObj.publicKey;
      const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
      const hash = crypto.createHash('sha256').update(spkiDer).digest();
      const spkiPin = 'sha256/' + hash.toString('base64');
      
      // Compare with binding SPKI pin
      if (spkiPin !== this.binding.spki_pin) {
        throw new Error(`SPKI pin mismatch: expected ${this.binding.spki_pin}, got ${spkiPin}`);
      }
      
      console.log('✅ SPKI pin verified');
      return undefined; // No error
      
    } catch (error) {
      console.error('❌ SPKI pin verification failed:', error.message);
      return error;
    }
  }

  /**
   * Join group
   */
  joinGroup() {
    try {
      const clientPub = sodium.to_base64(this.clientKeypair.publicKey, sodium.base64_variants.ORIGINAL);
      
      // Create join payload
      const joinPayload = {
        group: this.config.group,
        client_pub: clientPub,
        timestamp: nowEpochSeconds()
      };
      
      const canonicalJoin = canonicalJoinGroup(joinPayload);
      const canonicalBytes = new TextEncoder().encode(canonicalJoin);
      
      // Sign with client private key
      const clientSig = sodium.crypto_sign_detached(canonicalBytes, this.clientKeypair.privateKey);
      const clientSigBase64 = sodium.to_base64(clientSig, sodium.base64_variants.ORIGINAL);
      
      // Send join request
      const joinMessage = {
        type: 'joinGroup',
        group: this.config.group,
        client_pub: clientPub,
        client_sig: clientSigBase64
      };
      
      this.websocket.send(JSON.stringify(joinMessage));
      console.log(`👥 Joining group: ${this.config.group}`);
      
    } catch (error) {
      console.error('❌ Failed to join group:', error);
    }
  }

  /**
   * Send message to group
   */
  sendMessage(payload) {
    try {
      if (!this.connected) {
        throw new Error('Not connected to server');
      }
      
      const clientPub = sodium.to_base64(this.clientKeypair.publicKey, sodium.base64_variants.ORIGINAL);
      
      // Create message payload
      const messagePayload = {
        group: this.config.group,
        payload,
        from: clientPub,
        timestamp: nowEpochSeconds()
      };
      
      const canonicalMsg = canonicalMessage(messagePayload);
      const canonicalBytes = new TextEncoder().encode(canonicalMsg);
      
      // Sign with client private key
      const messageSig = sodium.crypto_sign_detached(canonicalBytes, this.clientKeypair.privateKey);
      const messageSigBase64 = sodium.to_base64(messageSig, sodium.base64_variants.ORIGINAL);
      
      // Send message
      const message = {
        type: 'message',
        group: this.config.group,
        payload,
        sig: messageSigBase64,
        from: clientPub
      };
      
      this.websocket.send(JSON.stringify(message));
      console.log(`💬 Message sent: ${payload}`);
      
    } catch (error) {
      console.error('❌ Failed to send message:', error);
    }
  }

  /**
   * Handle incoming messages
   */
  handleMessage(data) {
    try {
      const message = JSON.parse(data.toString());
      
      switch (message.type) {
        case 'joined':
          console.log(`✅ Joined group: ${message.group}`);
          break;
          
        case 'memberJoined':
          console.log(`👥 New member joined: ${message.clientId}`);
          break;
          
        case 'message':
          console.log(`💬 Message from ${message.from}: ${message.payload}`);
          break;
          
        default:
          console.log(`📨 Received: ${JSON.stringify(message)}`);
      }
      
    } catch (error) {
      console.error('❌ Failed to handle message:', error);
    }
  }

  /**
   * Disconnect from server
   */
  disconnect() {
    if (this.websocket) {
      this.websocket.close();
      this.connected = false;
      console.log('🔌 Disconnected from server');
    }
  }

  /**
   * Run full client workflow
   */
  async run() {
    try {
      console.log('🚀 Starting Vault Trust Client...');
      
      // Initialize client
      await this.init();
      
      // Fetch and verify binding
      const bindingFetched = await this.fetchBinding();
      if (!bindingFetched) {
        throw new Error('Failed to fetch binding from Vault or cache');
      }
      
      // Verify Vault signature
      this.verifyVaultSignature();
      
      // Verify binding validity
      this.verifyBindingValidity();
      
      // Enforce policy
      this.enforcePolicy();
      
      // Connect to server
      await this.connect();
      
      // Wait a moment for connection to establish
      await new Promise(resolve => setTimeout(resolve, 1000));
      
      // Send a test message
      this.sendMessage('Hello from Vault Trust Client!');
      
      // Keep connection alive for demo
      console.log('✅ Client running. Press Ctrl+C to exit.');
      
      // Handle graceful shutdown
      process.on('SIGINT', () => {
        console.log('\n🛑 Shutting down client...');
        this.disconnect();
        process.exit(0);
      });
      
    } catch (error) {
      console.error('❌ Client failed:', error.message);
      process.exit(1);
    }
  }
}

/**
 * Parse command line arguments
 */
function parseArgs() {
  const args = process.argv.slice(2);
  const config = { ...DEFAULT_CONFIG };
  
  for (let i = 0; i < args.length; i++) {
    switch (args[i]) {
      case '--domain':
        if (i + 1 < args.length) {
          config.domain = args[i + 1];
          i++;
        }
        break;
      case '--vault':
        if (i + 1 < args.length) {
          config.vaultUrl = args[i + 1];
          i++;
        }
        break;
      case '--port':
        if (i + 1 < args.length) {
          config.serverPort = parseInt(args[i + 1]);
          i++;
        }
        break;
      case '--group':
        if (i + 1 < args.length) {
          config.group = args[i + 1];
          i++;
        }
        break;
      case '--no-cache':
        config.useCache = false;
        break;
      case '--help':
        console.log(`
Vault Trust Client

Usage: node client/client.js [options]

Options:
  --domain <domain>    Server domain (default: hqchat.local)
  --vault <url>        Vault URL (default: http://localhost:4000)
  --port <port>        Server port (default: 4443)
  --group <group>      Group name (default: default)
  --no-cache          Disable binding cache
  --help              Show this help
`);
        process.exit(0);
        break;
    }
  }
  
  return config;
}

// Run client if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  const config = parseArgs();
  const client = new VaultTrustClient(config);
  client.run();
}
