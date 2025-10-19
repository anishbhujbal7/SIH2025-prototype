import https from 'https';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { WebSocketServer } from 'ws';
import axios from 'axios';
import sodium from 'libsodium-wrappers-sumo';
import { 
  canonicalServerBinding, 
  canonicalJoinGroup, 
  canonicalMessage,
  nowEpochSeconds,
  generateRandomBytes,
  writeBase64Key,
  readBase64Key
} from '../common/utils.js';

const PORT = process.env.SERVER_PORT || 4443;
const VAULT_URL = process.env.VAULT_URL || 'http://localhost:4000';
const DOMAIN = process.env.DOMAIN || 'hqchat.local';

// Global state
let serverSigningKeypair;
let serverState = {
  binding: null,
  logIndex: null,
  groups: new Map(), // group -> Set of client connections
  clients: new Map() // clientId -> { connection, publicKey, group }
};

/**
 * Initialize server signing keypair
 */
async function initServerKeys() {
  try {
    const keysDir = './server/keys';
    const privateKeyPath = path.join(keysDir, 'server_ed25519_private.key');
    const publicKeyPath = path.join(keysDir, 'server_ed25519_public.key');
    
    // Check if keys exist
    if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
      console.log('✅ Server signing keys already exist');
      const privateKey = readBase64Key(privateKeyPath);
      const publicKey = readBase64Key(publicKeyPath);
      serverSigningKeypair = {
        privateKey: sodium.from_base64(privateKey, sodium.base64_variants.ORIGINAL),
        publicKey: sodium.from_base64(publicKey, sodium.base64_variants.ORIGINAL)
      };
      return;
    }
    
    console.log('🔐 Generating server signing keypair...');
    
    // Generate Ed25519 keypair
    const keypair = sodium.crypto_sign_keypair();
    
    // Save keys
    const privateKeyBase64 = sodium.to_base64(keypair.privateKey, sodium.base64_variants.ORIGINAL);
    const publicKeyBase64 = sodium.to_base64(keypair.publicKey, sodium.base64_variants.ORIGINAL);
    
    writeBase64Key(privateKeyPath, privateKeyBase64);
    writeBase64Key(publicKeyPath, publicKeyBase64);
    
    serverSigningKeypair = keypair;
    console.log('✅ Server signing keys generated');
    
  } catch (error) {
    throw new Error(`Failed to initialize server keys: ${error.message}`);
  }
}

/**
 * Load TLS certificate and key
 */
function loadTLSCredentials() {
  try {
    const certPath = './server/keys/server_cert.pem';
    const keyPath = './server/keys/server_key.pem';
    
    if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
      throw new Error('TLS certificate not found. Run npm run gen:cert first.');
    }
    
    const cert = fs.readFileSync(certPath, 'utf8');
    const key = fs.readFileSync(keyPath, 'utf8');
    
    return { cert, key };
  } catch (error) {
    throw new Error(`Failed to load TLS credentials: ${error.message}`);
  }
}

/**
 * Compute SPKI pin from certificate
 */
function computeSpkiPin(cert) {
  try {
    const certObj = new crypto.X509Certificate(cert);
    const publicKey = certObj.publicKey;
    const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
    const hash = crypto.createHash('sha256').update(spkiDer).digest();
    return 'sha256/' + hash.toString('base64');
  } catch (error) {
    throw new Error(`Failed to compute SPKI pin: ${error.message}`);
  }
}

/**
 * Register server with Vault
 */
async function registerWithVault() {
  try {
    console.log('📡 Registering server with Vault...');
    
    // Load TLS certificate to compute SPKI pin
    const { cert } = loadTLSCredentials();
    const spkiPin = computeSpkiPin(cert);
    
    // Generate ephemeral X25519 keypair
    const ephemeralKeypair = sodium.crypto_kx_keypair();
    const ephemeralPub = sodium.to_base64(ephemeralKeypair.publicKey, sodium.base64_variants.ORIGINAL);
    
    // Generate server random
    const serverRandom = generateRandomBytes(32);
    
    // Set binding validity
    const validUntil = nowEpochSeconds() + 3600; // 1 hour
    
    // Create server binding
    const serverBinding = {
      domain: DOMAIN,
      ephemeral_pub: ephemeralPub,
      server_random: serverRandom,
      valid_until: validUntil
    };
    
    // Create canonical binding and sign
    const canonicalBinding = canonicalServerBinding(serverBinding);
    const canonicalBytes = new TextEncoder().encode(canonicalBinding);
    const sigServer = sodium.crypto_sign_detached(canonicalBytes, serverSigningKeypair.privateKey);
    const sigServerBase64 = sodium.to_base64(sigServer, sodium.base64_variants.ORIGINAL);
    
    // Get server public key
    const signingPub = sodium.to_base64(serverSigningKeypair.publicKey, sodium.base64_variants.ORIGINAL);
    
    // Register with Vault
    const registrationPayload = {
      domain: DOMAIN,
      signing_pub: signingPub,
      spki_pin: spkiPin,
      ephemeral_pub: ephemeralPub,
      server_random: serverRandom,
      sig_server: sigServerBase64,
      valid_until: validUntil,
      policy: {
        allowed_ciphers: ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'],
        min_tls_version: '1.3',
        allow_dns_resolution: true,
        allowed_ips: []
      }
    };
    
    const response = await axios.post(`${VAULT_URL}/register`, registrationPayload);
    
    if (response.data.ok) {
      serverState.binding = registrationPayload;
      serverState.logIndex = response.data.log_index;
      
      // Save state
      const statePath = './server/state.json';
      fs.writeFileSync(statePath, JSON.stringify(serverState, null, 2));
      
      console.log(`✅ Server registered with Vault (log index: ${serverState.logIndex})`);
      console.log(`🔑 SPKI Pin: ${spkiPin}`);
    } else {
      throw new Error('Vault registration failed');
    }
    
  } catch (error) {
    throw new Error(`Failed to register with Vault: ${error.message}`);
  }
}

/**
 * Handle WebSocket connection
 */
function handleWebSocketConnection(ws, req) {
  const clientId = crypto.randomUUID();
  console.log(`🔌 New WebSocket connection: ${clientId}`);
  
  // Store client connection
  serverState.clients.set(clientId, {
    connection: ws,
    publicKey: null,
    group: null
  });
  
  ws.on('message', (data) => {
    try {
      const message = JSON.parse(data.toString());
      handleWebSocketMessage(clientId, message);
    } catch (error) {
      console.error('Invalid WebSocket message:', error);
      ws.send(JSON.stringify({ error: 'Invalid message format' }));
    }
  });
  
  ws.on('close', () => {
    console.log(`🔌 WebSocket connection closed: ${clientId}`);
    
    const client = serverState.clients.get(clientId);
    if (client && client.group) {
      // Remove from group
      const groupClients = serverState.groups.get(client.group);
      if (groupClients) {
        groupClients.delete(clientId);
        if (groupClients.size === 0) {
          serverState.groups.delete(client.group);
        }
      }
    }
    
    serverState.clients.delete(clientId);
  });
  
  ws.on('error', (error) => {
    console.error(`WebSocket error for client ${clientId}:`, error);
  });
}

/**
 * Handle WebSocket messages
 */
function handleWebSocketMessage(clientId, message) {
  const client = serverState.clients.get(clientId);
  if (!client) return;
  
  switch (message.type) {
    case 'joinGroup':
      handleJoinGroup(clientId, message);
      break;
    case 'message':
      handleGroupMessage(clientId, message);
      break;
    default:
      client.connection.send(JSON.stringify({ error: 'Unknown message type' }));
  }
}

/**
 * Handle join group request
 */
function handleJoinGroup(clientId, message) {
  try {
    const { group, client_pub, client_sig } = message;
    
    if (!group || !client_pub || !client_sig) {
      throw new Error('Missing required fields');
    }
    
    // Create canonical join payload
    const joinPayload = {
      group,
      client_pub,
      timestamp: nowEpochSeconds()
    };
    
    const canonicalJoin = canonicalJoinGroup(joinPayload);
    const canonicalBytes = new TextEncoder().encode(canonicalJoin);
    
    // Verify client signature
    const clientPubBytes = sodium.from_base64(client_pub, sodium.base64_variants.ORIGINAL);
    const clientSigBytes = sodium.from_base64(client_sig, sodium.base64_variants.ORIGINAL);
    
    const isValidSig = sodium.crypto_sign_verify_detached(
      clientSigBytes,
      canonicalBytes,
      clientPubBytes
    );
    
    if (!isValidSig) {
      throw new Error('Invalid client signature');
    }
    
    // Add client to group
    if (!serverState.groups.has(group)) {
      serverState.groups.set(group, new Set());
    }
    
    serverState.groups.get(group).add(clientId);
    
    // Update client info
    const client = serverState.clients.get(clientId);
    client.publicKey = clientPubBytes;
    client.group = group;
    
    console.log(`👥 Client ${clientId} joined group: ${group}`);
    
    // Send confirmation
    client.connection.send(JSON.stringify({
      type: 'joined',
      group,
      timestamp: nowEpochSeconds()
    }));
    
    // Broadcast to other group members
    broadcastToGroup(group, {
      type: 'memberJoined',
      clientId,
      group,
      timestamp: nowEpochSeconds()
    }, clientId);
    
  } catch (error) {
    console.error('Join group error:', error);
    const client = serverState.clients.get(clientId);
    if (client) {
      client.connection.send(JSON.stringify({ error: error.message }));
    }
  }
}

/**
 * Handle group message
 */
function handleGroupMessage(clientId, message) {
  try {
    const { group, payload, sig, from } = message;
    
    const client = serverState.clients.get(clientId);
    if (!client || client.group !== group) {
      throw new Error('Client not in group');
    }
    
    // Create canonical message payload
    const messagePayload = {
      group,
      payload,
      from,
      timestamp: nowEpochSeconds()
    };
    
    const canonicalMessage = canonicalMessage(messagePayload);
    const canonicalBytes = new TextEncoder().encode(canonicalMessage);
    
    // Verify message signature
    const clientPubBytes = client.publicKey;
    const sigBytes = sodium.from_base64(sig, sodium.base64_variants.ORIGINAL);
    
    const isValidSig = sodium.crypto_sign_verify_detached(
      sigBytes,
      canonicalBytes,
      clientPubBytes
    );
    
    if (!isValidSig) {
      throw new Error('Invalid message signature');
    }
    
    console.log(`💬 Message from ${clientId} in group ${group}: ${payload}`);
    
    // Broadcast to all group members
    broadcastToGroup(group, {
      type: 'message',
      group,
      payload,
      from: clientId,
      timestamp: nowEpochSeconds()
    });
    
  } catch (error) {
    console.error('Group message error:', error);
    const client = serverState.clients.get(clientId);
    if (client) {
      client.connection.send(JSON.stringify({ error: error.message }));
    }
  }
}

/**
 * Broadcast message to all members of a group
 */
function broadcastToGroup(group, message, excludeClientId = null) {
  const groupClients = serverState.groups.get(group);
  if (!groupClients) return;
  
  const messageStr = JSON.stringify(message);
  
  for (const clientId of groupClients) {
    if (clientId === excludeClientId) continue;
    
    const client = serverState.clients.get(clientId);
    if (client && client.connection.readyState === WebSocket.OPEN) {
      try {
        client.connection.send(messageStr);
      } catch (error) {
        console.error(`Failed to send message to client ${clientId}:`, error);
      }
    }
  }
}

/**
 * Initialize and start server
 */
async function init() {
  try {
    console.log('🚀 Initializing server...');
    
    // Wait for sodium
    await sodium.ready;
    console.log('✅ Sodium crypto library ready');
    
    // Initialize server keys
    await initServerKeys();
    
    // Load TLS credentials
    const { cert, key } = loadTLSCredentials();
    
    // Register with Vault
    await registerWithVault();
    
    
// Create HTTPS server
const server = https.createServer({
  cert,
  key,
  minVersion: 'TLSv1.3',
  ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256'
});

// Create WebSocket server bound to the HTTPS server
const wss = new WebSocketServer({ server });

wss.on('connection', (ws, req) => {
  // Check TLS connection
  if (req.socket.authorized) {
    console.log('🔒 TLS connection authorized');
    handleWebSocketConnection(ws, req);
  } else {
    console.log('❌ TLS connection not authorized');
    ws.close();
  }
});

// Start HTTPS + WebSocket server
server.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`🔗 WSS endpoint: wss://localhost:${PORT}`);
  console.log(`🌐 Domain: ${DOMAIN}`);
  console.log('⚠️  PRODUCTION WARNING: Server uses self-signed certificates!');
  console.warn('⚠️  In production, use proper certificate management or HSM.');
});
    
  } catch (error) {
    console.error('❌ Failed to initialize server:', error.message);
    process.exit(1);
  }
}

// Start server
init();
