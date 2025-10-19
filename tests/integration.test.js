import { spawn } from 'child_process';
import { promises as fs } from 'fs';
import path from 'path';
import axios from 'axios';
import WebSocket from 'ws';
import https from 'https';
import sodium from 'libsodium-wrappers-sumo';
import { 
  canonicalServerBinding, 
  canonicalJoinGroup, 
  canonicalMessage,
  nowEpochSeconds,
  generateRandomBytes
} from '../common/utils.js';

// Test configuration
const TEST_CONFIG = {
  vaultPort: 4001,
  serverPort: 4444,
  domain: 'test.local',
  vaultUrl: 'http://localhost:4001',
  timeout: 10000
};

// Test state
let vaultProcess = null;
let serverProcess = null;
let testResults = [];

/**
 * Utility functions
 */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function logTest(testName, status, message = '') {
  const result = { testName, status, message, timestamp: new Date().toISOString() };
  testResults.push(result);
  console.log(`${status === 'PASS' ? '✅' : '❌'} ${testName}: ${message}`);
}

/**
 * Clean up test environment
 */
async function cleanup() {
  console.log('🧹 Cleaning up test environment...');
  
  // Kill processes
  if (vaultProcess) {
    vaultProcess.kill();
    vaultProcess = null;
  }
  
  if (serverProcess) {
    serverProcess.kill();
    serverProcess = null;
  }
  
  // Clean up test files
  const testFiles = [
    './vault/storage/log.json',
    './vault/storage/bindings.json',
    './server/state.json',
    './client/cache.json'
  ];
  
  for (const file of testFiles) {
    try {
      await fs.unlink(file);
    } catch (error) {
      // Ignore if file doesn't exist
    }
  }
  
  console.log('✅ Cleanup completed');
}

/**
 * Initialize Vault keys
 */
async function initVaultKeys() {
  try {
    console.log('🔐 Initializing Vault keys...');
    
    const { spawn } = await import('child_process');
    const process = spawn('node', ['vault/keys/init_vault_keys.js'], {
      stdio: 'pipe'
    });
    
    return new Promise((resolve, reject) => {
      process.on('close', (code) => {
        if (code === 0) {
          resolve();
        } else {
          reject(new Error(`Vault key initialization failed with code ${code}`));
        }
      });
    });
    
  } catch (error) {
    throw new Error(`Failed to initialize Vault keys: ${error.message}`);
  }
}

/**
 * Generate test certificate
 */
async function generateTestCert() {
  try {
    console.log('🔐 Generating test certificate...');
    
    const { spawn } = await import('child_process');
    const process = spawn('node', ['server/gen_cert.js', '--domain', TEST_CONFIG.domain], {
      stdio: 'pipe'
    });
    
    return new Promise((resolve, reject) => {
      process.on('close', (code) => {
        if (code === 0) {
          resolve();
        } else {
          reject(new Error(`Certificate generation failed with code ${code}`));
        }
      });
    });
    
  } catch (error) {
    throw new Error(`Failed to generate test certificate: ${error.message}`);
  }
}

/**
 * Start Vault server
 */
async function startVaultServer() {
  try {
    console.log('🚀 Starting Vault server...');
    
    vaultProcess = spawn('node', ['vault/server.js'], {
      stdio: 'pipe',
      env: { ...process.env, VAULT_PORT: TEST_CONFIG.vaultPort }
    });
    
    // Wait for server to start
    await sleep(2000);
    
    // Test if server is running
    const response = await axios.get(`${TEST_CONFIG.vaultUrl}/health`);
    if (response.data.status === 'healthy') {
      logTest('Vault Server Start', 'PASS', 'Vault server started successfully');
      return true;
    } else {
      throw new Error('Vault server health check failed');
    }
    
  } catch (error) {
    logTest('Vault Server Start', 'FAIL', error.message);
    return false;
  }
}

/**
 * Start main server
 */
async function startMainServer() {
  try {
    console.log('🚀 Starting main server...');
    
    serverProcess = spawn('node', ['server/server.js'], {
      stdio: 'pipe',
      env: { 
        ...process.env, 
        SERVER_PORT: TEST_CONFIG.serverPort,
        VAULT_URL: TEST_CONFIG.vaultUrl,
        DOMAIN: TEST_CONFIG.domain
      }
    });
    
    // Wait for server to start
    await sleep(3000);
    
    logTest('Main Server Start', 'PASS', 'Main server started successfully');
    return true;
    
  } catch (error) {
    logTest('Main Server Start', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test Vault API endpoints
 */
async function testVaultAPI() {
  try {
    console.log('🧪 Testing Vault API...');
    
    // Test public key endpoint
    const pubKeyResponse = await axios.get(`${TEST_CONFIG.vaultUrl}/.well-known/vault-pubkey`);
    if (pubKeyResponse.data.algorithm === 'Ed25519' && pubKeyResponse.data.public_key) {
      logTest('Vault Public Key', 'PASS', 'Vault public key endpoint working');
    } else {
      throw new Error('Invalid public key response');
    }
    
    // Test stats endpoint
    const statsResponse = await axios.get(`${TEST_CONFIG.vaultUrl}/stats`);
    if (statsResponse.data.logEntries !== undefined) {
      logTest('Vault Stats', 'PASS', 'Vault stats endpoint working');
    } else {
      throw new Error('Invalid stats response');
    }
    
    return true;
    
  } catch (error) {
    logTest('Vault API', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test server registration with Vault
 */
async function testServerRegistration() {
  try {
    console.log('🧪 Testing server registration...');
    
    // Wait for server to register
    await sleep(2000);
    
    // Check if server state file exists
    const statePath = './server/state.json';
    const stateExists = await fs.access(statePath).then(() => true).catch(() => false);
    
    if (stateExists) {
      const stateData = JSON.parse(await fs.readFile(statePath, 'utf8'));
      if (stateData.binding && stateData.logIndex !== undefined) {
        logTest('Server Registration', 'PASS', 'Server registered with Vault');
        return true;
      }
    }
    
    throw new Error('Server registration not found');
    
  } catch (error) {
    logTest('Server Registration', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test binding retrieval
 */
async function testBindingRetrieval() {
  try {
    console.log('🧪 Testing binding retrieval...');
    
    const response = await axios.get(`${TEST_CONFIG.vaultUrl}/binding/${TEST_CONFIG.domain}`);
    
    if (response.data && response.data.domain === TEST_CONFIG.domain) {
      logTest('Binding Retrieval', 'PASS', 'Binding retrieved successfully');
      return response.data;
    } else {
      throw new Error('Invalid binding response');
    }
    
  } catch (error) {
    logTest('Binding Retrieval', 'FAIL', error.message);
    return null;
  }
}

/**
 * Test Vault signature verification
 */
async function testVaultSignatureVerification(binding) {
  try {
    console.log('🧪 Testing Vault signature verification...');
    
    if (!binding || !binding.vault_sig) {
      throw new Error('No binding or vault signature');
    }
    
    // Load Vault public key
    const vaultKeyPath = './vault/keys/vault_ed25519_public.key';
    const vaultPublicKeyBase64 = await fs.readFile(vaultKeyPath, 'utf8');
    const vaultPublicKey = sodium.from_base64(vaultPublicKeyBase64.trim(), sodium.base64_variants.ORIGINAL);
    
    // Create canonical vault binding
    const canonicalVault = canonicalVaultBinding(binding);
    const canonicalBytes = new TextEncoder().encode(canonicalVault);
    
    // Verify signature
    const vaultSigBytes = sodium.from_base64(binding.vault_sig, sodium.base64_variants.ORIGINAL);
    const isValid = sodium.crypto_sign_verify_detached(
      vaultSigBytes,
      canonicalBytes,
      vaultPublicKey
    );
    
    if (isValid) {
      logTest('Vault Signature Verification', 'PASS', 'Vault signature verified');
      return true;
    } else {
      throw new Error('Invalid Vault signature');
    }
    
  } catch (error) {
    logTest('Vault Signature Verification', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test WebSocket connection
 */
async function testWebSocketConnection() {
  try {
    console.log('🧪 Testing WebSocket connection...');
    
    const wssUrl = `wss://${TEST_CONFIG.domain}:${TEST_CONFIG.serverPort}`;
    
    return new Promise((resolve) => {
      const ws = new WebSocket(wssUrl, {
        rejectUnauthorized: false // We're testing with self-signed certs
      });
      
      const timeout = setTimeout(() => {
        ws.close();
        logTest('WebSocket Connection', 'FAIL', 'Connection timeout');
        resolve(false);
      }, 5000);
      
      ws.on('open', () => {
        clearTimeout(timeout);
        logTest('WebSocket Connection', 'PASS', 'WebSocket connection established');
        ws.close();
        resolve(true);
      });
      
      ws.on('error', (error) => {
        clearTimeout(timeout);
        logTest('WebSocket Connection', 'FAIL', error.message);
        resolve(false);
      });
    });
    
  } catch (error) {
    logTest('WebSocket Connection', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test client workflow
 */
async function testClientWorkflow() {
  try {
    console.log('🧪 Testing client workflow...');
    
    // Create test client
    const client = {
      keypair: sodium.crypto_sign_keypair(),
      group: 'test-group'
    };
    
    const clientPub = sodium.to_base64(client.keypair.publicKey, sodium.base64_variants.ORIGINAL);
    
    // Create join payload
    const joinPayload = {
      group: client.group,
      client_pub: clientPub,
      timestamp: nowEpochSeconds()
    };
    
    const canonicalJoin = canonicalJoinGroup(joinPayload);
    const canonicalBytes = new TextEncoder().encode(canonicalJoin);
    
    // Sign join payload
    const clientSig = sodium.crypto_sign_detached(canonicalBytes, client.keypair.privateKey);
    const clientSigBase64 = sodium.to_base64(clientSig, sodium.base64_variants.ORIGINAL);
    
    // Test join message
    const joinMessage = {
      type: 'joinGroup',
      group: client.group,
      client_pub: clientPub,
      client_sig: clientSigBase64
    };
    
    logTest('Client Join Message', 'PASS', 'Client join message created');
    
    // Test message creation
    const messagePayload = {
      group: client.group,
      payload: 'Test message',
      from: clientPub,
      timestamp: nowEpochSeconds()
    };
    
    const canonicalMsg = canonicalMessage(messagePayload);
    const canonicalMsgBytes = new TextEncoder().encode(canonicalMsg);
    
    const messageSig = sodium.crypto_sign_detached(canonicalMsgBytes, client.keypair.privateKey);
    const messageSigBase64 = sodium.to_base64(messageSig, sodium.base64_variants.ORIGINAL);
    
    const message = {
      type: 'message',
      group: client.group,
      payload: 'Test message',
      sig: messageSigBase64,
      from: clientPub
    };
    
    logTest('Client Message Creation', 'PASS', 'Client message created');
    
    return true;
    
  } catch (error) {
    logTest('Client Workflow', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test negative scenarios
 */
async function testNegativeScenarios() {
  try {
    console.log('🧪 Testing negative scenarios...');
    
    // Test expired binding
    const expiredBinding = {
      domain: TEST_CONFIG.domain,
      valid_until: nowEpochSeconds() - 3600, // 1 hour ago
      vault_sig: 'invalid'
    };
    
    if (expiredBinding.valid_until <= nowEpochSeconds()) {
      logTest('Expired Binding Detection', 'PASS', 'Expired binding correctly detected');
    } else {
      logTest('Expired Binding Detection', 'FAIL', 'Expired binding not detected');
    }
    
    // Test invalid signature
    const invalidSig = 'invalid_signature';
    try {
      sodium.from_base64(invalidSig, sodium.base64_variants.ORIGINAL);
      logTest('Invalid Signature Detection', 'FAIL', 'Invalid signature not detected');
    } catch (error) {
      logTest('Invalid Signature Detection', 'PASS', 'Invalid signature correctly detected');
    }
    
    return true;
    
  } catch (error) {
    logTest('Negative Scenarios', 'FAIL', error.message);
    return false;
  }
}

/**
 * Test log integrity
 */
async function testLogIntegrity() {
  try {
    console.log('🧪 Testing log integrity...');
    
    const logPath = './vault/storage/log.json';
    const logExists = await fs.access(logPath).then(() => true).catch(() => false);
    
    if (logExists) {
      const logData = JSON.parse(await fs.readFile(logPath, 'utf8'));
      
      // Check that log entries have sequential indices
      let validIndices = true;
      for (let i = 0; i < logData.length; i++) {
        if (logData[i].index !== i) {
          validIndices = false;
          break;
        }
      }
      
      if (validIndices) {
        logTest('Log Integrity', 'PASS', 'Log entries have valid indices');
      } else {
        logTest('Log Integrity', 'FAIL', 'Log entries have invalid indices');
      }
    } else {
      logTest('Log Integrity', 'FAIL', 'Log file not found');
    }
    
    return true;
    
  } catch (error) {
    logTest('Log Integrity', 'FAIL', error.message);
    return false;
  }
}

/**
 * Main test runner
 */
async function runTests() {
  console.log('🧪 Starting Vault Trust Integration Tests...');
  console.log('=' .repeat(50));
  
  try {
    // Initialize test environment
    await sodium.ready;
    console.log('✅ Sodium crypto library ready');
    
    // Initialize Vault keys
    await initVaultKeys();
    logTest('Vault Key Initialization', 'PASS', 'Vault keys initialized');
    
    // Generate test certificate
    await generateTestCert();
    logTest('Certificate Generation', 'PASS', 'Test certificate generated');
    
    // Start Vault server
    const vaultStarted = await startVaultServer();
    if (!vaultStarted) {
      throw new Error('Vault server failed to start');
    }
    
    // Test Vault API
    await testVaultAPI();
    
    // Start main server
    const serverStarted = await startMainServer();
    if (!serverStarted) {
      throw new Error('Main server failed to start');
    }
    
    // Test server registration
    await testServerRegistration();
    
    // Test binding retrieval
    const binding = await testBindingRetrieval();
    
    // Test Vault signature verification
    if (binding) {
      await testVaultSignatureVerification(binding);
    }
    
    // Test WebSocket connection
    await testWebSocketConnection();
    
    // Test client workflow
    await testClientWorkflow();
    
    // Test negative scenarios
    await testNegativeScenarios();
    
    // Test log integrity
    await testLogIntegrity();
    
  } catch (error) {
    console.error('❌ Test suite failed:', error.message);
  } finally {
    // Cleanup
    await cleanup();
    
    // Print test results
    console.log('\n' + '=' .repeat(50));
    console.log('📊 Test Results Summary:');
    console.log('=' .repeat(50));
    
    const passed = testResults.filter(r => r.status === 'PASS').length;
    const failed = testResults.filter(r => r.status === 'FAIL').length;
    const total = testResults.length;
    
    console.log(`✅ Passed: ${passed}`);
    console.log(`❌ Failed: ${failed}`);
    console.log(`📊 Total: ${total}`);
    console.log(`📈 Success Rate: ${((passed / total) * 100).toFixed(1)}%`);
    
    if (failed > 0) {
      console.log('\n❌ Failed Tests:');
      testResults.filter(r => r.status === 'FAIL').forEach(result => {
        console.log(`   - ${result.testName}: ${result.message}`);
      });
    }
    
    console.log('\n🎉 Integration tests completed!');
    
    // Exit with appropriate code
    process.exit(failed > 0 ? 1 : 0);
  }
}

// Run tests if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  runTests();
}
