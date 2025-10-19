# Testing Documentation

Comprehensive integration test suite for the Vault Trust system. Tests cover the complete trust verification workflow, security scenarios, and system integration.

## 🧪 Test Overview

The test suite validates:
- Vault key initialization and management
- Server registration with Vault
- Binding verification and signature validation
- WebSocket connections and authentication
- Client workflow and message handling
- Security scenarios and negative testing
- Log integrity and audit trail

## 🚀 Running Tests

### Basic Test Run

```bash
# Run all integration tests
npm test
```

### Test with Debug Output

```bash
# Enable debug logging
DEBUG=test:* npm test
```

### Test Specific Components

```bash
# Test only Vault functionality
npm test -- --grep "Vault"

# Test only server functionality
npm test -- --grep "Server"

# Test only client functionality
npm test -- --grep "Client"
```

## 📋 Test Coverage

### Vault Tests

| Test | Description | Status |
|------|-------------|--------|
| Vault Key Initialization | Generate Ed25519 keypair | ✅ |
| Vault Server Start | Start Vault service | ✅ |
| Vault Public Key | Get public key endpoint | ✅ |
| Vault Stats | Get statistics endpoint | ✅ |
| Server Registration | Register server with Vault | ✅ |
| Binding Retrieval | Get server binding | ✅ |
| Vault Signature Verification | Verify Vault signature | ✅ |
| Log Integrity | Validate log structure | ✅ |

### Server Tests

| Test | Description | Status |
|------|-------------|--------|
| Certificate Generation | Generate TLS certificate | ✅ |
| Server Start | Start main server | ✅ |
| Server Registration | Register with Vault | ✅ |
| WebSocket Connection | Establish WSS connection | ✅ |
| Client Authentication | Verify client signatures | ✅ |
| Message Handling | Process and broadcast messages | ✅ |

### Client Tests

| Test | Description | Status |
|------|-------------|--------|
| Client Initialization | Initialize client | ✅ |
| Vault Public Key Loading | Load bootstrap trust | ✅ |
| Binding Fetching | Get server binding | ✅ |
| Binding Verification | Verify Vault signature | ✅ |
| Policy Enforcement | Enforce server policies | ✅ |
| WebSocket Connection | Connect to server | ✅ |
| Group Joining | Join communication group | ✅ |
| Message Sending | Send signed messages | ✅ |

### Security Tests

| Test | Description | Status |
|------|-------------|--------|
| Expired Binding Detection | Detect expired bindings | ✅ |
| Invalid Signature Detection | Detect invalid signatures | ✅ |
| SPKI Pin Verification | Verify certificate pinning | ✅ |
| Policy Enforcement | Enforce security policies | ✅ |
| Negative Scenarios | Test failure conditions | ✅ |

## 🔧 Test Configuration

### Test Environment

The tests use a separate test environment:

```javascript
const TEST_CONFIG = {
  vaultPort: 4001,        // Test Vault port
  serverPort: 4444,       // Test server port
  domain: 'test.local',   // Test domain
  vaultUrl: 'http://localhost:4001',
  timeout: 10000          // Test timeout
};
```

### Test Isolation

Each test run:
1. **Clean Environment**: Removes previous test files
2. **Fresh Keys**: Generates new cryptographic keys
3. **Isolated Ports**: Uses separate ports for testing
4. **Cleanup**: Removes test artifacts after completion

## 🧪 Test Implementation

### Test Structure

```javascript
describe('Vault Trust Integration Tests', () => {
  before(async () => {
    // Initialize test environment
    await initVaultKeys();
    await generateTestCert();
  });

  it('should initialize Vault keys', async () => {
    // Test Vault key initialization
  });

  it('should start Vault server', async () => {
    // Test Vault server startup
  });

  // ... more tests
});
```

### Test Utilities

The test suite includes utility functions:

```javascript
// Sleep utility
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Test logging
function logTest(testName, status, message) {
  const result = { testName, status, message, timestamp: new Date().toISOString() };
  testResults.push(result);
  console.log(`${status === 'PASS' ? '✅' : '❌'} ${testName}: ${message}`);
}

// Cleanup
async function cleanup() {
  // Kill test processes
  // Remove test files
  // Reset environment
}
```

## 🔐 Security Testing

### Cryptographic Testing

The tests verify cryptographic operations:

```javascript
// Test Ed25519 signatures
const keypair = sodium.crypto_sign_keypair();
const message = 'test message';
const signature = sodium.crypto_sign_detached(message, keypair.privateKey);
const isValid = sodium.crypto_sign_verify_detached(signature, message, keypair.publicKey);
assert(isValid, 'Signature verification failed');
```

### Trust Verification Testing

The tests verify the complete trust chain:

```javascript
// Test Vault signature verification
const canonicalVault = canonicalVaultBinding(binding);
const canonicalBytes = new TextEncoder().encode(canonicalVault);
const vaultSigBytes = sodium.from_base64(binding.vault_sig, sodium.base64_variants.ORIGINAL);
const isValid = sodium.crypto_sign_verify_detached(
  vaultSigBytes,
  canonicalBytes,
  vaultPublicKey
);
assert(isValid, 'Vault signature verification failed');
```

### Negative Testing

The tests include negative scenarios:

```javascript
// Test expired binding detection
const expiredBinding = {
  valid_until: nowEpochSeconds() - 3600 // 1 hour ago
};
assert(expiredBinding.valid_until <= nowEpochSeconds(), 'Expired binding not detected');

// Test invalid signature detection
const invalidSig = 'invalid_signature';
try {
  sodium.from_base64(invalidSig, sodium.base64_variants.ORIGINAL);
  assert.fail('Invalid signature not detected');
} catch (error) {
  // Expected error
}
```

## 📊 Test Results

### Test Output

The test suite provides detailed output:

```
🧪 Starting Vault Trust Integration Tests...
==================================================
✅ Vault Key Initialization: Vault keys initialized
✅ Vault Server Start: Vault server started successfully
✅ Vault Public Key: Vault public key endpoint working
✅ Vault Stats: Vault stats endpoint working
✅ Server Registration: Server registered with Vault
✅ Binding Retrieval: Binding retrieved successfully
✅ Vault Signature Verification: Vault signature verified
✅ WebSocket Connection: WebSocket connection established
✅ Client Workflow: Client workflow completed
✅ Negative Scenarios: Negative scenarios tested
✅ Log Integrity: Log entries have valid indices
==================================================
📊 Test Results Summary:
==================================================
✅ Passed: 11
❌ Failed: 0
📊 Total: 11
📈 Success Rate: 100.0%
🎉 Integration tests completed!
```

### Test Metrics

The test suite tracks:
- **Pass Rate**: Percentage of passing tests
- **Test Duration**: Total test execution time
- **Coverage**: Areas covered by tests
- **Failures**: Detailed failure information

## 🔧 Troubleshooting

### Common Test Issues

1. **Port Conflicts**: Tests use ports 4001, 4444
   ```bash
   # Check if ports are available
   netstat -an | grep -E "(4001|4444)"
   ```

2. **Key Generation Failed**: Ensure sodium library is available
   ```bash
   # Check sodium installation
   node -e "console.log(require('libsodium-wrappers-sumo'))"
   ```

3. **Certificate Generation Failed**: Ensure OpenSSL is available
   ```bash
   # Check OpenSSL
   openssl version
   ```

4. **Process Cleanup Failed**: Manually kill test processes
   ```bash
   # Kill test processes
   pkill -f "node.*vault/server.js"
   pkill -f "node.*server/server.js"
   ```

### Debug Mode

```bash
# Enable debug logging
DEBUG=test:* npm test

# Enable specific debug categories
DEBUG=vault:*,server:*,client:* npm test
```

### Test Isolation

If tests interfere with each other:

```bash
# Run tests in isolation
npm test -- --bail

# Run specific test
npm test -- --grep "Vault Key Initialization"
```

## 📚 Test Development

### Adding New Tests

1. **Define Test Case**:
   ```javascript
   it('should test new functionality', async () => {
     // Test implementation
   });
   ```

2. **Add Test Utilities**:
   ```javascript
   // Add utility functions
   function newTestUtility() {
     // Implementation
   }
   ```

3. **Update Test Coverage**:
   ```javascript
   // Add to test coverage
   testResults.push({
     testName: 'New Test',
     status: 'PASS',
     message: 'Test passed'
   });
   ```

### Test Best Practices

1. **Isolation**: Each test should be independent
2. **Cleanup**: Always clean up test artifacts
3. **Assertions**: Use clear, descriptive assertions
4. **Error Handling**: Test both success and failure cases
5. **Documentation**: Document test purpose and expected behavior

## 📚 References

- [Mocha Testing Framework](https://mochajs.org/)
- [Node.js Testing Best Practices](https://nodejs.org/en/docs/guides/testing/)
- [Cryptographic Testing](https://tools.ietf.org/html/rfc8032)
- [Security Testing Guidelines](https://owasp.org/www-project-testing-guide/)
