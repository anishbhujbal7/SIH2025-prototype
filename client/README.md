# Client Service

A headless demo client that performs full Vault verification and WSS connection. The client demonstrates the complete trust verification workflow and secure communication.

## 🚀 Overview

The client service:
- Loads Vault public key for bootstrap trust
- Fetches and verifies server bindings from Vault
- Implements SPKI pinning for certificate verification
- Connects to server via WSS with policy enforcement
- Demonstrates group-based messaging

## 🔧 Usage

### Basic Usage

```bash
# Run client with default settings
npm run start:client
```

### Command Line Options

```bash
# Custom domain and Vault URL
node client/client.js --domain hqchat.local --vault http://localhost:4000

# Custom server port
node client/client.js --port 4443

# Custom group
node client/client.js --group my-group

# Disable cache
node client/client.js --no-cache

# Show help
node client/client.js --help
```

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `--domain` | hqchat.local | Server domain |
| `--vault` | http://localhost:4000 | Vault URL |
| `--port` | 4443 | Server port |
| `--group` | default | Group name |
| `--no-cache` | false | Disable binding cache |
| `--help` | | Show help |

## 🔐 Trust Verification Workflow

### 1. Bootstrap Trust

The client loads the Vault public key from:
```
vault/keys/vault_ed25519_public.key
```

This provides the root of trust for all verification.

### 2. Binding Retrieval

The client fetches the server binding:
```
GET /vault/binding/{domain}
```

Response includes:
- Server binding data
- Vault signature
- Policy information
- Validity period

### 3. Vault Signature Verification

The client verifies the Vault signature:
```javascript
// Create canonical vault binding
const canonical = canonicalVaultBinding(binding);

// Verify signature
const isValid = sodium.crypto_sign_verify_detached(
  vaultSig,
  canonical,
  vaultPublicKey
);
```

### 4. Binding Validity Check

The client checks binding expiration:
```javascript
if (binding.valid_until <= nowEpochSeconds()) {
  throw new Error('Binding has expired');
}
```

### 5. Policy Enforcement

The client enforces server policies:
- TLS version requirements
- Cipher suite restrictions
- DNS resolution policies
- IP access controls

## 🔌 Connection Process

### TLS Configuration

The client configures TLS based on server policy:

```javascript
const tlsOptions = {
  rejectUnauthorized: false, // We do SPKI pinning
  checkServerIdentity: (servername, cert) => {
    return checkSPKIPin(cert, binding.spki_pin);
  }
};
```

### SPKI Pinning

The client implements SPKI pinning:

```javascript
function checkSPKIPin(cert, expectedPin) {
  const certObj = new crypto.X509Certificate(cert.raw);
  const publicKey = certObj.publicKey;
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const hash = crypto.createHash('sha256').update(spkiDer).digest();
  const spkiPin = 'sha256/' + hash.toString('base64');
  
  return spkiPin === expectedPin;
}
```

### WebSocket Connection

The client connects to the server:
```javascript
const ws = new WebSocket(`wss://${domain}:${port}`, tlsOptions);
```

## 👥 Group Communication

### Join Group

The client joins a group with cryptographic authentication:

```javascript
// Generate client keypair
const keypair = sodium.crypto_sign_keypair();

// Create join payload
const joinPayload = {
  group: 'my-group',
  client_pub: sodium.to_base64(keypair.publicKey),
  timestamp: nowEpochSeconds()
};

// Sign payload
const canonical = canonicalJoinGroup(joinPayload);
const signature = sodium.crypto_sign_detached(canonical, keypair.privateKey);

// Send join request
ws.send(JSON.stringify({
  type: 'joinGroup',
  group: 'my-group',
  client_pub: clientPub,
  client_sig: signature
}));
```

### Send Message

The client sends signed messages:

```javascript
// Create message payload
const messagePayload = {
  group: 'my-group',
  payload: 'Hello World!',
  from: clientPub,
  timestamp: nowEpochSeconds()
};

// Sign message
const canonical = canonicalMessage(messagePayload);
const signature = sodium.crypto_sign_detached(canonical, keypair.privateKey);

// Send message
ws.send(JSON.stringify({
  type: 'message',
  group: 'my-group',
  payload: 'Hello World!',
  sig: signature,
  from: clientPub
}));
```

## 💾 Caching

### Binding Cache

The client caches server bindings for offline operation:

```javascript
// Cache location
./client/cache.json

// Cache structure
{
  "binding": { ... },
  "timestamp": 1234567890
}
```

### Cache Usage

1. **Online**: Fetch binding from Vault
2. **Offline**: Use cached binding if available
3. **Fallback**: Fail if no cache and Vault unavailable

## 🧪 Testing

### Manual Testing

```bash
# Test with different domains
node client/client.js --domain test.local

# Test with different groups
node client/client.js --group test-group

# Test without cache
node client/client.js --no-cache
```

### Integration Testing

The client is tested as part of the integration test suite:

```bash
npm test
```

## 🔧 Troubleshooting

### Common Issues

1. **Vault key not found**: Run `npm run init:vault` first
2. **Binding not found**: Ensure server is registered with Vault
3. **TLS handshake failed**: Check certificate and SPKI pin
4. **Authentication failed**: Verify client signatures

### Debug Mode

```bash
# Enable debug logging
DEBUG=client:* node client/client.js
```

### Certificate Issues

```bash
# Check certificate
openssl x509 -in server/keys/server_cert.pem -text -noout

# Verify SPKI pin
node -e "
const crypto = require('crypto');
const fs = require('fs');
const cert = fs.readFileSync('server/keys/server_cert.pem');
const certObj = new crypto.X509Certificate(cert);
const publicKey = certObj.publicKey;
const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
const hash = crypto.createHash('sha256').update(spkiDer).digest();
console.log('sha256/' + hash.toString('base64'));
"
```

## 🚨 Security Considerations

### Trust Model

The client implements a strong trust model:

1. **Bootstrap Trust**: Vault public key provides root of trust
2. **Binding Verification**: Vault signature ensures binding authenticity
3. **Certificate Pinning**: SPKI pinning prevents certificate attacks
4. **Message Signing**: All messages cryptographically signed

### Security Warnings

⚠️ **Current Implementation Limitations:**

1. **Self-signed Certificates**: Not suitable for production
   - **Production**: Use proper certificate validation
   - **Production**: Implement certificate transparency

2. **No Certificate Revocation**: No CRL or OCSP checking
   - **Production**: Implement certificate revocation
   - **Production**: Use short-lived certificates

3. **No Perfect Forward Secrecy**: Ephemeral keys not rotated
   - **Production**: Implement key rotation
   - **Production**: Use perfect forward secrecy

### Production Considerations

1. **Certificate Validation**:
   ```javascript
   // Use proper certificate validation
   const tlsOptions = {
     rejectUnauthorized: true,
     ca: [fs.readFileSync('ca-cert.pem')]
   };
   ```

2. **Key Rotation**:
   ```javascript
   // Implement key rotation
   setInterval(() => {
     generateNewKeypair();
   }, 3600000); // 1 hour
   ```

3. **Audit Logging**:
   ```javascript
   // Log all operations
   console.log(JSON.stringify({
     timestamp: new Date().toISOString(),
     operation: 'message_sent',
     group: group,
     client: clientId
   }));
   ```

## 🔧 Development

### Adding New Message Types

1. Define message structure
2. Add signature verification
3. Implement handler function
4. Update message router
5. Add tests

### Custom Policies

1. Define policy structure
2. Add policy validation
3. Implement enforcement
4. Update server handling
5. Add policy tests

## 📚 API Reference

### WebSocket Messages

| Message | Direction | Description |
|---------|-----------|-------------|
| `joinGroup` | Client → Server | Join a group |
| `message` | Client → Server | Send message |
| `joined` | Server → Client | Join confirmation |
| `memberJoined` | Server → Client | New member notification |
| `message` | Server → Client | Broadcast message |

### Error Handling

| Error | Description |
|-------|-------------|
| `Vault public key not found` | Bootstrap trust failed |
| `Binding not found` | Server not registered |
| `Invalid Vault signature` | Binding verification failed |
| `Binding has expired` | Binding validity check failed |
| `SPKI pin mismatch` | Certificate pinning failed |
| `Invalid client signature` | Client authentication failed |

## 📚 References

- [WebSocket RFC](https://tools.ietf.org/html/rfc6455)
- [TLS 1.3 RFC](https://tools.ietf.org/html/rfc8446)
- [SPKI Pinning](https://tools.ietf.org/html/rfc7469)
- [Ed25519 Signatures](https://ed25519.cr.yp.to/)
- [Canonical JSON](https://tools.ietf.org/html/rfc8785)
