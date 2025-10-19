# Vault Service

The Vault service acts as the trust anchor for the Vault Trust system. It manages server bindings, provides cryptographic verification, and maintains an append-only audit log.

## 🔐 Overview

The Vault service replaces traditional Certificate Authorities by:
- Managing server bindings with cryptographic signatures
- Providing a trusted source for client verification
- Maintaining an immutable audit log
- Enforcing trust policies

## 🚀 Quick Start

### Initialize Vault Keys

```bash
# Generate Ed25519 keypair for Vault
npm run init:vault
```

This creates:
- `vault/keys/vault_ed25519_private.key` - Vault private key (base64)
- `vault/keys/vault_ed25519_public.key` - Vault public key (base64)

### Start Vault Service

```bash
# Start Vault service on port 4000
npm run start:vault
```

## 📡 API Endpoints

### GET /.well-known/vault-pubkey

Returns the Vault public key for client bootstrap.

**Response:**
```json
{
  "algorithm": "Ed25519",
  "public_key": "<base64>"
}
```

### POST /register

Register a server binding with the Vault.

**Request Body:**
```json
{
  "domain": "hqchat.local",
  "signing_pub": "<base64>",
  "spki_pin": "sha256/<base64>",
  "ephemeral_pub": "<base64>",
  "server_random": "<base64>",
  "sig_server": "<base64>",
  "valid_until": 1234567890,
  "policy": {
    "allowed_ciphers": ["TLS_AES_256_GCM_SHA384"],
    "min_tls_version": "1.3",
    "allow_dns_resolution": true,
    "allowed_ips": []
  }
}
```

**Response:**
```json
{
  "ok": true,
  "log_index": 0
}
```

### GET /binding/:domain

Retrieve stored binding for a domain.

**Response:**
```json
{
  "domain": "hqchat.local",
  "spki_pin": "sha256/<base64>",
  "ephemeral_pub": "<base64>",
  "server_random": "<base64>",
  "signing_pub": "<base64>",
  "valid_until": 1234567890,
  "policy": { ... },
  "sig_server": "<base64>",
  "vault_sig": "<base64>",
  "log_index": 0
}
```

### GET /log/:start

Get audit log entries from a starting index.

**Response:**
```json
{
  "start": 0,
  "entries": [
    {
      "index": 0,
      "timestamp": 1234567890,
      "type": "server_registration",
      "domain": "hqchat.local",
      ...
    }
  ]
}
```

### GET /stats

Get Vault statistics.

**Response:**
```json
{
  "logEntries": 1,
  "bindings": 1,
  "merkleRoot": "<hex>",
  "lastEntry": { ... }
}
```

### GET /health

Health check endpoint.

**Response:**
```json
{
  "status": "healthy",
  "timestamp": 1234567890,
  "version": "1.0.0"
}
```

## 🔧 Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `VAULT_PORT` | 4000 | Vault service port |

### Storage

The Vault uses file-based storage:

- `vault/storage/log.json` - Append-only audit log
- `vault/storage/bindings.json` - Domain bindings storage
- `vault/keys/` - Cryptographic keys

## 🔐 Security Model

### Trust Chain

1. **Vault Key Generation**: Ed25519 keypair for Vault identity
2. **Server Registration**: Server creates binding and signs with its key
3. **Vault Verification**: Vault verifies server signature
4. **Vault Signing**: Vault signs the complete binding
5. **Client Verification**: Client verifies Vault signature

### Cryptographic Operations

- **Ed25519 Signatures**: Deterministic signing for all operations
- **Canonical JSON**: Deterministic serialization for consistent hashing
- **SPKI Pinning**: Certificate pinning using SubjectPublicKeyInfo
- **Append-only Log**: Immutable audit trail

## 📊 Storage Implementation

### Append-only Log

The Vault maintains an append-only log with:
- Sequential indices
- Timestamps
- Operation types
- Cryptographic hashes

### Binding Storage

Bindings are stored with:
- Complete binding data
- Vault signature
- Log index reference
- Policy enforcement

### Atomic Operations

All storage operations use atomic writes:
1. Write to temporary file
2. Atomic rename operation
3. Rollback on failure

## 🧪 Testing

### Manual Testing

```bash
# Test Vault health
curl http://localhost:4000/health

# Test public key endpoint
curl http://localhost:4000/.well-known/vault-pubkey

# Test stats
curl http://localhost:4000/stats
```

### Integration Testing

The Vault is tested as part of the integration test suite:

```bash
npm test
```

## 🚨 Production Considerations

### Security Warnings

⚠️ **Current Implementation Limitations:**

1. **Key Storage**: Private keys stored in plain text
   - **Production**: Use HSM or KMS for key storage
   - **Production**: Implement key rotation policies

2. **Authentication**: No authentication on Vault API
   - **Production**: Require mTLS or API tokens
   - **Production**: Implement access controls

3. **Persistence**: File-based storage
   - **Production**: Use proper database (Postgres, LevelDB)
   - **Production**: Implement backup and recovery

### Production Deployment

1. **Key Management**:
   ```bash
   # Use HSM for private key storage
   export VAULT_HSM_PROVIDER=aws-kms
   export VAULT_HSM_KEY_ID=arn:aws:kms:...
   ```

2. **Authentication**:
   ```bash
   # Require mTLS for Vault API
   export VAULT_REQUIRE_MTLS=true
   export VAULT_CA_CERT=/path/to/ca.crt
   ```

3. **Database**:
   ```bash
   # Use PostgreSQL for persistence
   export VAULT_DATABASE_URL=postgresql://user:pass@host:5432/vault
   ```

### Monitoring

- **Health Checks**: Regular health check endpoints
- **Metrics**: Prometheus metrics for monitoring
- **Logging**: Structured logging with correlation IDs
- **Alerts**: Alert on key rotation, binding expiration

## 🔧 Troubleshooting

### Common Issues

1. **Key not found**: Run `npm run init:vault` first
2. **Port conflicts**: Check if port 4000 is available
3. **Storage errors**: Check file permissions on storage directory
4. **Signature verification**: Ensure keys are properly generated

### Debug Mode

```bash
# Enable debug logging
DEBUG=vault:* npm run start:vault
```

### Log Analysis

```bash
# View audit log
cat vault/storage/log.json | jq '.'

# Check binding storage
cat vault/storage/bindings.json | jq '.'
```

## 📚 References

- [Ed25519 Signature Scheme](https://ed25519.cr.yp.to/)
- [SPKI Pinning](https://tools.ietf.org/html/rfc7469)
- [Canonical JSON](https://tools.ietf.org/html/rfc8785)
- [Append-only Logs](https://tools.ietf.org/html/rfc6962)
