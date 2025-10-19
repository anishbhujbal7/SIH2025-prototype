# Vault Trust Backend

A complete backend Node.js repository implementing a Vault-based trust model for a defence-grade, closed-group communication platform. This system replaces traditional Certificate Authorities with a Vault-based trust anchor and implements SPKI pinning for secure communication.

## 🏗️ Architecture Overview

This system implements a three-tier trust model:

1. **Vault Service** - Trust anchor that manages server bindings and provides cryptographic verification
2. **Main Server** - WSS communication server that registers with the Vault and handles client connections
3. **Client** - Headless demo client that verifies Vault signatures and connects securely

## 🔐 Security Features

- **Vault-based Trust Model**: Replaces traditional CA with cryptographic Vault
- **SPKI Pinning**: Certificate pinning using SubjectPublicKeyInfo hashes
- **Ed25519 Signatures**: Deterministic signing for all cryptographic operations
- **TLS 1.3 Enforcement**: Modern TLS with policy-based cipher selection
- **Append-only Audit Log**: Immutable log for all operations
- **WireGuard VPN Support**: Optional VPN layer for additional security

## 📁 Repository Structure

```
├── common/                 # Shared utilities and helpers
│   └── utils.js           # Canonical JSON, SPKI pinning, crypto helpers
├── vault/                 # Vault service (trust anchor)
│   ├── server.js          # Express-based Vault API
│   ├── storage.js         # Append-only log and binding storage
│   ├── keys/              # Vault cryptographic keys
│   │   └── init_vault_keys.js
│   └── README.md          # Vault documentation
├── server/                # Main communication server
│   ├── server.js          # WSS server with Vault integration
│   ├── gen_cert.js        # TLS certificate generation
│   ├── keys/              # Server keys and certificates
│   ├── wg/                # WireGuard configuration
│   │   └── generate_wg_config.js
│   └── README.md          # Server documentation
├── client/                # Demo client
│   ├── client.js          # Headless client implementation
│   └── README.md          # Client documentation
├── tests/                 # Integration tests
│   ├── integration.test.js # Comprehensive test suite
│   └── README.md          # Testing documentation
├── docker-compose.yml     # Main orchestration
├── docker-compose.wg.yml  # WireGuard VPN setup
└── README.md             # This file
```

## 🚀 Quick Start

### Prerequisites

- Node.js >= 18.0.0
- npm or yarn
- Docker (optional, for containerized deployment)

### Local Development Setup

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Initialize Vault keys**:
   ```bash
   npm run init:vault
   ```

3. **Generate TLS certificate**:
   ```bash
   npm run gen:cert
   ```

4. **Start Vault service** (in terminal 1):
   ```bash
   npm run start:vault
   ```

5. **Start main server** (in terminal 2):
   ```bash
   npm run start:server
   ```

6. **Run demo client** (in terminal 3):
   ```bash
   npm run start:client
   ```

### Docker Deployment

1. **Start all services**:
   ```bash
   npm run compose:up
   ```

2. **Start with WireGuard VPN**:
   ```bash
   npm run compose:wg
   ```

## 🧪 Testing

Run the comprehensive integration test suite:

```bash
npm test
```

The test suite covers:
- Vault key initialization
- Server registration with Vault
- Binding verification
- WebSocket connections
- Client authentication
- Negative security scenarios
- Log integrity verification

## 📋 Available Scripts

| Script | Description |
|--------|-------------|
| `npm run init:vault` | Initialize Vault Ed25519 keys |
| `npm run gen:cert` | Generate TLS certificate |
| `npm run start:vault` | Start Vault service |
| `npm run start:server` | Start main server |
| `npm run start:client` | Run demo client |
| `npm test` | Run integration tests |
| `npm run compose:up` | Start Docker services |
| `npm run compose:wg` | Start with WireGuard VPN |

## 🔧 Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `VAULT_PORT` | 4000 | Vault service port |
| `SERVER_PORT` | 4443 | Main server port |
| `DOMAIN` | hqchat.local | Server domain |
| `VAULT_URL` | http://localhost:4000 | Vault service URL |

### Default Ports

- **Vault**: 4000 (HTTP)
- **Server**: 4443 (WSS/TLS)
- **WireGuard**: 51820 (UDP)
- **Redis**: 6379 (optional)
- **PostgreSQL**: 5432 (optional)

## 🛡️ Security Considerations

### Production Warnings

⚠️ **This is a demo implementation with security limitations:**

1. **Key Storage**: Private keys are stored in plain text files
   - **Production**: Use HSM (Hardware Security Module) or KMS
   - **Production**: Implement proper key rotation

2. **Authentication**: Vault API is unauthenticated
   - **Production**: Require mTLS or API token authentication
   - **Production**: Implement proper access controls

3. **Certificates**: Uses self-signed certificates
   - **Production**: Use proper certificate management
   - **Production**: Implement certificate lifecycle management

4. **Persistence**: Uses file-based storage
   - **Production**: Use proper database (Postgres, LevelDB)
   - **Production**: Implement backup and recovery

5. **Deployment**: Runs as root in containers
   - **Production**: Use non-root users
   - **Production**: Implement proper container security

### Security Best Practices

1. **Network Security**:
   - Use firewall rules to restrict access
   - Implement network segmentation
   - Use VPN for remote access

2. **Cryptographic Security**:
   - Use HSM for private key storage
   - Implement proper key rotation
   - Use secure random number generation

3. **Operational Security**:
   - Implement proper logging and monitoring
   - Use secure deployment practices
   - Regular security audits

## 🔍 How It Works

### Trust Model

1. **Vault Initialization**: Generate Ed25519 keypair for Vault
2. **Server Registration**: Server generates binding and registers with Vault
3. **Client Verification**: Client fetches binding and verifies Vault signature
4. **Secure Communication**: Client connects using SPKI pinning

### Cryptographic Flow

```
Client → Vault: GET /binding/domain
Vault → Client: { binding, vault_sig }
Client: verify_vault_sig(binding, vault_public_key)
Client: verify_binding_validity(binding.valid_until)
Client: enforce_policy(binding.policy)
Client → Server: WSS connection with SPKI pinning
```

### Message Flow

```
Client → Server: joinGroup { group, client_pub, client_sig }
Server: verify_client_sig(join_payload, client_pub)
Server → Client: joined { group }
Client → Server: message { group, payload, sig, from }
Server: verify_message_sig(message, client_pub)
Server → Group: broadcast message
```

## 📚 API Documentation

### Vault API

- `GET /.well-known/vault-pubkey` - Get Vault public key
- `POST /register` - Register server binding
- `GET /binding/:domain` - Get server binding
- `GET /log/:start` - Get audit log entries
- `GET /stats` - Get Vault statistics
- `GET /health` - Health check

### Server API

- `WSS /` - WebSocket endpoint for client connections
- Message types: `joinGroup`, `message`
- Authentication via Ed25519 signatures

## 🐳 Docker Deployment

### Basic Deployment

```bash
# Start core services
docker-compose up -d vault server

# Check service health
docker-compose ps
```

### Full Deployment with VPN

```bash
# Start all services including WireGuard
docker-compose -f docker-compose.yml -f docker-compose.wg.yml up -d

# Access WireGuard management
open http://localhost:51821
```

### Production Considerations

1. **Use proper secrets management**
2. **Implement health checks and monitoring**
3. **Use production-grade databases**
4. **Implement proper backup strategies**
5. **Use container orchestration (Kubernetes)**

## 🔧 Troubleshooting

### Common Issues

1. **Port conflicts**: Check if ports 4000, 4443 are available
2. **Certificate errors**: Regenerate certificates with `npm run gen:cert`
3. **Key not found**: Run `npm run init:vault` first
4. **Connection refused**: Ensure services are running in correct order

### Debug Mode

```bash
# Enable debug logging
DEBUG=vault-trust:* npm run start:vault
DEBUG=vault-trust:* npm run start:server
```

## 📄 License

MIT License - see LICENSE file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## 📞 Support

For questions and support:
- Create an issue in the repository
- Check the documentation in each component's README
- Review the integration tests for usage examples

---

**⚠️ SECURITY WARNING**: This is a demonstration implementation. For production use, implement proper security measures including HSM integration, proper authentication, and secure deployment practices.
