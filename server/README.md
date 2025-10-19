# Server Service

The main server provides WSS (WebSocket Secure) communication with Vault-based trust verification. It registers with the Vault, handles client connections, and enforces security policies.

## 🚀 Overview

The server service:
- Registers with the Vault using cryptographic bindings
- Provides WSS endpoint for secure client communication
- Enforces TLS policies and cipher requirements
- Manages group-based messaging
- Implements client authentication via Ed25519 signatures

## 🔧 Setup

### Generate TLS Certificate

```bash
# Generate self-signed certificate for domain
npm run gen:cert -- --domain hqchat.local
```

This creates:
- `server/keys/server_cert.pem` - TLS certificate
- `server/keys/server_key.pem` - Private key
- `server/keys/spki_pin.txt` - SPKI pin for client verification

### Start Server

```bash
# Start server (requires Vault to be running)
npm run start:server
```

## 🔐 Security Features

### TLS Configuration

- **TLS 1.3 Enforcement**: Minimum TLS version
- **Cipher Policy**: Policy-based cipher selection
- **SPKI Pinning**: Certificate pinning for client verification
- **Ephemeral Keys**: X25519 key exchange

### Client Authentication

- **Ed25519 Signatures**: Deterministic client authentication
- **Group Management**: Secure group-based messaging
- **Message Signing**: All messages cryptographically signed

## 📡 WebSocket API

### Connection

Clients connect to: `wss://domain:4443`

### Message Types

#### joinGroup

Join a communication group.

**Request:**
```json
{
  "type": "joinGroup",
  "group": "group-name",
  "client_pub": "<base64>",
  "client_sig": "<base64>"
}
```

**Response:**
```json
{
  "type": "joined",
  "group": "group-name",
  "timestamp": 1234567890
}
```

#### message

Send a message to the group.

**Request:**
```json
{
  "type": "message",
  "group": "group-name",
  "payload": "message content",
  "sig": "<base64>",
  "from": "<base64>"
}
```

**Broadcast:**
```json
{
  "type": "message",
  "group": "group-name",
  "payload": "message content",
  "from": "client-id",
  "timestamp": 1234567890
}
```

#### memberJoined

Notification when a new member joins.

**Broadcast:**
```json
{
  "type": "memberJoined",
  "clientId": "client-uuid",
  "group": "group-name",
  "timestamp": 1234567890
}
```

## 🔧 Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SERVER_PORT` | 4443 | WSS server port |
| `VAULT_URL` | http://localhost:4000 | Vault service URL |
| `DOMAIN` | hqchat.local | Server domain |

### TLS Configuration

The server enforces:
- **TLS 1.3**: Minimum version requirement
- **Cipher Suites**: Policy-based selection
- **Certificate Validation**: SPKI pinning

### Policy Enforcement

Policies are retrieved from Vault bindings:
- **Allowed Ciphers**: Enforced during TLS handshake
- **Minimum TLS Version**: Enforced during connection
- **DNS Resolution**: Policy-based network access
- **Allowed IPs**: IP-based access control

## 🏗️ Architecture

### Startup Sequence

1. **Initialize Sodium**: Load cryptographic library
2. **Load Server Keys**: Generate or load Ed25519 keypair
3. **Load TLS Credentials**: Read certificate and private key
4. **Register with Vault**: Create binding and register
5. **Start WSS Server**: Begin accepting connections

### Connection Flow

1. **TLS Handshake**: Client connects with TLS 1.3
2. **SPKI Verification**: Server validates client's SPKI pin
3. **Client Authentication**: Client sends signed join request
4. **Group Management**: Server adds client to group
5. **Message Handling**: Server processes and broadcasts messages

### Message Processing

1. **Signature Verification**: Verify client signatures
2. **Group Validation**: Ensure client is in correct group
3. **Message Broadcasting**: Send to all group members
4. **Audit Logging**: Log all operations to Vault

## 🧪 Testing

### Manual Testing

```bash
# Test server health (requires valid certificate)
curl -k https://localhost:4443/health

# Test WebSocket connection
wscat -c wss://localhost:4443
```

### Integration Testing

The server is tested as part of the integration test suite:

```bash
npm test
```

## 🔧 Troubleshooting

### Common Issues

1. **Certificate not found**: Run `npm run gen:cert` first
2. **Vault connection failed**: Ensure Vault is running
3. **TLS handshake failed**: Check certificate validity
4. **Client authentication failed**: Verify client signatures

### Debug Mode

```bash
# Enable debug logging
DEBUG=server:* npm run start:server
```

### Certificate Issues

```bash
# Regenerate certificate
rm server/keys/server_*.pem
npm run gen:cert

# Check certificate validity
openssl x509 -in server/keys/server_cert.pem -text -noout
```

## 🚨 Production Considerations

### Security Warnings

⚠️ **Current Implementation Limitations:**

1. **Self-signed Certificates**: Not suitable for production
   - **Production**: Use proper certificate management
   - **Production**: Implement certificate lifecycle management

2. **In-memory Groups**: Groups lost on restart
   - **Production**: Use persistent storage (Redis, database)
   - **Production**: Implement group persistence

3. **No Rate Limiting**: Vulnerable to DoS attacks
   - **Production**: Implement rate limiting
   - **Production**: Add connection limits

### Production Deployment

1. **Certificate Management**:
   ```bash
   # Use Let's Encrypt or proper CA
   certbot certonly --standalone -d yourdomain.com
   ```

2. **Database Integration**:
   ```bash
   # Use Redis for group management
   export REDIS_URL=redis://localhost:6379
   ```

3. **Load Balancing**:
   ```bash
   # Use nginx or HAProxy for load balancing
   upstream wss_backend {
       server localhost:4443;
   }
   ```

### Monitoring

- **Health Checks**: Regular health monitoring
- **Metrics**: Connection counts, message rates
- **Logging**: Structured logging with correlation IDs
- **Alerts**: Alert on connection failures, high load

## 🔧 WireGuard Integration

### Generate WireGuard Config

```bash
# Generate WireGuard configuration
node server/wg/generate_wg_config.js
```

This creates:
- `server/wg/configs/wg0-server.conf` - Server configuration
- `server/wg/configs/wg0-client.conf` - Client configuration
- `server/wg/configs/docker-compose.wg.yml` - Docker setup

### Deploy WireGuard

```bash
# Start WireGuard with Docker
docker-compose -f docker-compose.wg.yml up -d
```

## 📚 API Reference

### WebSocket Events

| Event | Direction | Description |
|-------|-----------|-------------|
| `joinGroup` | Client → Server | Join a group |
| `message` | Client → Server | Send message |
| `joined` | Server → Client | Join confirmation |
| `memberJoined` | Server → Client | New member notification |
| `message` | Server → Client | Broadcast message |

### Error Handling

| Error | Description |
|-------|-------------|
| `Invalid client signature` | Client authentication failed |
| `Client not in group` | Group membership validation failed |
| `Invalid message signature` | Message signature verification failed |
| `Unknown message type` | Unsupported message type |

## 🔧 Development

### Adding New Message Types

1. Define message structure
2. Add signature verification
3. Implement handler function
4. Add to message router
5. Update tests

### Adding New Policies

1. Define policy structure
2. Add policy validation
3. Implement enforcement
4. Update client handling
5. Add policy tests

## 📚 References

- [WebSocket RFC](https://tools.ietf.org/html/rfc6455)
- [TLS 1.3 RFC](https://tools.ietf.org/html/rfc8446)
- [Ed25519 Signatures](https://ed25519.cr.yp.to/)
- [SPKI Pinning](https://tools.ietf.org/html/rfc7469)
