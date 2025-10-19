import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

/**
 * Generate WireGuard keypair using libsodium or crypto fallback
 * WireGuard uses Curve25519 for key exchange
 */
function generateWireGuardKeypair() {
  try {
    // Generate Curve25519 keypair (X25519)
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
      publicKeyEncoding: {
        type: 'spki',
        format: 'der'
      },
      privateKeyEncoding: {
        type: 'pkcs8',
        format: 'der'
      }
    });
    
    // Convert to base64 for WireGuard format
    const publicKeyBase64 = publicKey.toString('base64');
    const privateKeyBase64 = privateKey.toString('base64');
    
    return {
      publicKey: publicKeyBase64,
      privateKey: privateKeyBase64
    };
  } catch (error) {
    throw new Error(`Failed to generate WireGuard keypair: ${error.message}`);
  }
}

/**
 * Generate WireGuard server configuration
 */
function generateServerConfig(serverKeypair, clientPublicKey, serverEndpoint = '10.8.0.1', clientEndpoint = '10.8.0.2') {
  const config = `[Interface]
# Server configuration
PrivateKey = ${serverKeypair.privateKey}
Address = ${serverEndpoint}/24
ListenPort = 51820
SaveConfig = false

# Enable IP forwarding (requires root)
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

[Peer]
# Client peer
PublicKey = ${clientPublicKey}
AllowedIPs = ${clientEndpoint}/32
PersistentKeepalive = 25
`;
  
  return config;
}

/**
 * Generate WireGuard client configuration
 */
function generateClientConfig(clientKeypair, serverPublicKey, serverEndpoint = '10.8.0.1', clientEndpoint = '10.8.0.2', serverHost = 'localhost', serverPort = 51820) {
  const config = `[Interface]
# Client configuration
PrivateKey = ${clientKeypair.privateKey}
Address = ${clientEndpoint}/24
DNS = 8.8.8.8, 1.1.1.1

[Peer]
# Server peer
PublicKey = ${serverPublicKey}
Endpoint = ${serverHost}:${serverPort}
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
`;
  
  return config;
}

/**
 * Generate Docker Compose configuration for WireGuard
 */
function generateDockerComposeConfig() {
  const composeConfig = `version: '3.8'

services:
  wireguard:
    image: linuxserver/wireguard:latest
    container_name: vault-trust-wireguard
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    environment:
      - PUID=1000
      - PGID=1000
      - TZ=UTC
      - SERVERURL=localhost
      - SERVERPORT=51820
      - PEERS=client1
      - PEERDNS=8.8.8.8
      - INTERNAL_SUBNET=10.8.0.0
    volumes:
      - ./wg-config:/config
      - /lib/modules:/lib/modules:ro
    ports:
      - "51820:51820/udp"
    sysctls:
      - net.ipv4.conf.all.src_valid_mark=1
    restart: unless-stopped
    networks:
      - vault-trust-network

networks:
  vault-trust-network:
    driver: bridge
`;
  
  return composeConfig;
}

/**
 * Save configuration to file
 */
function saveConfigFile(filePath, content) {
  try {
    // Ensure directory exists
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    
    fs.writeFileSync(filePath, content, 'utf8');
    console.log(`📁 Configuration saved: ${filePath}`);
  } catch (error) {
    throw new Error(`Failed to save configuration: ${error.message}`);
  }
}

/**
 * Main function
 */
async function main() {
  try {
    console.log('🔐 Generating WireGuard configuration...');
    
    // Generate server keypair
    console.log('🔑 Generating server keypair...');
    const serverKeypair = generateWireGuardKeypair();
    
    // Generate client keypair
    console.log('🔑 Generating client keypair...');
    const clientKeypair = generateWireGuardKeypair();
    
    // Generate configurations
    console.log('📝 Generating server configuration...');
    const serverConfig = generateServerConfig(serverKeypair, clientKeypair.publicKey);
    
    console.log('📝 Generating client configuration...');
    const clientConfig = generateClientConfig(
      clientKeypair, 
      serverKeypair.publicKey,
      '10.8.0.1',
      '10.8.0.2',
      'localhost',
      51820
    );
    
    // Generate Docker Compose configuration
    console.log('🐳 Generating Docker Compose configuration...');
    const dockerComposeConfig = generateDockerComposeConfig();
    
    // Save configurations
    const configDir = './server/wg/configs';
    
    saveConfigFile(path.join(configDir, 'wg0-server.conf'), serverConfig);
    saveConfigFile(path.join(configDir, 'wg0-client.conf'), clientConfig);
    saveConfigFile(path.join(configDir, 'docker-compose.wg.yml'), dockerComposeConfig);
    
    // Save keys separately for security
    const keysDir = './server/wg/keys';
    saveConfigFile(path.join(keysDir, 'server-private.key'), serverKeypair.privateKey);
    saveConfigFile(path.join(keysDir, 'server-public.key'), serverKeypair.publicKey);
    saveConfigFile(path.join(keysDir, 'client-private.key'), clientKeypair.privateKey);
    saveConfigFile(path.join(keysDir, 'client-public.key'), clientKeypair.publicKey);
    
    console.log('\n✅ WireGuard configuration generated successfully!');
    console.log('\n📋 Configuration Summary:');
    console.log(`   Server Public Key: ${serverKeypair.publicKey}`);
    console.log(`   Client Public Key: ${clientKeypair.publicKey}`);
    console.log(`   Server Endpoint: 10.8.0.1/24`);
    console.log(`   Client Endpoint: 10.8.0.2/24`);
    console.log(`   WireGuard Port: 51820/udp`);
    
    console.log('\n📁 Generated Files:');
    console.log(`   Server Config: ${path.join(configDir, 'wg0-server.conf')}`);
    console.log(`   Client Config: ${path.join(configDir, 'wg0-client.conf')}`);
    console.log(`   Docker Compose: ${path.join(configDir, 'docker-compose.wg.yml')}`);
    
    console.log('\n⚠️  DEPLOYMENT NOTES:');
    console.warn('⚠️  This script only generates configuration files.');
    console.warn('⚠️  Actual WireGuard deployment requires root privileges.');
    console.warn('⚠️  Use the Docker Compose file for containerized deployment.');
    console.warn('⚠️  Ensure proper firewall rules and routing configuration.');
    console.warn('⚠️  In production, use proper key management and rotation.');
    
    console.log('\n🚀 To deploy with Docker:');
    console.log('   cd server/wg/configs');
    console.log('   docker-compose -f docker-compose.wg.yml up -d');
    
  } catch (error) {
    console.error('❌ WireGuard configuration generation failed:', error.message);
    process.exit(1);
  }
}

// Run if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
