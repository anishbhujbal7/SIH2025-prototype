import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import forge from 'node-forge';
import { computeSpkiPinFromCertRaw } from '../common/utils.js';

/**
 * Generate self-signed TLS certificate for server
 * Uses RSA 2048 keypair for TLS compatibility
 * Certificate validity: 365 days (demo only)
 */
function generateCertificate(domain, validityDays = 365) {
  console.log(`🔐 Generating TLS certificate for ${domain}...`);

  // Generate RSA keypair
  const keys = forge.pki.rsa.generateKeyPair(2048);

  // Create cert
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.privateKey = keys.privateKey;
  cert.serialNumber = new Date().getTime().toString();
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date();
  cert.validity.notAfter.setDate(cert.validity.notBefore.getDate() + validityDays);

  // Subject/Issuer (self-signed)
  const attrs = [
    { name: 'commonName', value: domain },
    { name: 'organizationName', value: 'Vault Trust Demo' },
    { name: 'organizationalUnitName', value: 'Defence Communication' },
    { shortName: 'C', value: 'US' }
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);

  // Extensions
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames: [
        { type: 2, value: domain },
        { type: 2, value: 'localhost' },
        { type: 7, ip: '127.0.0.1' }
      ]
    }
  ]);

  // Self-sign
  cert.sign(keys.privateKey, forge.md.sha256.create());

  // Convert to PEM
  const pemCert = forge.pki.certificateToPem(cert);
  const pemKey = forge.pki.privateKeyToPem(keys.privateKey);
  const pemPub = forge.pki.publicKeyToPem(keys.publicKey);

  return { cert: pemCert, key: pemKey, publicKey: pemPub };
}

/**
 * Save certificate and key to files
 */
function saveCertificateFiles(cert, key, domain) {
  const keysDir = './server/keys';
  
  // Ensure keys directory exists
  if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true });
  }
  
  const certPath = path.join(keysDir, 'server_cert.pem');
  const keyPath = path.join(keysDir, 'server_key.pem');
  
  // Write certificate
  fs.writeFileSync(certPath, cert, 'utf8');
  console.log(`📁 Certificate saved: ${certPath}`);
  
  // Write private key
  fs.writeFileSync(keyPath, key, 'utf8');
  console.log(`📁 Private key saved: ${keyPath}`);
  
  // Set restrictive permissions on private key (Unix-like systems)
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(keyPath, 0o600);
      console.log('🔒 Private key permissions set to 600');
    } catch (error) {
      console.warn('⚠️  Could not set private key permissions:', error.message);
    }
  }
  
  return { certPath, keyPath };
}

/**
 * Compute SPKI pin from certificate
 */
function computeSpkiPin(cert) {
  try {
    // Parse certificate to get raw DER
    const certObj = new crypto.X509Certificate(cert);
    const certRaw = certObj.raw;
    
    // Compute SPKI pin
    const spkiPin = computeSpkiPinFromCertRaw(certRaw);
    return spkiPin;
  } catch (error) {
    throw new Error(`SPKI pin computation failed: ${error.message}`);
  }
}

/**
 * Main function
 */
async function main() {
  try {
    // Parse command line arguments
    const args = process.argv.slice(2);
    let domain = 'hqchat.local';
    
    // Parse --domain argument
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '--domain' && i + 1 < args.length) {
        domain = args[i + 1];
        break;
      }
    }
    
    console.log(`🚀 Generating TLS certificate for domain: ${domain}`);
    
    // Generate certificate
    const { cert, key, publicKey } = generateCertificate(domain);
    
    // Save files
    const { certPath, keyPath } = saveCertificateFiles(cert, key, domain);
    
    // Compute SPKI pin
    const spkiPin = computeSpkiPin(cert);
    console.log(`🔑 SPKI Pin: ${spkiPin}`);
    
    // Save SPKI pin for server use
    const spkiPath = path.join('./server/keys', 'spki_pin.txt');
    fs.writeFileSync(spkiPath, spkiPin, 'utf8');
    console.log(`📁 SPKI pin saved: ${spkiPath}`);
    
    // Display certificate info
    const certObj = new crypto.X509Certificate(cert);
    console.log('\n📋 Certificate Information:');
    console.log(`   Subject: ${certObj.subject}`);
    console.log(`   Issuer: ${certObj.issuer}`);
    console.log(`   Valid from: ${certObj.validFrom}`);
    console.log(`   Valid to: ${certObj.validTo}`);
    console.log(`   Serial: ${certObj.serialNumber}`);
    
    console.log('\n✅ Certificate generation completed successfully!');
    console.log('⚠️  PRODUCTION WARNING: This is a self-signed certificate for demo only!');
    console.warn('⚠️  In production, use proper certificate management or HSM.');
    console.warn('⚠️  Replace with certificates from trusted CA or implement proper PKI.');
    
  } catch (error) {
    console.error('❌ Certificate generation failed:', error.message);
    process.exit(1);
  }
}

// Run if called directly
if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}
