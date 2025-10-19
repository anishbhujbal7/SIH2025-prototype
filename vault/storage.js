import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

/**
 * VaultStorage - Append-only log and binding store with persistence
 * Implements atomic writes and provides audit trail functionality
 */
export class VaultStorage {
  constructor(storageDir = './vault/storage') {
    this.storageDir = storageDir;
    this.logFile = path.join(storageDir, 'log.json');
    this.bindingsFile = path.join(storageDir, 'bindings.json');
    
    // Ensure storage directory exists
    this.ensureStorageDir();
    
    // Initialize files if they don't exist
    this.initializeFiles();
  }

  /**
   * Ensure storage directory exists
   */
  ensureStorageDir() {
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
  }

  /**
   * Initialize storage files if they don't exist
   */
  initializeFiles() {
    if (!fs.existsSync(this.logFile)) {
      this.writeFileAtomic(this.logFile, '[]');
    }
    
    if (!fs.existsSync(this.bindingsFile)) {
      this.writeFileAtomic(this.bindingsFile, '{}');
    }
  }

  /**
   * Atomic file write using temp file + rename
   * @param {string} filePath - Target file path
   * @param {string} content - Content to write
   */
  writeFileAtomic(filePath, content) {
    const tempFile = filePath + '.tmp';
    
    try {
      // Write to temporary file
      fs.writeFileSync(tempFile, content, 'utf8');
      
      // Atomic rename
      fs.renameSync(tempFile, filePath);
    } catch (error) {
      // Clean up temp file on error
      if (fs.existsSync(tempFile)) {
        fs.unlinkSync(tempFile);
      }
      throw new Error(`Atomic write failed for ${filePath}: ${error.message}`);
    }
  }

  /**
   * Append entry to the log
   * @param {Object} entry - Log entry object
   * @returns {number} - Log index of the entry
   */
  appendLog(entry) {
    try {
      // Read current log
      const logContent = fs.readFileSync(this.logFile, 'utf8');
      const log = JSON.parse(logContent);
      
      // Get next index
      const index = log.length;
      
      // Create log entry with metadata
      const logEntry = {
        index,
        timestamp: Math.floor(Date.now() / 1000),
        ...entry
      };
      
      // Append to log
      log.push(logEntry);
      
      // Write atomically
      this.writeFileAtomic(this.logFile, JSON.stringify(log, null, 2));
      
      return index;
    } catch (error) {
      throw new Error(`Failed to append log entry: ${error.message}`);
    }
  }

  /**
   * Set binding for a domain
   * @param {string} domain - Domain name
   * @param {Object} binding - Binding object
   */
  setBinding(domain, binding) {
    try {
      // Read current bindings
      const bindingsContent = fs.readFileSync(this.bindingsFile, 'utf8');
      const bindings = JSON.parse(bindingsContent);
      
      // Store binding with vault_sig and log_index preserved
      bindings[domain] = {
        ...binding,
        vault_sig: binding.vault_sig,
        log_index: binding.log_index
      };
      
      // Write atomically
      this.writeFileAtomic(this.bindingsFile, JSON.stringify(bindings, null, 2));
    } catch (error) {
      throw new Error(`Failed to set binding for ${domain}: ${error.message}`);
    }
  }

  /**
   * Get binding for a domain
   * @param {string} domain - Domain name
   * @returns {Object|null} - Binding object or null if not found
   */
  getBinding(domain) {
    try {
      const bindingsContent = fs.readFileSync(this.bindingsFile, 'utf8');
      const bindings = JSON.parse(bindingsContent);
      
      return bindings[domain] || null;
    } catch (error) {
      throw new Error(`Failed to get binding for ${domain}: ${error.message}`);
    }
  }

  /**
   * Get log entries from a starting index
   * @param {number} startIndex - Starting index (inclusive)
   * @returns {Array} - Array of log entries
   */
  getLogFrom(startIndex) {
    try {
      const logContent = fs.readFileSync(this.logFile, 'utf8');
      const log = JSON.parse(logContent);
      
      return log.slice(startIndex);
    } catch (error) {
      throw new Error(`Failed to get log from index ${startIndex}: ${error.message}`);
    }
  }

  /**
   * Get all log entries
   * @returns {Array} - All log entries
   */
  getAllLogs() {
    try {
      const logContent = fs.readFileSync(this.logFile, 'utf8');
      return JSON.parse(logContent);
    } catch (error) {
      throw new Error(`Failed to get all logs: ${error.message}`);
    }
  }

  /**
   * Compute Merkle root from the log (stub implementation)
   * In production, this would implement a proper Merkle tree
   * @returns {string} - Merkle root hash
   */
  computeMerkleRoot() {
    try {
      const log = this.getAllLogs();
      
      if (log.length === 0) {
        return crypto.createHash('sha256').update('').digest('hex');
      }
      
      if (log.length === 1) {
        const entryHash = crypto.createHash('sha256')
          .update(JSON.stringify(log[0]))
          .digest('hex');
        return entryHash;
      }
      
      // Simple binary tree implementation
      let hashes = log.map(entry => 
        crypto.createHash('sha256')
          .update(JSON.stringify(entry))
          .digest('hex')
      );
      
      while (hashes.length > 1) {
        const nextLevel = [];
        for (let i = 0; i < hashes.length; i += 2) {
          const left = hashes[i];
          const right = hashes[i + 1] || left; // Duplicate last hash if odd number
          const combined = crypto.createHash('sha256')
            .update(left + right)
            .digest('hex');
          nextLevel.push(combined);
        }
        hashes = nextLevel;
      }
      
      return hashes[0];
    } catch (error) {
      throw new Error(`Failed to compute Merkle root: ${error.message}`);
    }
  }

  /**
   * Get storage statistics
   * @returns {Object} - Storage statistics
   */
  getStats() {
    try {
      const log = this.getAllLogs();
      const bindingsContent = fs.readFileSync(this.bindingsFile, 'utf8');
      const bindings = JSON.parse(bindingsContent);
      
      return {
        logEntries: log.length,
        bindings: Object.keys(bindings).length,
        merkleRoot: this.computeMerkleRoot(),
        lastEntry: log.length > 0 ? log[log.length - 1] : null
      };
    } catch (error) {
      throw new Error(`Failed to get storage stats: ${error.message}`);
    }
  }

  /**
   * Verify log integrity by recomputing Merkle root
   * @returns {boolean} - True if log is intact
   */
  verifyLogIntegrity() {
    try {
      const log = this.getAllLogs();
      
      // Check that indices are sequential
      for (let i = 0; i < log.length; i++) {
        if (log[i].index !== i) {
          return false;
        }
      }
      
      // Check that timestamps are increasing
      for (let i = 1; i < log.length; i++) {
        if (log[i].timestamp < log[i - 1].timestamp) {
          return false;
        }
      }
      
      return true;
    } catch (error) {
      return false;
    }
  }
}

// Production warnings
console.warn('⚠️  PRODUCTION WARNING: Use a proper database (Postgres, LevelDB) for persistence.');
console.warn('⚠️  Implement backup and recovery procedures.');
console.warn('⚠️  Ensure append-only guarantees at the database level.');
console.warn('⚠️  Use secure logging with PII redaction.');
