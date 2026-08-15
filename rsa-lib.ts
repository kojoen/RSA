import crypto from 'node:crypto';

/**
 * Interface representing an RSA Key Pair in PEM format.
 */
export interface RsaKeyPair {
  publicKey: string;
  privateKey: string;
}

/**
 * Options for RSA Encryption/Decryption.
 */
export interface RsaCipherOptions {
  padding?: number;
  oaepHash?: string;
}

/**
 * Generate a secure RSA Key Pair (Public & Private keys).
 * 
 * @param keySize - Key size in bits (default: 2048)
 * @returns RsaKeyPair in PEM format
 */
export function generateKeyPair(keySize: number = 2048): RsaKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: keySize,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem',
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem',
    },
  });

  return { publicKey, privateKey };
}

/**
 * Encrypt plaintext data using the recipient's Public Key.
 * Uses RSA-OAEP with SHA-256 padding for security.
 * 
 * @param plaintext - The message to encrypt
 * @param publicKeyPem - Public key in PEM format
 * @returns Encrypted ciphertext formatted as a Base64 string
 */
export function encrypt(plaintext: string, publicKeyPem: string): string {
  const buffer = Buffer.from(plaintext, 'utf-8');
  const encrypted = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    buffer
  );

  return encrypted.toString('base64');
}

/**
 * Decrypt Base64 ciphertext using the recipient's Private Key.
 * 
 * @param cipherTextBase64 - Encrypted Base64 string
 * @param privateKeyPem - Private key in PEM format
 * @returns Decrypted plaintext string
 */
export function decrypt(cipherTextBase64: string, privateKeyPem: string): string {
  const buffer = Buffer.from(cipherTextBase64, 'base64');
  const decrypted = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    buffer
  );

  return decrypted.toString('utf-8');
}

/**
 * Create a digital signature for data using a Private Key.
 * 
 * @param data - Data to sign
 * @param privateKeyPem - Private key in PEM format
 * @returns Base64 signature string
 */
export function sign(data: string, privateKeyPem: string): string {
  const signer = crypto.createSign('SHA256');
  signer.update(data);
  signer.end();
  return signer.sign(privateKeyPem, 'base64');
}

/**
 * Verify a digital signature using a Public Key.
 * 
 * @param data - Original data signed
 * @param signatureBase64 - Base64 signature string
 * @param publicKeyPem - Public key in PEM format
 * @returns True if signature is valid, false otherwise
 */
export function verify(data: string, signatureBase64: string, publicKeyPem: string): boolean {
  const verifier = crypto.createVerify('SHA256');
  verifier.update(data);
  verifier.end();
  return verifier.verify(publicKeyPem, signatureBase64, 'base64');
}

// ============================================================================
// Demonstration & Execution
// ============================================================================
function runDemo(): void {
  console.log('====================================================');
  console.log('       Native RSA Cryptography Demonstration        ');
  console.log('====================================================\n');

  // 1. Generate RSA 2048-bit Key Pair
  console.log('[1] Generating RSA 2048-bit key pair...');
  const keys = generateKeyPair(2048);
  console.log('--> Keys successfully generated.\n');

  console.log('--- PUBLIC KEY ---');
  console.log(keys.publicKey);

  console.log('--- PRIVATE KEY ---');
  console.log(keys.privateKey);

  // 2. Encryption & Decryption Test
  const secretMessage = 'Confidential Data: RSA Asymmetric Encryption with OAEP SHA-256';
  console.log(`[2] Original Message:\n    "${secretMessage}"\n`);

  const encryptedData = encrypt(secretMessage, keys.publicKey);
  console.log(`[3] Encrypted Ciphertext (Base64):\n    ${encryptedData}\n`);

  const decryptedData = decrypt(encryptedData, keys.privateKey);
  console.log(`[4] Decrypted Plaintext:\n    "${decryptedData}"\n`);

  // Verification Assertion
  if (secretMessage === decryptedData) {
    console.log('--> Encryption & Decryption Status: SUCCESS ✅\n');
  } else {
    console.error('--> Encryption & Decryption Status: FAILED ❌\n');
  }

  // 3. Digital Signature & Verification Test
  console.log('[5] Testing Digital Signatures (SHA-256)...');
  const document = 'Statement: Transfer $10,000 to Account #12345';
  const digitalSignature = sign(document, keys.privateKey);
  console.log(`    Document: "${document}"`);
  console.log(`    Signature (Base64): ${digitalSignature.substring(0, 44)}...`);

  const isValid = verify(document, digitalSignature, keys.publicKey);
  console.log(`    Signature Valid: ${isValid ? 'YES ✅' : 'NO ❌'}\n`);
}

// Run demonstration
runDemo();
