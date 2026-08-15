/**
 * Pure Native RSA from scratch in TypeScript using BigInt.
 * No external packages, no frameworks.
 */

// Helper: Greatest Common Divisor (GCD)
function gcd(a: bigint, b: bigint): bigint {
  while (b !== 0n) {
    const temp = b;
    b = a % b;
    a = temp;
  }
  return a;
}

// Helper: Extended Euclidean Algorithm to find modular multiplicative inverse
function modInverse(e: bigint, phi: bigint): bigint {
  let [m0, y, x] = [phi, 0n, 1n];
  if (phi === 1n) return 0n;

  while (e > 1n) {
    const q = e / phi;
    let t = phi;
    phi = e % phi;
    e = t;
    t = y;

    y = x - q * y;
    x = t;
  }

  if (x < 0n) x += m0;
  return x;
}

// Helper: Modular Exponentiation (base^exp % mod)
function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) {
      result = (result * base) % mod;
    }
    exp = exp / 2n;
    base = (base * base) % mod;
  }
  return result;
}

// 1. Key Generation (using two prime numbers p and q)
// For demonstration, using prime numbers p and q
const p = 61n; // Prime 1
const q = 53n; // Prime 2

const n = p * q; // Modulus: 3233n
const phi = (p - 1n) * (q - 1n); // Euler's Totient: 3120n

const e = 17n; // Public exponent (must be coprime to phi)
if (gcd(e, phi) !== 1n) {
  throw new Error('e and phi(n) are not coprime!');
}

const d = modInverse(e, phi); // Private exponent: 2753n

console.log('=== RSA Key Pair ===');
console.log(`Public Key  (e, n): (${e}, ${n})`);
console.log(`Private Key (d, n): (${d}, ${n})`);

// 2. Encryption: c = (m ^ e) mod n
function encrypt(message: string, e: bigint, n: bigint): bigint[] {
  return Array.from(message).map((char) => {
    const m = BigInt(char.charCodeAt(0));
    return modPow(m, e, n);
  });
}

// 3. Decryption: m = (c ^ d) mod n
function decrypt(cipherCodes: bigint[], d: bigint, n: bigint): string {
  return cipherCodes
    .map((c) => {
      const m = modPow(c, d, n);
      return String.fromCharCode(Number(m));
    })
    .join('');
}

// --- Test Execution ---
const originalMessage = 'Hello RSA!';
console.log(`\nOriginal Message: "${originalMessage}"`);

const cipherText = encrypt(originalMessage, e, n);
console.log('Encrypted Cipher:', cipherText.map((c) => c.toString()).join(', '));

const decryptedMessage = decrypt(cipherText, d, n);
console.log(`Decrypted Message: "${decryptedMessage}"`);
