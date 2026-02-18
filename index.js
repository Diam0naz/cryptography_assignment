import crypto from "crypto";
import pkg from "js-sha3";
import elliptic from "elliptic";
import bip39 from "bip39";
import { pbkdf2Sync } from "crypto";

const { keccak256 } = pkg;
const ec = new elliptic.ec("secp256k1");

// ════════════════════════════════════════════════════════
// 1. GENERATE SEED PHRASE (12 or 24 words)
// ════════════════════════════════════════════════════════

function generateSeedPhrase(wordCount = 12) {
  // wordCount: 12, 15, 18, 21, or 24
  const strength = wordCount === 12 ? 128 : 256;
  const mnemonic = bip39.generateMnemonic(strength);

  return mnemonic;
}

// ════════════════════════════════════════════════════════
// 2. DERIVE PRIVATE KEY FROM SEED PHRASE
// ════════════════════════════════════════════════════════

function derivePrivateKeyFromSeed(seedPhrase, password = "") {
  // Validate seed phrase
  if (!bip39.validateMnemonic(seedPhrase)) {
    throw new Error("Invalid seed phrase");
  }

  // Generate seed (64 bytes)
  const seed = bip39.mnemonicToSeedSync(seedPhrase, password);

  // Use first 32 bytes as private key
  const privateKey = seed.slice(0, 32).toString("hex");

  return privateKey;
}

// ════════════════════════════════════════════════════════
// 3. GENERATE ADDRESS FROM PRIVATE KEY
// ════════════════════════════════════════════════════════

function generateAddressFromPrivateKey(privateKeyHex) {
  // Create key pair
  const key = ec.keyFromPrivate(privateKeyHex, "hex");

  // Get public key (uncompressed, remove '04' prefix)
  const publicKey = key.getPublic("hex").slice(2);

  // Hash with Keccak256 and take last 20 bytes
  const hash = keccak256(Buffer.from(publicKey, "hex"));
  const address = "0x" + hash.slice(-40);

  return {
    privateKey: privateKeyHex,
    publicKey: "04" + publicKey,
    address: address,
  };
}

// ════════════════════════════════════════════════════════
// 4. ENCRYPT PRIVATE KEY WITH PASSWORD
// ════════════════════════════════════════════════════════

function encryptPrivateKey(privateKey, password) {
  // Generate salt
  const salt = crypto.randomBytes(32);

  // Derive encryption key from password using PBKDF2
  const key = pbkdf2Sync(password, salt, 100000, 32, "sha256");

  // Generate IV
  const iv = crypto.randomBytes(16);

  // Encrypt private key
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  let encrypted = cipher.update(privateKey, "utf8", "hex");
  encrypted += cipher.final("hex");

  return {
    encrypted: encrypted,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
  };
}

// ════════════════════════════════════════════════════════
// 5. DECRYPT PRIVATE KEY WITH PASSWORD
// ════════════════════════════════════════════════════════

function decryptPrivateKey(encryptedData, password) {
  try {
    // Derive the same key from password
    const key = pbkdf2Sync(
      password,
      Buffer.from(encryptedData.salt, "hex"),
      100000,
      32,
      "sha256",
    );

    // Decrypt
    const decipher = crypto.createDecipheriv(
      "aes-256-cbc",
      key,
      Buffer.from(encryptedData.iv, "hex"),
    );

    let decrypted = decipher.update(encryptedData.encrypted, "hex", "utf8");
    decrypted += decipher.final("utf8");

    return decrypted;
  } catch (error) {
    throw new Error("Incorrect password or corrupted data");
  }
}

// ════════════════════════════════════════════════════════
// 6. SIGN TRANSACTION WITH PASSWORD AUTHORIZATION
// ════════════════════════════════════════════════════════

function signTransaction(encryptedWallet, password, transaction) {
  // Decrypt private key with password
  const privateKey = decryptPrivateKey(encryptedWallet, password);

  // Create hash of transaction
  const txHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(transaction))
    .digest();

  // Sign with private key
  const key = ec.keyFromPrivate(privateKey, "hex");
  const signature = key.sign(txHash);

  return {
    r: signature.r.toString("hex"),
    s: signature.s.toString("hex"),
    v: signature.recoveryParam,
    txHash: txHash.toString("hex"),
  };
}

// ════════════════════════════════════════════════════════
// 7. VERIFY TRANSACTION SIGNATURE
// ════════════════════════════════════════════════════════

function verifyTransaction(publicKey, transaction, signature) {
  // Hash transaction
  const txHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(transaction))
    .digest();

  // Verify signature
  const key = ec.keyFromPublic(publicKey, "hex");
  return key.verify(txHash, {
    r: signature.r,
    s: signature.s,
  });
}

class SecureWallet {
  constructor() {
    this.encryptedPrivateKey = null;
    this.publicKey = null;
    this.address = null;
    this.seedPhrase = null;
  }

  // Create new wallet
  create(password, wordCount = 12) {
    // Generate seed phrase
    this.seedPhrase = generateSeedPhrase(wordCount);

    // Derive private key from seed
    const privateKey = derivePrivateKeyFromSeed(this.seedPhrase);

    // Generate address
    const wallet = generateAddressFromPrivateKey(privateKey);

    // Encrypt private key with password
    this.encryptedPrivateKey = encryptPrivateKey(privateKey, password);
    this.publicKey = wallet.publicKey;
    this.address = wallet.address;

    return {
      address: this.address,
      publicKey: this.publicKey,
      seedPhrase: this.seedPhrase, // ⚠️ Show ONCE, never store!
    };
  }

  // Restore wallet from seed phrase
  restore(seedPhrase, password) {
    this.seedPhrase = seedPhrase;

    // Derive private key
    const privateKey = derivePrivateKeyFromSeed(seedPhrase);

    // Generate address
    const wallet = generateAddressFromPrivateKey(privateKey);

    // Encrypt private key
    this.encryptedPrivateKey = encryptPrivateKey(privateKey, password);
    this.publicKey = wallet.publicKey;
    this.address = wallet.address;

    return {
      address: this.address,
      publicKey: this.publicKey,
    };
  }

  // Sign transaction (requires password)
  sign(password, transaction) {
    if (!this.encryptedPrivateKey) {
      throw new Error("No wallet loaded");
    }

    return signTransaction(this.encryptedPrivateKey, password, transaction);
  }

  // Verify signature
  verify(transaction, signature) {
    return verifyTransaction(this.publicKey, transaction, signature);
  }

  // Export encrypted wallet (safe to store)
  export() {
    return {
      address: this.address,
      publicKey: this.publicKey,
      encryptedPrivateKey: this.encryptedPrivateKey,
      // ⚠️ NEVER export seed phrase or plain private key!
    };
  }

  // Import encrypted wallet
  import(walletData) {
    this.address = walletData.address;
    this.publicKey = walletData.publicKey;
    this.encryptedPrivateKey = walletData.encryptedPrivateKey;
  }
}

// ════════════════════════════════════════════════════════
// DEMO: COMPLETE WORKFLOW
// ════════════════════════════════════════════════════════

console.log("═══════════════════════════════════════");
console.log("  SECURE WALLET DEMO");
console.log("═══════════════════════════════════════\n");

// Step 1: Create new wallet
const wallet = new SecureWallet();
const password = "MySecurePassword123!";

console.log("1️⃣  Creating new wallet...");
const newWallet = wallet.create(password, 12);

console.log("\n✅ Wallet Created!");
console.log("Address:", newWallet.address);
console.log("Public Key:", newWallet.publicKey.slice(0, 20) + "...");
console.log("\n⚠️  SAVE THIS SEED PHRASE (write it down):");
console.log("📝 ", newWallet.seedPhrase);
console.log("");

// Step 2: Create and sign a transaction
console.log("2️⃣  Creating transaction...");
const transaction = {
  from: newWallet.address,
  to: "0x742d35cc6634c0532925a3b844bc9e7595f0beb",
  amount: "1.5 BTC",
  timestamp: Date.now(),
};

console.log("Transaction:", transaction);

// Sign with password
console.log("\n3️⃣  Signing transaction with password...");
const signature = wallet.sign(password, transaction);

console.log("✅ Transaction Signed!");
console.log("Signature r:", signature.r.slice(0, 20) + "...");
console.log("Signature s:", signature.s.slice(0, 20) + "...");

// Step 3: Verify signature
console.log("\n4️⃣  Verifying signature...");
const isValid = wallet.verify(transaction, signature);
console.log("Signature valid?", isValid ? "✅ YES" : "❌ NO");

// Step 4: Export wallet (safe to store)
console.log("\n5️⃣  Exporting encrypted wallet...");
const exportedWallet = wallet.export();
console.log("✅ Wallet exported (safe to store in database)");
console.log(
  "Encrypted data length:",
  exportedWallet.encryptedPrivateKey.encrypted.length,
  "chars",
);

// Step 5: Restore from seed phrase
console.log("\n6️⃣  Restoring wallet from seed phrase...");
const restoredWallet = new SecureWallet();
restoredWallet.restore(newWallet.seedPhrase, password);

console.log("✅ Wallet Restored!");
console.log(
  "Address matches?",
  restoredWallet.address === newWallet.address ? "✅ YES" : "❌ NO",
);

// Step 6: Test wrong password
console.log("\n7️⃣  Testing wrong password...");
try {
  wallet.sign("WrongPassword", transaction);
  console.log("❌ Should have failed!");
} catch (error) {
  console.log("✅ Correctly rejected:", error.message);
}

console.log("\n═══════════════════════════════════════");
