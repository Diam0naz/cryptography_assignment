import { ethers } from "ethers";
import { configDotenv } from "dotenv";

configDotenv();

const wallet = ethers.Wallet.createRandom();

console.log("Address:     ", wallet.address);
console.log("Private Key: ", wallet.privateKey);
console.log("Public Key:  ", wallet.publicKey);
console.log("Mnemonic:    ", wallet.mnemonic.phrase);

const restoredWallet = ethers.Wallet.fromPhrase(wallet.mnemonic.phrase);
console.log("Restored Address:     ", restoredWallet.address);
console.log("Restored Private Key: ", restoredWallet.privateKey);

// ✅ Derive from root so full "m/..." paths work
const rootNode = ethers.HDNodeWallet.fromSeed(
  ethers.Mnemonic.fromPhrase(wallet.mnemonic.phrase).computeSeed(),
);

const account0 = rootNode.derivePath("m/44'/60'/0'/0/0");
const account1 = rootNode.derivePath("m/44'/60'/0'/0/1");

console.log("Account 0:", account0.address);
console.log("Account 1:", account1.address);

const password = "my-strong-password-123";

const encryptedJson = await wallet.encrypt(password);
console.log("Encrypted Keystore:", encryptedJson);

const decryptedWallet = await ethers.Wallet.fromEncryptedJson(
  encryptedJson,
  password,
);
console.log("Decrypted Address:     ", decryptedWallet.address);
console.log("Decrypted Private Key: ", decryptedWallet.privateKey);

const provider = new ethers.JsonRpcProvider(
  `https://sepolia.infura.io/v3/${process.env.API_KEY}`, // ✅ use testnet
);

// ✅ Use account0 (funded testnet wallet) as signer, not the random wallet
const signingWallet = new ethers.Wallet(account0.privateKey, provider);

const tx = {
  to: account1.address,
  value: ethers.parseEther("0.001"), // smaller amount
  gasLimit: 21000,
};

const txResponse = await signingWallet.sendTransaction(tx);
console.log("TX Hash:", txResponse.hash);

const receipt = await txResponse.wait();
console.log("Confirmed in block:", receipt.blockNumber);

// Sign a message
const message = "Authorize login: user@example.com";
const signature = await signingWallet.signMessage(message);
console.log("Signature:", signature);

const recoveredAddress = ethers.verifyMessage(message, signature);
console.log("Signer matches:", recoveredAddress === signingWallet.address);


echo "# cryptography_assignment" >> README.md
git init
git add README.md
git commit -m "first commit"
git branch -M main
git remote add origin git@github.com:Diam0naz/cryptography_assignment.git
git push -u origin main