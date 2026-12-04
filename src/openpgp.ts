import { readKey, readPrivateKey, decryptKey, createMessage, encrypt, readMessage, decrypt, unarmor, enums } from "openpgp";
import type { EncryptOptions, DecryptOptions, Key } from "openpgp";
import type { SecretStorage } from "obsidian";
import { GpgEncryptSettings } from "./Settings";
import type { GpgResult } from "./gpg";

// In-memory passphrase cache (never persisted)
let cachedPassphrase: string | null = null;
let cacheExpiry = 0;

// Store a passphrase in memory for the given time-to-live (milliseconds)
export function setCachedPassphrase(passphrase: string, ttlMs: number): void {
  cachedPassphrase = passphrase;
  cacheExpiry = Date.now() + ttlMs;
}

// Get the cached passphrase if it has not expired
export function getCachedPassphrase(): string | null {
  if (cachedPassphrase && Date.now() < cacheExpiry) {
    return cachedPassphrase;
  }
  cachedPassphrase = null;
  cacheExpiry = 0;
  return null;
}

// Resolve a passphrase from the in-memory cache or from the secret selected in Obsidian's Keychain (if any)
export function getPassphrase(settings: GpgEncryptSettings, secrets: Pick<SecretStorage, "getSecret">): string | null {
  const cached = getCachedPassphrase();
  if (cached) return cached;
  if (settings.pgpPassphraseSecret) {
    const saved = secrets.getSecret(settings.pgpPassphraseSecret);
    if (saved && saved.trim() !== "") return saved;
  }
  return null;
}

// Readable message from any thrown value (OpenPGP.js throws Error, but be defensive)
function errorMessage(ex: unknown): string {
  return ex instanceof Error && ex.message ? ex.message : String(ex);
}

// Public key algorithms OpenPGP.js knows how to parse
const SUPPORTED_ALGORITHMS = new Set<number>(Object.values(enums.publicKey).filter((v): v is number => typeof v === "number"));

// GnuPG's post-quantum subkeys (ky768_cv25519, ky1024_cv448) use algorithm 8 (Kyber) in v5 LibrePGP packets
const KYBER_ALGORITHM = 8;

interface SubkeyPacketInfo { version: number; algorithm: number }

// Version and algorithm of every subkey packet (public tag 14, secret tag 7) in an armored key, read from the
// raw packet headers. OpenPGP.js silently drops the subkeys it cannot parse, so its Key object can't tell us.
async function readSubkeyPackets(armoredKey: string): Promise<SubkeyPacketInfo[]> {
  const { data } = await unarmor(armoredKey);
  if (!(data instanceof Uint8Array)) return [];
  const bytes = data;
  const subkeys: SubkeyPacketInfo[] = [];
  const readUint32 = (at: number) => ((bytes[at] << 24) >>> 0) + (bytes[at + 1] << 16) + (bytes[at + 2] << 8) + bytes[at + 3];
  let pos = 0;
  while (pos < bytes.length) {
    const header = bytes[pos++];
    if ((header & 0x80) === 0) break;
    let tag: number;
    let length: number;
    if (header & 0x40) {
      // New format header
      tag = header & 0x3f;
      const first = bytes[pos++];
      if (first < 192) {
        length = first;
      } else if (first < 224) {
        length = ((first - 192) << 8) + bytes[pos++] + 192;
      } else if (first === 255) {
        length = readUint32(pos);
        pos += 4;
      } else {
        break; // Partial body lengths are never used for key material
      }
    } else {
      // Old format header
      tag = (header >> 2) & 0x0f;
      const lengthType = header & 0x03;
      if (lengthType === 0) {
        length = bytes[pos++];
      } else if (lengthType === 1) {
        length = (bytes[pos] << 8) + bytes[pos + 1];
        pos += 2;
      } else if (lengthType === 2) {
        length = readUint32(pos);
        pos += 4;
      } else {
        break; // Indeterminate length
      }
    }
    // v4, v5 and v6 key packets start with: version (1 byte), creation time (4), algorithm (1)
    if ((tag === 14 || tag === 7) && length >= 6) {
      subkeys.push({ version: bytes[pos], algorithm: bytes[pos + 5] });
    }
    pos += length;
  }
  return subkeys;
}

// Subkeys in the armored key that OpenPGP.js ignores (unknown algorithm or key version)
async function findUnsupportedSubkeys(armoredKey: string): Promise<SubkeyPacketInfo[]> {
  try {
    const subkeys = await readSubkeyPackets(armoredKey);
    return subkeys.filter((s) => !SUPPORTED_ALGORITHMS.has(s.algorithm) || (s.version !== 4 && s.version !== 6));
  } catch {
    return [];
  }
}

// Human readable name for subkeys OpenPGP.js cannot use
function describeUnsupportedSubkeys(subkeys: SubkeyPacketInfo[]): string {
  if (subkeys.some((s) => s.algorithm === KYBER_ALGORITHM)) {
    return "Kyber (GnuPG's post-quantum ky768_cv25519 / ky1024_cv448)";
  }
  return subkeys.map((s) => "algorithm " + s.algorithm + " (v" + s.version + " key)").join(", ");
}

// Why OpenPGP.js cannot encrypt to this public key, or null when it can
async function encryptionKeyProblem(publicKey: Key, armoredKey: string): Promise<string | null> {
  try {
    await publicKey.getEncryptionKey();
    return null;
  } catch (ex) {
    const unsupported = await findUnsupportedSubkeys(armoredKey);
    if (unsupported.length === 0) return errorMessage(ex);
    return "the encryption subkey of this key uses " + describeUnsupportedSubkeys(unsupported)
      + ", which OpenPGP.js (the library used on mobile) does not support. Add a classic encryption subkey with"
      + " \"gpg --quick-add-key " + publicKey.getFingerprint().toUpperCase() + " cv25519 encr\", export your keys"
      + " again and paste them in the plugin settings, or use the CLI commands library on desktop.";
  }
}

// Check that the configured public key can be used to encrypt with OpenPGP.js (null when it can)
export async function getEncryptionKeyProblem(settings: GpgEncryptSettings): Promise<string | null> {
  if (!settings.pgpPublicKeyArmored || settings.pgpPublicKeyArmored.trim() === "") return null;
  const publicKey = await readKey({ armoredKey: settings.pgpPublicKeyArmored });
  return encryptionKeyProblem(publicKey, settings.pgpPublicKeyArmored);
}

// Browser-safe base64 helpers (Buffer is not available on mobile)
export function utf8ToBase64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToUtf8(b64: string): string {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

// Get the list of public keys from the armored public key in settings
export async function getListPublicKey(settings: GpgEncryptSettings): Promise<{ keyID: string; userID: string }[]> {
  try {
    if (!settings.pgpPublicKeyArmored || settings.pgpPublicKeyArmored.trim() === "") {
      return [];
    }
    const publicKey = await readKey({ armoredKey: settings.pgpPublicKeyArmored });
    const keyID = publicKey.getKeyID().toHex().toUpperCase();
    const keys: { keyID: string; userID: string }[] = [];
    for (const userID of publicKey.getUserIDs()) {
      keys.push({ keyID, userID });
    }
    return keys;
  } catch (ex) {
    console.error("Error reading public key:", ex);
    return [];
  }
}

// Read and (if needed) decrypt the private key from settings
async function decryptPrivateKey(settings: GpgEncryptSettings, passphrase: string | null) {
  let privateKey = await readPrivateKey({ armoredKey: settings.pgpPrivateKeyArmored });
  if (passphrase && passphrase.trim() !== "") {
    privateKey = await decryptKey({ privateKey, passphrase });
  }
  return privateKey;
}

// Encrypt plainText with the configured public key, optionally signing it
export async function gpgEncrypt(settings: GpgEncryptSettings, plainText: string, publicKeyIds: string[], signPublicKeyId: string, passphrase?: string | null): Promise<GpgResult> {
  try {
    if (publicKeyIds.length <= 0) {
      return { result: undefined, error: new Error("❌ Select at least one key") };
    }
    if (!settings.pgpPublicKeyArmored || settings.pgpPublicKeyArmored.trim() === "") {
      return { result: undefined, error: new Error("❌ No public key configured.") };
    }
    const publicKey = await readKey({ armoredKey: settings.pgpPublicKeyArmored });
    const problem = await encryptionKeyProblem(publicKey, settings.pgpPublicKeyArmored);
    if (problem) {
      return { result: undefined, error: new Error("❌ Encryption failed: " + problem) };
    }
    const encryptOptions: EncryptOptions & { format: "armored" } = {
      message: await createMessage({ text: plainText }),
      encryptionKeys: publicKey,
      format: "armored"
    };
    if (signPublicKeyId !== "0" && settings.pgpPrivateKeyArmored && settings.pgpPrivateKeyArmored.trim() !== "") {
      const pp = passphrase != null ? passphrase : getCachedPassphrase();
      encryptOptions.signingKeys = await decryptPrivateKey(settings, pp);
    }
    const encrypted = await encrypt(encryptOptions) as string;
    return { result: encrypted, error: undefined };
  } catch (ex) {
    return { result: undefined, error: new Error("❌ Encryption failed: " + errorMessage(ex)) };
  }
}

// Decrypt an armored message with the configured private key
export async function gpgDecrypt(settings: GpgEncryptSettings, encryptedText: string, passphrase?: string | null): Promise<GpgResult> {
  try {
    if (!settings.pgpPrivateKeyArmored || settings.pgpPrivateKeyArmored.trim() === "") {
      return { result: undefined, error: new Error("❌ No private key configured.") };
    }
    const pp = passphrase != null ? passphrase : getCachedPassphrase();
    const privateKey = await decryptPrivateKey(settings, pp);
    const message = await readMessage({ armoredMessage: encryptedText });
    const decryptOptions: DecryptOptions = {
      message,
      decryptionKeys: privateKey
    };
    // Add the public key for signature verification when available
    if (settings.pgpPublicKeyArmored && settings.pgpPublicKeyArmored.trim() !== "") {
      try {
        decryptOptions.verificationKeys = await readKey({ armoredKey: settings.pgpPublicKeyArmored });
      } catch {
        // Ignore verification key errors; decryption can still proceed
      }
    }
    const decrypted = await decrypt(decryptOptions);
    const plainText = decrypted.data as unknown as string;
    // Surface signature status as non-fatal extra info (matches native convention)
    let extraInfo = "";
    if (decrypted.signatures && decrypted.signatures.length > 0) {
      try {
        await decrypted.signatures[0].verified;
        extraInfo = "✅ Signature verified";
      } catch {
        extraInfo = "⚠️ Signature could not be verified";
      }
    }
    return { result: plainText, error: extraInfo ? new Error(extraInfo) : undefined };
  } catch (ex) {
    // Text encrypted by GnuPG to a subkey OpenPGP.js dropped (e.g. Kyber) can't be decrypted here: say so
    let hint = "";
    const unsupported = await findUnsupportedSubkeys(settings.pgpPrivateKeyArmored);
    if (unsupported.length > 0) {
      hint = " (your private key has a subkey that uses " + describeUnsupportedSubkeys(unsupported)
        + ", which OpenPGP.js does not support: text encrypted to that subkey can only be decrypted with the CLI commands library on desktop)";
    }
    return { result: undefined, error: new Error("❌ Decryption failed: " + errorMessage(ex) + hint) };
  }
}
