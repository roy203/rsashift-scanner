const NONCE = new Uint8Array(12);
export async function enc(key: CryptoKey, data: Uint8Array) {
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv: NONCE }, key, data);
}
