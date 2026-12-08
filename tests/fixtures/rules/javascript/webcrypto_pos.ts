export async function demo(data: ArrayBuffer, raw: ArrayBuffer): Promise<void> {
  const subtle = globalThis.crypto.subtle;
  await crypto.subtle.generateKey( // rsashift-expect: RS-JS-WEBCRYPTO
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
  await subtle.digest('SHA-1', data); // rsashift-expect: RS-JS-WEBCRYPTO
  await subtle.importKey('raw', raw, { name: 'AES-CBC' }, false, ['encrypt']); // rsashift-expect: RS-JS-WEBCRYPTO-IMPORT
}
