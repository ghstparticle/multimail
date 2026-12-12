/**
 * Ambient type augmentation for Cloudflare `workerd` `webcrypto_modern_algorithms`
 * (`SubtleCrypto.getPublicKey`), avoiding type assertions outside `brand.ts`.
 */

declare global {
  interface SubtleCrypto {
    getPublicKey?(key: CryptoKey, keyUsages: readonly string[]): Promise<CryptoKey>;
  }
}

export {};
