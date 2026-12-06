declare class KemSecretKey { private constructor(); private readonly kemSecretKey: void; }
declare class SigningSecretKey { private constructor(); private readonly signingSecretKey: void; }

export interface SharedSecret {
  /** Explicit copy into runtime-managed memory. */
  export(): Uint8Array;
}

export const MlKem768: Readonly<{
  generateKeypair(): Promise<{ publicKey: Uint8Array; secretKey: KemSecretKey }>;
  encapsulate(publicKey: Uint8Array): Promise<{ ciphertext: Uint8Array; sharedSecret: SharedSecret }>;
  decapsulate(secretKey: KemSecretKey, ciphertext: Uint8Array): Promise<SharedSecret>;
}>;

export const MlDsa65: Readonly<{
  generateKeypair(): Promise<{ publicKey: Uint8Array; secretKey: SigningSecretKey }>;
  importPkcs8(encoded: Uint8Array): Promise<SigningSecretKey>;
  sign(secretKey: SigningSecretKey, message: Uint8Array): Promise<Uint8Array>;
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<void>;
}>;
