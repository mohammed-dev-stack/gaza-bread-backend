// src/modules/crypto/kms-signer.interface.ts

export interface IKmsSigner {
  sign(ctx: string, payload: Uint8Array, kid: string): Promise<Uint8Array>;
  getActiveKey(genTimeS: number): Promise<{ kid: string; pubKey: Uint8Array }>;
  verify(ctx: string, payload: Uint8Array, sig: Uint8Array, pubKey: Uint8Array): boolean;
}
