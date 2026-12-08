// A local object named subtle is not WebCrypto.
const subtle = { digest: (_a: string, _b: unknown) => 0 };
export const x = subtle.digest('SHA-1', null);
export function f(crypto: { subtle: { digest(a: string): void } }): void {
  crypto.subtle.digest('SHA-1');
}
