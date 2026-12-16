/**
 * Random draws other than noble-curves scalar blinding. noble-curves 2 blinds every
 * secret scalar multiplication with 16 fresh bytes. Those protect a key that already
 * exists and are not new secret material, so the fresh-entropy checks leave them out.
 * Every secret this package draws is 32 bytes (noble's randomSecretKey draws 48).
 */
export function secretDraws(spy: { mock: { calls: unknown[][] } }): ArrayBufferView[] {
  return spy.mock.calls
    .map(([array]) => array as ArrayBufferView)
    .filter((array) => array.byteLength !== 16);
}
