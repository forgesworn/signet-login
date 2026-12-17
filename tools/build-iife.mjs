import { build } from 'esbuild';
import { readFileSync } from 'node:fs';

const bytes = readFileSync(new URL(import.meta.resolve('@forgesworn/qr/qr.wasm')));
// The IIFE can be copied on its own. Keep the QR and Rust licence texts with it.
const pkg = new URL(import.meta.resolve('@forgesworn/qr/package.json'));
const notices = ['LICENSE', 'THIRD_PARTY_NOTICES.md', ...[
  'RUST-MIT', 'RUST-STDLIB-DEPENDENCIES', 'COMPILER-BUILTINS', 'LIBM', 'UNICODE-3.0',
].map(name => 'licenses/' + name + '.txt')].map(file =>
  readFileSync(new URL(file, pkg), 'utf8').trimEnd(),
).join('\n\n').replaceAll('*/', '* /');
await build({
  entryPoints: ['src/signet-login.ts'], bundle: true, format: 'iife',
  globalName: '__SignetLoginIIFE', outfile: 'dist/signet-login.iife.js',
  minify: true, target: 'es2020',
  define: { __SIGNET_QR_WASM__: JSON.stringify(bytes.toString('base64')) },
  footer: { js: `Object.assign((globalThis.Signet||={}),__SignetLoginIIFE);\n/*! @forgesworn/qr\n${notices}\n*/` },
});
