import { defineConfig } from 'vitest/config'

// Plain Node: the code uses only WebCrypto (globalThis.crypto) and hash-wasm.
export default defineConfig({ test: { environment: 'node', include: ['src/**/*.test.ts', 'test/**/*.test.ts'], testTimeout: 120_000 } })
