// SPDX-License-Identifier: Apache-2.0 OR MIT

// The first key runs the library's own checks of both ML-KEM sizes and
// both ML-DSA contexts. Use the source so this can stop before the build.
try {
  const hfc = await import("../../typescript/src/api.ts");
  await hfc.generateDecryptionKey("pure-1024");
} catch (error) {
  if (error.name !== "UnsupportedRuntimeError" && error.code !== "ERR_UNKNOWN_BUILTIN_MODULE") throw error;
  console.error("Use Node.js 24.8 or later with WebCrypto support for ML-KEM and ML-DSA contexts.");
  process.exitCode = 1;
}
