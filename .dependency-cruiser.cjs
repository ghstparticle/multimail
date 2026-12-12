/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-circular",
      severity: "error",
      comment: "Prevent circular dependencies across all modules.",
      from: {},
      to: { circular: true },
    },
    {
      name: "no-noble-in-src",
      severity: "error",
      comment: "@noble/post-quantum is test-only oracle; production src/** must use native workerd WebCrypto ML-DSA-65 only.",
      from: { path: "^src/" },
      to: { path: "@noble/post-quantum" },
    },
    {
      name: "no-legacy-postmark-or-multimail-v1",
      severity: "error",
      comment: "Zero Postmark or legacy @multimail packages in MultiMail v2.",
      from: { path: "^(src|test)/" },
      to: { path: "(^|/)node_modules/(postmark|@multimail)(/|$)" },
    },
    {
      name: "ingress-never-imports-core-transport-or-secrets",
      severity: "error",
      comment: "Ingress Worker isolate boundary: src/ingress/** must never import src/core/**, src/transport/**, src/policy/**, or secret/signing modules.",
      from: { path: "^src/ingress/" },
      to: {
        path: "^src/(core|transport|policy)/|(signer|secret)",
      },
    },
    {
      name: "core-never-imports-raw-email-parsers",
      severity: "error",
      comment: "Core Worker isolate boundary: src/core/** must never import raw email parsers (src/mime/**, src/ingress/**, postal-mime).",
      from: { path: "^src/core/" },
      to: {
        path: "^src/(mime|ingress)/|postal-mime",
      },
    },
    {
      name: "shared-is-leaf-layer",
      severity: "error",
      comment: "src/shared/** must remain a dependency-free core layer.",
      from: { path: "^src/shared/" },
      to: { path: "^src/(proof|ingress|core|transport|mime|policy|do)/" },
    },
    {
      name: "verified-proof-sealer-only-in-mm-proof",
      severity: "error",
      comment: "Only src/proof/mm-proof.ts may import src/shared/sealer.ts to construct VerifiedProof.",
      from: { pathNot: "^src/proof/mm-proof\\.ts$" },
      to: { path: "^src/shared/sealer\\.ts$" },
    },
    {
      name: "proof-never-imports-workers-or-transport",
      severity: "error",
      comment: "src/proof/** is pure verification/codec logic and must not depend on worker entrypoints or transport.",
      from: { path: "^src/proof/" },
      to: { path: "^src/(ingress|core|transport|do)/" },
    },
  ],
  options: {
    tsPreCompilationDeps: true,
    tsConfig: {
      fileName: "tsconfig.json",
    },
    doNotFollow: {
      path: "node_modules",
    },
  },
};
