import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "lean/**", ".wrangler/**"],
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    linterOptions: {
      noInlineConfig: true,
    },
    languageOptions: {
      parserOptions: {
        projectService: {
          allowDefaultProject: ["eslint.config.mjs", ".dependency-cruiser.cjs"],
        },
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-non-null-assertion": "error",
      "@typescript-eslint/consistent-type-assertions": [
        "error",
        { assertionStyle: "never" },
      ],
      "@typescript-eslint/restrict-template-expressions": [
        "error",
        { allowNumber: true, allowBoolean: true },
      ],
    },
  },
  {
    files: ["src/shared/brand.ts", "src/shared/sealer.ts"],
    rules: {
      "@typescript-eslint/consistent-type-assertions": "off",
    },
  },
  {
    files: ["src/**/*.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["@noble/post-quantum", "@noble/post-quantum/*"],
              message:
                "@noble/post-quantum is forbidden in src/** (test-only oracle; native WebCrypto ML-DSA-65 only).",
            },
            {
              group: ["postmark", "postmark/*", "@multimail/*"],
              message: "Legacy Postmark and @multimail packages are forbidden in MultiMail v2.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/ingress/**/*.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: [
                "../core/*",
                "../../core/*",
                "../transport/*",
                "../../transport/*",
                "*signer*",
                "*secret*",
              ],
              message:
                "Ingress Worker isolation: src/ingress/** must never import src/core/**, src/transport/**, or signing/secret modules.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/core/**/*.ts"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["../mime/*", "../../mime/*", "../ingress/*", "../../ingress/*", "postal-mime"],
              message:
                "Core Worker isolation: src/core/** must never import raw email parsers or src/ingress/**.",
            },
          ],
        },
      ],
    },
  },
);
