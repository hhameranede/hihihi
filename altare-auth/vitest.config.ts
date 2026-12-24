import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const migrations = await readD1Migrations("./migrations");

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      remoteBindings: false,
      miniflare: {
        serviceBindings: {
          AUTH_SERVER_TEST: "altare-auth-staging",
          AUTH_SERVER_RESTART_TEST: "altare-auth-restart-probe"
        },
        workers: [
          {
            name: "altare-auth-restart-probe",
            scriptPath: "./src/index.ts",
            modules: true,
            d1Databases: {
              AUTH_DB: "00000000-0000-0000-0000-000000000001"
            },
            kvNamespaces: {
              OAUTH_KV: "OAUTH_KV"
            },
            bindings: {
              OAUTH_ISSUER: "https://auth.test",
              MCP_RESOURCE: "https://altare-mcp-resource-staging.example.workers.dev/mcp",
              RESEND_API_KEY: "test-resend-key",
              RESEND_FROM: "Altare Test <auth@test.invalid>",
              CONSENT_SECRET: "integration-test-consent-secret-at-least-32-chars"
            }
          }
        ],
        d1Databases: {
          AUTH_DB: "00000000-0000-0000-0000-000000000001"
        },
        kvNamespaces: ["OAUTH_KV"],
        bindings: {
          OAUTH_ISSUER: "https://auth.test",
          MCP_RESOURCE: "https://altare-mcp-resource-staging.example.workers.dev/mcp",
          RESEND_API_KEY: "test-resend-key",
          RESEND_FROM: "Altare Test <auth@test.invalid>",
          CONSENT_SECRET: "integration-test-consent-secret-at-least-32-chars",
          TEST_MIGRATIONS: migrations
        }
      }
    })
  ],
  test: {
    include: ["test/**/*.integration.test.ts"],
    testTimeout: 30000,
    hookTimeout: 30000
  }
});
