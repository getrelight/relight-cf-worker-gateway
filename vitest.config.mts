import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
	test: {
		poolOptions: {
			workers: {
				wrangler: { configPath: "./wrangler.jsonc" },
				// Fake env so tests don't need a real .dev.vars / Cloudflare account.
				miniflare: {
					bindings: {
						PORTAL_API_URL: "https://portal.example.com/api/gateway/config",
						AZURE_TENANT_ID: "test-tenant-id",
						AZURE_CLIENT_ID: "test-client-id",
						AZURE_CLIENT_SECRET: "test-azure-client-secret",
						GATEWAY_ORIGIN: "https://gateway.example.com",
						GATEWAY_SECRET: "test-gateway-secret",
						SESSION_SECRET: "test-session-secret-for-vitest-only",
						PORTAL_API_TOKEN: "test-portal-api-token",
					},
				},
			},
		},
	},
});
