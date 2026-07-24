import type { GatewayEnv, GatewayConfig } from './types';

const KV_CONFIG_KEY = 'gateway:config';

export async function getGatewayConfig(env: GatewayEnv): Promise<GatewayConfig> {
	if (!env.PORTAL_API_URL) {
		throw new Error('PORTAL_API_URL is not configured');
	}

	const ttl = parseInt(env.CONFIG_CACHE_TTL ?? '60', 10);

	const cached = await env.CONFIG_CACHE.get(KV_CONFIG_KEY, 'json');
	if (cached) {
		return cached as GatewayConfig;
	}

	const config = await fetchConfigFromPortal(env);
	await env.CONFIG_CACHE.put(KV_CONFIG_KEY, JSON.stringify(config), { expirationTtl: ttl });
	return config;
}

async function fetchConfigFromPortal(env: GatewayEnv): Promise<GatewayConfig> {
	if (!env.PORTAL_API_TOKEN) {
		throw new Error('PORTAL_API_TOKEN is not configured');
	}

	const response = await fetch(env.PORTAL_API_URL, {
		headers: {
			Accept: 'application/json',
			Authorization: `Bearer ${env.PORTAL_API_TOKEN}`,
		},
	});

	if (!response.ok) {
		throw new Error(`Portal API returned ${response.status}: ${await response.text()}`);
	}

	const config = (await response.json()) as GatewayConfig;

	if (!config.version || !Array.isArray(config.routes)) {
		throw new Error('Invalid gateway config format from portal');
	}

	return config;
}

export async function invalidateConfigCache(env: GatewayEnv): Promise<void> {
	await env.CONFIG_CACHE.delete(KV_CONFIG_KEY);
}

export function isLiveMode(env: GatewayEnv): boolean {
	return !!env.PORTAL_API_URL;
}
