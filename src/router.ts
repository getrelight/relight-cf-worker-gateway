import type { GatewayConfig, RouteConfig } from './types';

export function matchRoute(hostname: string, pathname: string, config: GatewayConfig): RouteConfig | null {
	for (const route of config.routes) {
		if (!route.enabled) continue;
		if (!matchHostname(hostname, route.hostname)) continue;
		if (!pathname.startsWith(route.path_prefix)) continue;
		return route;
	}
	return null;
}

export function matchHostname(actual: string, pattern: string): boolean {
	const a = actual.toLowerCase();
	const p = pattern.toLowerCase();

	if (p === a) return true;

	if (p.startsWith('*.')) {
		const suffix = p.slice(1); // ".domain.com"
		return a.endsWith(suffix) && a.length > suffix.length;
	}

	return false;
}
