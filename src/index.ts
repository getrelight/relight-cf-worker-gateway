import type { GatewayEnv, RouteConfig } from './types';
import { getSession, initiateLogin, handleLogin, handleCallback, handleVerify, handleLogout, checkGroupAccess } from './auth';
import { getGatewayConfig, invalidateConfigCache, isLiveMode } from './config';
import { matchRoute } from './router';

export default {
	async fetch(request: Request, env: GatewayEnv, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);

		// --- Gateway endpoints (no auth required) ---

		if (url.pathname === '/_gateway/health') {
			return Response.json({ status: 'ok', timestamp: Date.now() });
		}

		if (url.pathname === '/_gateway/callback') {
			return handleCallback(request, env);
		}

		if (url.pathname === '/_gateway/login') {
			return handleLogin(request, env);
		}

		if (url.pathname === '/_gateway/verify') {
			return handleVerify(request, env);
		}

		if (url.pathname === '/_gateway/logout') {
			return handleLogout(request, env);
		}

		if (url.pathname === '/_gateway/invalidate-config' && request.method === 'POST') {
			return handleConfigInvalidation(request, env);
		}

		// --- Authenticated app requests ---

		try {
			const session = await getSession(request, env);
			if (!session) {
				return initiateLogin(request, env);
			}

			const config = await getGatewayConfig(env);

			const route = matchRoute(url.hostname, url.pathname, config);
			if (!route) {
				return errorResponse(404, 'No route configured for this hostname');
			}

			if (!checkGroupAccess(session.groups, route.required_groups, route.match_mode)) {
				return errorResponse(403, 'Insufficient group membership');
			}

			return await dispatchToWorker(request, env, route, session.email);
		} catch (err) {
			console.error('Gateway error:', err);
			return errorResponse(502, 'Gateway error');
		}
	},
} satisfies ExportedHandler<GatewayEnv>;

async function dispatchToWorker(request: Request, env: GatewayEnv, route: RouteConfig, userEmail: string): Promise<Response> {
	const targetUrl = route.worker_url;
	if (!targetUrl) {
		return errorResponse(502, `No worker_url configured for route "${route.hostname}"`);
	}

	try {
		const originUrl = new URL(request.url);
		const target = new URL(targetUrl);
		target.pathname = originUrl.pathname;
		target.search = originUrl.search;

		const headers = new Headers(request.headers);
		headers.set('x-gateway-user-email', userEmail);
		headers.set('host', new URL(targetUrl).host);

		if (env.GATEWAY_SECRET) {
			headers.set('x-gateway-secret', env.GATEWAY_SECRET);
		}

		const proxyRequest = new Request(target.toString(), {
			method: request.method,
			headers,
			body: request.body,
			redirect: 'manual',
		});

		return await fetch(proxyRequest);
	} catch (err) {
		console.error(`Proxy to ${route.worker_name} (${targetUrl}) failed:`, err);
		return errorResponse(502, 'Backend worker unavailable');
	}
}

async function handleConfigInvalidation(request: Request, env: GatewayEnv): Promise<Response> {
	if (isLiveMode(env) && env.PORTAL_API_TOKEN) {
		const authHeader = request.headers.get('Authorization');
		const expected = `Bearer ${env.PORTAL_API_TOKEN}`;
		if (!authHeader || authHeader !== expected) {
			return errorResponse(401, 'Invalid or missing Authorization header');
		}
	}

	try {
		await invalidateConfigCache(env);
		return Response.json({ status: 'ok', message: 'Config cache invalidated' });
	} catch (err) {
		console.error('Config invalidation failed:', err);
		return errorResponse(500, 'Failed to invalidate config cache');
	}
}

function errorResponse(status: number, message: string): Response {
	return Response.json({ error: message }, { status, headers: { 'content-type': 'application/json' } });
}
