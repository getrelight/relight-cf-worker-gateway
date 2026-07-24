import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';
import worker from '../src/index';

const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

describe('Gateway worker', () => {
	it('responds to health check', async () => {
		const request = new IncomingRequest('http://example.com/_gateway/health');
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toBe(200);
		const body = await response.json<{ status: string }>();
		expect(body.status).toBe('ok');
	});

	it('redirects to gateway login when no session on app domain', async () => {
		const request = new IncomingRequest('http://app.example.com/some/path');
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toBe(302);
		const location = response.headers.get('Location') ?? '';
		// App domain → redirect to gateway origin /_gateway/login with return param
		expect(location).toContain('/_gateway/login');
		expect(location).toContain('return=');
	});

	it('redirects to Azure from gateway login endpoint', async () => {
		const request = new IncomingRequest(
			'https://gateway.example.com/_gateway/login?return=https://app.example.com/',
		);
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toBe(302);
		const location = response.headers.get('Location') ?? '';
		expect(location).toContain('login.microsoftonline.com');
		expect(location).toContain('oauth2/v2.0/authorize');
		expect(location).toContain('response_type=code');
	});

	it('responds to config invalidation endpoint', async () => {
		const request = new IncomingRequest('http://example.com/_gateway/invalidate-config', {
			method: 'POST',
			headers: { Authorization: `Bearer ${env.PORTAL_API_TOKEN}` },
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toBe(200);
		const body = await response.json<{ status: string }>();
		expect(body.status).toBe('ok');
	});

	it('returns 400 for verify without token', async () => {
		const request = new IncomingRequest('http://app.example.com/_gateway/verify');
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toBe(400);
	});
});
