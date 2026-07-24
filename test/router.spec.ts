import { describe, it, expect } from 'vitest';
import { matchRoute, matchHostname } from '../src/router';
import type { GatewayConfig } from '../src/types';

const testConfig: GatewayConfig = {
	version: '1',
	updated_at: '2026-04-15T00:00:00Z',
	routes: [
		{
			hostname: 'app1.example.com',
			worker_name: 'app-1',
			worker_url: 'https://app-1.test.workers.dev',
			required_groups: ['Engineering'],
			match_mode: 'any',
			path_prefix: '/',
			enabled: true,
		},
		{
			hostname: 'crm.example.com',
			worker_name: 'crm-app',
			worker_url: 'https://crm-app.test.workers.dev',
			required_groups: ['Sales'],
			match_mode: 'all',
			path_prefix: '/api',
			enabled: true,
		},
		{
			hostname: '*.internal.example.com',
			worker_name: 'internal-portal',
			worker_url: 'https://internal-portal.test.workers.dev',
			required_groups: ['AllEmployees'],
			match_mode: 'all',
			path_prefix: '/',
			enabled: true,
		},
		{
			hostname: 'disabled.example.com',
			worker_name: 'disabled-app',
			worker_url: 'https://disabled-app.test.workers.dev',
			required_groups: [],
			match_mode: 'any',
			path_prefix: '/',
			enabled: false,
		},
	],
	default_action: 'deny',
	access_team_domain: 'https://test.cloudflareaccess.com',
};

describe('matchHostname', () => {
	it('matches exact hostname', () => {
		expect(matchHostname('app1.example.com', 'app1.example.com')).toBe(true);
	});

	it('matches case-insensitively', () => {
		expect(matchHostname('APP1.Example.COM', 'app1.example.com')).toBe(true);
	});

	it('rejects non-matching hostname', () => {
		expect(matchHostname('other.example.com', 'app1.example.com')).toBe(false);
	});

	it('matches wildcard hostname', () => {
		expect(matchHostname('foo.internal.example.com', '*.internal.example.com')).toBe(true);
	});

	it('matches deep subdomain against wildcard', () => {
		expect(matchHostname('deep.sub.internal.example.com', '*.internal.example.com')).toBe(true);
	});

	it('rejects wildcard when no subdomain prefix', () => {
		expect(matchHostname('internal.example.com', '*.internal.example.com')).toBe(false);
	});
});

describe('matchRoute', () => {
	it('returns matching route for exact hostname', () => {
		const route = matchRoute('app1.example.com', '/', testConfig);
		expect(route).not.toBeNull();
		expect(route!.worker_name).toBe('app-1');
	});

	it('returns matching route for wildcard hostname', () => {
		const route = matchRoute('team.internal.example.com', '/dashboard', testConfig);
		expect(route).not.toBeNull();
		expect(route!.worker_name).toBe('internal-portal');
	});

	it('respects path_prefix', () => {
		const routeMatch = matchRoute('crm.example.com', '/api/contacts', testConfig);
		expect(routeMatch).not.toBeNull();
		expect(routeMatch!.worker_name).toBe('crm-app');

		const routeNoMatch = matchRoute('crm.example.com', '/dashboard', testConfig);
		expect(routeNoMatch).toBeNull();
	});

	it('skips disabled routes', () => {
		const route = matchRoute('disabled.example.com', '/', testConfig);
		expect(route).toBeNull();
	});

	it('returns null when no route matches', () => {
		const route = matchRoute('unknown.example.com', '/', testConfig);
		expect(route).toBeNull();
	});
});
