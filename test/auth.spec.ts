import { describe, it, expect } from 'vitest';
import { checkGroupAccess, extractGroups, filterSessionGroups, collectRequiredGroups } from '../src/auth';
import type { RouteConfig } from '../src/types';

describe('checkGroupAccess', () => {
	it('returns true when no groups are required', () => {
		expect(checkGroupAccess([], [], 'any')).toBe(true);
		expect(checkGroupAccess(['Engineering'], [], 'any')).toBe(true);
		expect(checkGroupAccess([], [], 'all')).toBe(true);
	});

	describe('match_mode: any', () => {
		it('passes when user has at least one required group', () => {
			expect(checkGroupAccess(['Engineering', 'Sales'], ['Engineering', 'Admin'], 'any')).toBe(true);
		});

		it('fails when user has none of the required groups', () => {
			expect(checkGroupAccess(['Marketing'], ['Engineering', 'Admin'], 'any')).toBe(false);
		});

		it('matches case-insensitively', () => {
			expect(checkGroupAccess(['engineering'], ['Engineering'], 'any')).toBe(true);
		});
	});

	describe('match_mode: all', () => {
		it('passes when user has all required groups', () => {
			expect(checkGroupAccess(['Engineering', 'Admin', 'Sales'], ['Engineering', 'Admin'], 'all')).toBe(true);
		});

		it('fails when user is missing a required group', () => {
			expect(checkGroupAccess(['Engineering'], ['Engineering', 'Admin'], 'all')).toBe(false);
		});

		it('matches case-insensitively', () => {
			expect(checkGroupAccess(['ENGINEERING', 'admin'], ['Engineering', 'Admin'], 'all')).toBe(true);
		});
	});
});

describe('extractGroups', () => {
	it('merges groups and roles claims', () => {
		expect(
			extractGroups({
				groups: ['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'],
				roles: ['App.Admin'],
			}),
		).toEqual({
			groups: ['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'App.Admin'],
			overage: false,
		});
	});

	it('treats missing groups as empty when there is no overage marker', () => {
		expect(extractGroups({ roles: ['Reader'] })).toEqual({ groups: ['Reader'], overage: false });
		expect(extractGroups({})).toEqual({ groups: [], overage: false });
	});

	it('detects overage via _claim_names.groups', () => {
		expect(
			extractGroups({
				_claim_names: { groups: 'src1' },
				_claim_sources: { src1: { endpoint: 'https://graph.microsoft.com/' } },
			}),
		).toEqual({ groups: [], overage: true });
	});

	it('detects overage via hasgroups', () => {
		expect(extractGroups({ hasgroups: true })).toEqual({ groups: [], overage: true });
		expect(extractGroups({ hasgroups: 'true', roles: ['Reader'] })).toEqual({
			groups: ['Reader'],
			overage: true,
		});
	});

	it('does not treat an empty groups array as overage', () => {
		expect(extractGroups({ groups: [], hasgroups: true })).toEqual({ groups: [], overage: false });
	});
});

describe('filterSessionGroups', () => {
	it('keeps only groups listed in the gateway config', () => {
		expect(
			filterSessionGroups(
				['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'App.Admin'],
				['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'App.Admin'],
			),
		).toEqual(['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'App.Admin']);
	});

	it('matches configured groups case-insensitively', () => {
		expect(filterSessionGroups(['App.Admin', 'Reader'], ['app.admin'])).toEqual(['App.Admin']);
	});

	it('returns an empty list when no groups are configured', () => {
		expect(filterSessionGroups(['Engineering', 'Sales'], [])).toEqual([]);
	});
});

describe('collectRequiredGroups', () => {
	it('deduplicates required groups across routes, case-insensitively', () => {
		const routes: RouteConfig[] = [
			{
				hostname: 'a.example.com',
				worker_name: 'a',
				worker_url: 'https://a.workers.dev',
				required_groups: ['Engineering', 'Admins'],
				match_mode: 'any',
				path_prefix: '/',
				enabled: true,
			},
			{
				hostname: 'b.example.com',
				worker_name: 'b',
				worker_url: 'https://b.workers.dev',
				required_groups: ['engineering', 'Finance'],
				match_mode: 'any',
				path_prefix: '/',
				enabled: true,
			},
		];
		expect(collectRequiredGroups(routes)).toEqual(['Engineering', 'Admins', 'Finance']);
	});
});
