import { describe, it, expect } from 'vitest';
import { checkGroupAccess } from '../src/auth';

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
