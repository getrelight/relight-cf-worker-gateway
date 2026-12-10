export interface RouteConfig {
	hostname: string;
	worker_name: string;
	worker_url: string;
	required_groups: string[];
	match_mode: 'any' | 'all';
	path_prefix: string;
	enabled: boolean;
	labels?: Record<string, string>;
}

export interface GatewayConfig {
	version: string;
	updated_at: string;
	routes: RouteConfig[];
	default_action: 'deny' | 'redirect';
	access_team_domain?: string;
}

export interface SessionData {
	email: string;
	name: string;
	groups: string[];
	groups_overage?: boolean;
}

export interface PkceState {
	verifier: string;
	returnUrl: string;
	nonce: string;
}

export interface CrossDomainToken {
	email: string;
	name: string;
	groups: string[];
	groups_overage?: boolean;
	returnUrl: string;
}

/** Worker env (vars + secrets from wrangler.jsonc / .dev.vars). */
export type GatewayEnv = Env;
