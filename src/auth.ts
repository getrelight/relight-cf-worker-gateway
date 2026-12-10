import { jwtVerify, createRemoteJWKSet, EncryptJWT, jwtDecrypt } from 'jose';
import type { GatewayEnv, SessionData, PkceState, CrossDomainToken, RouteConfig } from './types';
import { getGatewayConfig } from './config';

const SESSION_COOKIE = '_gw_session';
const PKCE_COOKIE = '_gw_pkce';
const SESSION_TTL = 8 * 60 * 60; // 8 hours
const PKCE_TTL = 600; // 10 min for OIDC flow
const XDOMAIN_TOKEN_TTL = 60; // 1 min one-time token

// ---------------------------------------------------------------------------
// OIDC endpoints for Azure Entra ID
// ---------------------------------------------------------------------------

function oidcEndpoints(tenantId: string) {
	const base = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0`;
	return {
		authorize: `${base}/authorize`,
		token: `${base}/token`,
		jwks: `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`,
		issuer: `https://login.microsoftonline.com/${tenantId}/v2.0`,
		logout: `${base}/logout`,
	};
}

// ---------------------------------------------------------------------------
// PKCE helpers
// ---------------------------------------------------------------------------

function base64UrlEncode(bytes: Uint8Array): string {
	let binary = '';
	for (const b of bytes) binary += String.fromCharCode(b);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function generatePkce(): Promise<{ verifier: string; challenge: string }> {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	const verifier = base64UrlEncode(bytes);
	const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
	const challenge = base64UrlEncode(new Uint8Array(hash));
	return { verifier, challenge };
}

function randomNonce(): string {
	return base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

// ---------------------------------------------------------------------------
// Cookie encryption (JWE via jose)
// ---------------------------------------------------------------------------

async function deriveKey(secret: string): Promise<Uint8Array> {
	const raw = new TextEncoder().encode(secret);
	const hash = await crypto.subtle.digest('SHA-256', raw);
	return new Uint8Array(hash);
}

async function encryptPayload(data: Record<string, unknown>, secret: string, ttl: number): Promise<string> {
	const key = await deriveKey(secret);
	return new EncryptJWT(data)
		.setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
		.setIssuedAt()
		.setExpirationTime(`${ttl}s`)
		.encrypt(key);
}

async function decryptPayload<T>(token: string, secret: string): Promise<T | null> {
	try {
		const key = await deriveKey(secret);
		const { payload } = await jwtDecrypt(token, key);
		return payload as unknown as T;
	} catch {
		return null;
	}
}

// ---------------------------------------------------------------------------
// Cookie parsing / formatting
// ---------------------------------------------------------------------------

function parseCookies(header: string): Record<string, string> {
	const cookies: Record<string, string> = {};
	for (const part of header.split(';')) {
		const eq = part.indexOf('=');
		if (eq > 0) {
			cookies[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
		}
	}
	return cookies;
}

function setCookie(name: string, value: string, maxAge: number, path = '/'): string {
	return `${name}=${value}; Path=${path}; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

export async function getSession(request: Request, env: GatewayEnv): Promise<SessionData | null> {
	const cookieHeader = request.headers.get('cookie');
	if (!cookieHeader) return null;

	const cookies = parseCookies(cookieHeader);
	const token = cookies[SESSION_COOKIE];
	if (!token) return null;

	return decryptPayload<SessionData>(token, env.SESSION_SECRET);
}

// ---------------------------------------------------------------------------
// Login: redirect to Azure Entra ID via the gateway origin
// ---------------------------------------------------------------------------

export async function initiateLogin(request: Request, env: GatewayEnv): Promise<Response> {
	const requestUrl = new URL(request.url);
	const gatewayOrigin = env.GATEWAY_ORIGIN;
	const isGatewayDomain = requestUrl.origin === gatewayOrigin;

	// The full URL the user originally requested (scheme + host + path + query)
	const returnUrl = isGatewayDomain
		? requestUrl.pathname + requestUrl.search
		: requestUrl.toString();

	// OIDC callback always lands on the gateway domain
	const redirectUri = `${gatewayOrigin}/_gateway/callback`;

	const { verifier, challenge } = await generatePkce();
	const nonce = randomNonce();

	const pkceState: PkceState = { verifier, returnUrl, nonce };
	const pkceCookie = await encryptPayload(pkceState as unknown as Record<string, unknown>, env.SESSION_SECRET, PKCE_TTL);

	const endpoints = oidcEndpoints(env.AZURE_TENANT_ID);
	const params = new URLSearchParams({
		client_id: env.AZURE_CLIENT_ID,
		response_type: 'code',
		redirect_uri: redirectUri,
		scope: 'openid profile email',
		state: nonce,
		code_challenge: challenge,
		code_challenge_method: 'S256',
		response_mode: 'query',
	});

	// If request is on a different domain, redirect to the gateway domain first
	// so the PKCE cookie is set on the correct (gateway) domain.
	if (!isGatewayDomain) {
		const loginUrl = `${gatewayOrigin}/_gateway/login?return=${encodeURIComponent(returnUrl)}`;
		return new Response(null, { status: 302, headers: { Location: loginUrl } });
	}

	const response = new Response(null, {
		status: 302,
		headers: { Location: `${endpoints.authorize}?${params}` },
	});
	response.headers.append('Set-Cookie', setCookie(PKCE_COOKIE, pkceCookie, PKCE_TTL, '/_gateway'));
	return response;
}

// ---------------------------------------------------------------------------
// /_gateway/login — entry point on gateway domain, sets PKCE cookie then
// redirects to Azure. Called when the original request was on another domain.
// ---------------------------------------------------------------------------

export async function handleLogin(request: Request, env: GatewayEnv): Promise<Response> {
	const url = new URL(request.url);
	const returnUrl = url.searchParams.get('return') || '/';

	const redirectUri = `${env.GATEWAY_ORIGIN}/_gateway/callback`;

	const { verifier, challenge } = await generatePkce();
	const nonce = randomNonce();

	const pkceState: PkceState = { verifier, returnUrl, nonce };
	const pkceCookie = await encryptPayload(pkceState as unknown as Record<string, unknown>, env.SESSION_SECRET, PKCE_TTL);

	const endpoints = oidcEndpoints(env.AZURE_TENANT_ID);
	const params = new URLSearchParams({
		client_id: env.AZURE_CLIENT_ID,
		response_type: 'code',
		redirect_uri: redirectUri,
		scope: 'openid profile email',
		state: nonce,
		code_challenge: challenge,
		code_challenge_method: 'S256',
		response_mode: 'query',
	});

	const response = new Response(null, {
		status: 302,
		headers: { Location: `${endpoints.authorize}?${params}` },
	});
	response.headers.append('Set-Cookie', setCookie(PKCE_COOKIE, pkceCookie, PKCE_TTL, '/_gateway'));
	return response;
}

// ---------------------------------------------------------------------------
// Callback: exchange code → tokens → session. If the original request was
// on a different domain, issue a one-time token and redirect there.
// ---------------------------------------------------------------------------

export async function handleCallback(request: Request, env: GatewayEnv): Promise<Response> {
	const url = new URL(request.url);
	const code = url.searchParams.get('code');
	const state = url.searchParams.get('state');
	const error = url.searchParams.get('error');

	if (error) {
		const desc = url.searchParams.get('error_description') || error;
		return new Response(`Authentication failed: ${desc}`, { status: 401 });
	}

	if (!code || !state) {
		return new Response('Missing code or state parameter', { status: 400 });
	}

	const cookieHeader = request.headers.get('cookie');
	const cookies = cookieHeader ? parseCookies(cookieHeader) : {};
	const pkceToken = cookies[PKCE_COOKIE];
	if (!pkceToken) {
		return new Response('Missing PKCE cookie — restart login', { status: 400 });
	}

	const pkce = await decryptPayload<PkceState>(pkceToken, env.SESSION_SECRET);
	if (!pkce || pkce.nonce !== state) {
		return new Response('Invalid state — possible CSRF', { status: 400 });
	}

	// Exchange authorization code for tokens
	const redirectUri = `${env.GATEWAY_ORIGIN}/_gateway/callback`;
	const endpoints = oidcEndpoints(env.AZURE_TENANT_ID);

	const tokenRes = await fetch(endpoints.token, {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		body: new URLSearchParams({
			client_id: env.AZURE_CLIENT_ID,
			client_secret: env.AZURE_CLIENT_SECRET,
			grant_type: 'authorization_code',
			code,
			redirect_uri: redirectUri,
			code_verifier: pkce.verifier,
		}),
	});

	if (!tokenRes.ok) {
		const text = await tokenRes.text();
		console.error('Token exchange failed:', text);
		return new Response('Token exchange failed', { status: 401 });
	}

	const tokens = (await tokenRes.json()) as { id_token: string };

	// Validate id_token against Azure JWKS
	const jwks = createRemoteJWKSet(new URL(endpoints.jwks));
	let payload: Record<string, unknown>;
	try {
		const result = await jwtVerify(tokens.id_token, jwks, {
			issuer: endpoints.issuer,
			audience: env.AZURE_CLIENT_ID,
		});
		payload = result.payload as unknown as Record<string, unknown>;
	} catch (err) {
		console.error('id_token validation failed:', err);
		return new Response('Invalid id_token', { status: 401 });
	}

	const email = (payload.email || payload.preferred_username || '') as string;
	const extracted = extractGroups(payload);
	const groups = await resolveSessionGroups(extracted.groups, env);
	const name = (payload.name || '') as string;

	const session: SessionData = { email, name, groups };
	if (extracted.overage) session.groups_overage = true;
	const sessionCookie = await encryptPayload(session as unknown as Record<string, unknown>, env.SESSION_SECRET, SESSION_TTL);

	const returnUrl = pkce.returnUrl || '/';

	// Determine if we need cross-domain propagation
	const isExternalReturn = returnUrl.startsWith('http://') || returnUrl.startsWith('https://');

	if (isExternalReturn) {
		// Return URL is on a different domain — issue a one-time token
		const xTokenPayload: Record<string, unknown> = { email, name, groups, returnUrl };
		if (extracted.overage) xTokenPayload.groups_overage = true;
		const xToken = await encryptPayload(xTokenPayload, env.SESSION_SECRET, XDOMAIN_TOKEN_TTL);

		const targetUrl = new URL(returnUrl);
		const verifyUrl = `${targetUrl.origin}/_gateway/verify?token=${encodeURIComponent(xToken)}`;

		// Also set session cookie on gateway domain (for future same-domain hits)
		const response = new Response(null, { status: 302, headers: { Location: verifyUrl } });
		response.headers.append('Set-Cookie', setCookie(SESSION_COOKIE, sessionCookie, SESSION_TTL));
		response.headers.append('Set-Cookie', setCookie(PKCE_COOKIE, '', 0, '/_gateway'));
		return response;
	}

	// Same domain — just set cookie and redirect
	const response = new Response(null, { status: 302, headers: { Location: returnUrl } });
	response.headers.append('Set-Cookie', setCookie(SESSION_COOKIE, sessionCookie, SESSION_TTL));
	response.headers.append('Set-Cookie', setCookie(PKCE_COOKIE, '', 0, '/_gateway'));
	return response;
}

// ---------------------------------------------------------------------------
// /_gateway/verify — receives a one-time encrypted token from the gateway
// domain, sets a session cookie for the current (app) domain, and redirects
// to the original URL.
// ---------------------------------------------------------------------------

export async function handleVerify(request: Request, env: GatewayEnv): Promise<Response> {
	const url = new URL(request.url);
	const tokenParam = url.searchParams.get('token');

	if (!tokenParam) {
		return new Response('Missing token', { status: 400 });
	}

	const data = await decryptPayload<CrossDomainToken>(tokenParam, env.SESSION_SECRET);
	if (!data) {
		return new Response('Invalid or expired token — try logging in again', { status: 401 });
	}

	const session: SessionData = { email: data.email, name: data.name, groups: data.groups };
	if (data.groups_overage) session.groups_overage = true;
	const sessionCookie = await encryptPayload(session as unknown as Record<string, unknown>, env.SESSION_SECRET, SESSION_TTL);

	const returnPath = new URL(data.returnUrl).pathname + new URL(data.returnUrl).search || '/';

	const response = new Response(null, { status: 302, headers: { Location: returnPath } });
	response.headers.append('Set-Cookie', setCookie(SESSION_COOKIE, sessionCookie, SESSION_TTL));
	return response;
}

// ---------------------------------------------------------------------------
// Logout: clear session, redirect to Azure logout
// ---------------------------------------------------------------------------

export async function handleLogout(request: Request, env: GatewayEnv): Promise<Response> {
	const url = new URL(request.url);
	const endpoints = oidcEndpoints(env.AZURE_TENANT_ID);
	const postLogoutUri = env.GATEWAY_ORIGIN || url.origin;
	const logoutUrl = `${endpoints.logout}?post_logout_redirect_uri=${encodeURIComponent(postLogoutUri)}`;

	const response = new Response(null, { status: 302, headers: { Location: logoutUrl } });
	response.headers.append('Set-Cookie', setCookie(SESSION_COOKIE, '', 0));
	return response;
}

// ---------------------------------------------------------------------------
// Group claims
// ---------------------------------------------------------------------------

function stringList(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((item): item is string => typeof item === 'string');
}

export function extractGroups(payload: Record<string, unknown>): { groups: string[]; overage: boolean } {
	const groupsClaim = payload.groups;
	const groups = [...stringList(groupsClaim), ...stringList(payload.roles)];

	const hasGroupsClaim = Array.isArray(groupsClaim);
	const claimNames = payload._claim_names;
	const hasClaimNamesGroups =
		typeof claimNames === 'object' && claimNames !== null && 'groups' in (claimNames as Record<string, unknown>);
	const hasHasgroups = payload.hasgroups === true || payload.hasgroups === 'true';
	const overage = !hasGroupsClaim && (hasHasgroups || hasClaimNamesGroups);

	return { groups, overage };
}

export function collectRequiredGroups(routes: RouteConfig[]): string[] {
	const seen = new Set<string>();
	const required: string[] = [];
	for (const route of routes) {
		for (const group of route.required_groups ?? []) {
			const key = group.toLowerCase();
			if (seen.has(key)) continue;
			seen.add(key);
			required.push(group);
		}
	}
	return required;
}

export function filterSessionGroups(userGroups: string[], configuredGroups: string[]): string[] {
	if (configuredGroups.length === 0) return [];
	const allowed = new Set(configuredGroups.map((group) => group.toLowerCase()));
	return userGroups.filter((group) => allowed.has(group.toLowerCase()));
}

async function resolveSessionGroups(userGroups: string[], env: GatewayEnv): Promise<string[]> {
	try {
		const config = await getGatewayConfig(env);
		return filterSessionGroups(userGroups, collectRequiredGroups(config.routes));
	} catch (err) {
		console.error('Failed to filter session groups from gateway config:', err);
		return userGroups;
	}
}

// ---------------------------------------------------------------------------
// Group access check
// ---------------------------------------------------------------------------

export function checkGroupAccess(userGroups: string[], requiredGroups: string[], matchMode: 'any' | 'all'): boolean {
	if (requiredGroups.length === 0) return true;

	const normalizedUser = new Set(userGroups.map((g) => g.toLowerCase()));

	if (matchMode === 'all') {
		return requiredGroups.every((g) => normalizedUser.has(g.toLowerCase()));
	}
	return requiredGroups.some((g) => normalizedUser.has(g.toLowerCase()));
}
