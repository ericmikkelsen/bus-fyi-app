import { hashPassword, verifyPassword } from '../lib/password.mjs';
import {
	createAccessToken,
	generateRefreshToken,
	hashRefreshToken,
	getRefreshTokenExpiry,
	generateSessionId,
} from '../lib/tokens.mjs';
import {
	setTokenCookies,
	clearTokenCookies,
	parseCookies,
} from '../lib/cookies.mjs';

const RATE_LIMIT_MAX = 5;
const RATE_LIMIT_WINDOW = 60; // seconds

async function checkRateLimit(ip, env) {
	const key = `rate:${ip}`;
	const current = await env.RATE_LIMIT.get(key);
	const count = current ? parseInt(current, 10) : 0;
	if (count >= RATE_LIMIT_MAX) return false;
	await env.RATE_LIMIT.put(key, String(count + 1), {
		expirationTtl: RATE_LIMIT_WINDOW,
	});
	return true;
}

function json(data, status = 200, headers = new Headers()) {
	headers.set('Content-Type', 'application/json');
	return new Response(JSON.stringify(data), { status, headers });
}

async function createSession(userId, env) {
	const sessionId = generateSessionId();
	const refreshToken = generateRefreshToken();
	const refreshHash = await hashRefreshToken(refreshToken);
	const now = Math.floor(Date.now() / 1000);
	const expiresAt = getRefreshTokenExpiry();

	await env.DB.prepare(
		'INSERT INTO sessions (id, user_id, refresh_token_hash, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)'
	)
		.bind(sessionId, userId, refreshHash, now, now, expiresAt)
		.run();

	const accessToken = await createAccessToken(userId, env.AUTH_SECRET);
	return { accessToken, refreshToken };
}

export async function handleRegister(request, env) {
	const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
	if (!(await checkRateLimit(ip, env))) {
		return json({ error: 'Too many requests' }, 429);
	}

	let body;
	try {
		body = await request.json();
	} catch {
		return json({ error: 'Invalid JSON' }, 400);
	}

	const { email, password } = body;
	if (!email || !password) {
		return json({ error: 'Email and password are required' }, 400);
	}
	if (typeof email !== 'string' || typeof password !== 'string') {
		return json({ error: 'Email and password must be strings' }, 400);
	}
	if (password.length < 8) {
		return json({ error: 'Password must be at least 8 characters' }, 400);
	}

	const existing = await env.DB.prepare(
		'SELECT id FROM users WHERE email = ?'
	)
		.bind(email.toLowerCase())
		.first();
	if (existing) {
		return json({ error: 'Email already registered' }, 409);
	}

	const passwordHash = await hashPassword(password);
	const result = await env.DB.prepare(
		'INSERT INTO users (email, password_hash) VALUES (?, ?)'
	)
		.bind(email.toLowerCase(), passwordHash)
		.run();

	const userId = result.meta.last_row_id;
	const { accessToken, refreshToken } = await createSession(userId, env);

	const headers = new Headers();
	setTokenCookies(headers, accessToken, refreshToken);
	return json({ ok: true, userId }, 201, headers);
}

export async function handleLogin(request, env) {
	const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
	if (!(await checkRateLimit(ip, env))) {
		return json({ error: 'Too many requests' }, 429);
	}

	let body;
	try {
		body = await request.json();
	} catch {
		return json({ error: 'Invalid JSON' }, 400);
	}

	const { email, password } = body;
	if (!email || !password) {
		return json({ error: 'Email and password are required' }, 400);
	}

	const user = await env.DB.prepare(
		'SELECT id, password_hash FROM users WHERE email = ?'
	)
		.bind(email.toLowerCase())
		.first();
	if (!user) {
		return json({ error: 'Invalid email or password' }, 401);
	}

	const valid = await verifyPassword(password, user.password_hash);
	if (!valid) {
		return json({ error: 'Invalid email or password' }, 401);
	}

	const { accessToken, refreshToken } = await createSession(user.id, env);

	const headers = new Headers();
	setTokenCookies(headers, accessToken, refreshToken);
	return json({ ok: true, userId: user.id }, 200, headers);
}

export async function handleRefresh(request, env) {
	const cookies = parseCookies(request.headers.get('Cookie'));
	const token = cookies.refresh_token;
	if (!token) {
		return json({ error: 'No refresh token' }, 401);
	}

	const tokenHash = await hashRefreshToken(token);
	const session = await env.DB.prepare(
		'SELECT id, user_id, revoked FROM sessions WHERE refresh_token_hash = ? AND expires_at > ?'
	)
		.bind(tokenHash, Math.floor(Date.now() / 1000))
		.first();

	if (!session) {
		return json({ error: 'Invalid or expired refresh token' }, 401);
	}

	// Replay detection: if session is revoked, revoke ALL user sessions
	if (session.revoked) {
		await env.DB.prepare(
			'UPDATE sessions SET revoked = 1 WHERE user_id = ?'
		)
			.bind(session.user_id)
			.run();
		const headers = new Headers();
		clearTokenCookies(headers);
		return json(
			{ error: 'Token replay detected, all sessions revoked' },
			401,
			headers
		);
	}

	// Revoke current session (rotation: old token can no longer be used)
	await env.DB.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?')
		.bind(session.id)
		.run();

	// Issue new session with new refresh token
	const { accessToken, refreshToken } = await createSession(
		session.user_id,
		env
	);

	const headers = new Headers();
	setTokenCookies(headers, accessToken, refreshToken);
	return json({ ok: true }, 200, headers);
}

export async function handleLogout(request, env) {
	const cookies = parseCookies(request.headers.get('Cookie'));
	const token = cookies.refresh_token;
	if (token) {
		const tokenHash = await hashRefreshToken(token);
		await env.DB.prepare(
			'UPDATE sessions SET revoked = 1 WHERE refresh_token_hash = ?'
		)
			.bind(tokenHash)
			.run();
	}

	const headers = new Headers();
	clearTokenCookies(headers);
	return json({ ok: true }, 200, headers);
}
