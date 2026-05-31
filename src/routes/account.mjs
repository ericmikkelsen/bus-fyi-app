import { verifyAccessToken } from '../lib/tokens.mjs';
import { parseCookies, clearTokenCookies } from '../lib/cookies.mjs';

function json(data, status = 200, headers = new Headers()) {
	headers.set('Content-Type', 'application/json');
	return new Response(JSON.stringify(data), { status, headers });
}

async function authenticate(request, env) {
	const cookies = parseCookies(request.headers.get('Cookie'));
	const token = cookies.access_token;
	if (!token) return null;
	return verifyAccessToken(token, env.AUTH_SECRET);
}

export async function handleListSessions(request, env) {
	const payload = await authenticate(request, env);
	if (!payload) {
		return json({ error: 'Unauthorized' }, 401);
	}

	const { results } = await env.DB.prepare(
		'SELECT id, created_at, last_used_at, expires_at, revoked FROM sessions WHERE user_id = ? AND revoked = 0 AND expires_at > ? ORDER BY last_used_at DESC'
	)
		.bind(payload.sub, Math.floor(Date.now() / 1000))
		.all();

	return json({
		sessions: results.map((s) => ({
			id: s.id,
			created_at: s.created_at,
			last_used_at: s.last_used_at,
			expires_at: s.expires_at,
		})),
	});
}

export async function handleLogoutEverywhere(request, env) {
	const payload = await authenticate(request, env);
	if (!payload) {
		return json({ error: 'Unauthorized' }, 401);
	}

	await env.DB.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ?')
		.bind(payload.sub)
		.run();

	const headers = new Headers();
	clearTokenCookies(headers);
	return json({ ok: true, message: 'All sessions revoked' }, 200, headers);
}
