import {
	handleRegister,
	handleLogin,
	handleRefresh,
	handleLogout,
} from './routes/auth.mjs';
import {
	handleListSessions,
	handleLogoutEverywhere,
} from './routes/account.mjs';
import { handleGetArrivals } from './routes/realtime.mjs';

function methodNotAllowed() {
	return new Response(JSON.stringify({ error: 'Method not allowed' }), {
		status: 405,
		headers: { 'Content-Type': 'application/json' },
	});
}

function notFound() {
	return new Response(JSON.stringify({ error: 'Not found' }), {
		status: 404,
		headers: { 'Content-Type': 'application/json' },
	});
}

export default {
	async fetch(request, env) {
		const url = new URL(request.url);
		const { pathname } = url;
		const method = request.method;

		try {
			// Auth routes
			if (pathname === '/api/auth/register') {
				return method === 'POST'
					? handleRegister(request, env)
					: methodNotAllowed();
			}
			if (pathname === '/api/auth/login') {
				return method === 'POST'
					? handleLogin(request, env)
					: methodNotAllowed();
			}
			if (pathname === '/api/auth/refresh') {
				return method === 'POST'
					? handleRefresh(request, env)
					: methodNotAllowed();
			}
			if (pathname === '/api/auth/logout') {
				return method === 'POST'
					? handleLogout(request, env)
					: methodNotAllowed();
			}

			// Account routes
			if (pathname === '/api/account/sessions') {
				if (method === 'GET') return handleListSessions(request, env);
				if (method === 'DELETE')
					return handleLogoutEverywhere(request, env);
				return methodNotAllowed();
			}

			// Realtime routes — /api/realtime/:agency/:stopId
			if (pathname.startsWith('/api/realtime/')) {
				return method === 'GET'
					? handleGetArrivals(request, env)
					: methodNotAllowed();
			}

			return notFound();
		} catch (err) {
			return new Response(
				JSON.stringify({ error: 'Internal server error' }),
				{
					status: 500,
					headers: { 'Content-Type': 'application/json' },
				}
			);
		}
	},
};
