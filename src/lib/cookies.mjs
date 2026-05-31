const COOKIE_OPTIONS = 'HttpOnly; Secure; SameSite=Strict; Path=/';

export function setTokenCookies(headers, accessToken, refreshToken) {
	headers.append(
		'Set-Cookie',
		`access_token=${accessToken}; ${COOKIE_OPTIONS}; Max-Age=3600`
	);
	headers.append(
		'Set-Cookie',
		`refresh_token=${refreshToken}; ${COOKIE_OPTIONS}; Max-Age=7776000`
	);
}

export function clearTokenCookies(headers) {
	headers.append('Set-Cookie', `access_token=; ${COOKIE_OPTIONS}; Max-Age=0`);
	headers.append(
		'Set-Cookie',
		`refresh_token=; ${COOKIE_OPTIONS}; Max-Age=0`
	);
}

export function parseCookies(cookieHeader) {
	if (!cookieHeader) return {};
	const cookies = {};
	for (const pair of cookieHeader.split(';')) {
		const [name, ...rest] = pair.trim().split('=');
		if (name) cookies[name.trim()] = rest.join('=').trim();
	}
	return cookies;
}
