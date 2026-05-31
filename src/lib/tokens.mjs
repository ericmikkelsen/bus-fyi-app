const ACCESS_TOKEN_TTL = 60 * 60; // 1 hour in seconds
const REFRESH_TOKEN_TTL = 90 * 24 * 60 * 60; // 90 days in seconds

function toBase64Url(buffer) {
	const bytes = new Uint8Array(buffer);
	let binary = '';
	for (const b of bytes) binary += String.fromCharCode(b);
	return btoa(binary)
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');
}

function fromBase64Url(str) {
	const padded = str.replace(/-/g, '+').replace(/_/g, '/');
	const binary = atob(padded);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

async function getHmacKey(secret) {
	return crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(secret),
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign', 'verify']
	);
}

export async function createAccessToken(userId, secret) {
	const now = Math.floor(Date.now() / 1000);
	const payload = JSON.stringify({
		sub: userId,
		iat: now,
		exp: now + ACCESS_TOKEN_TTL,
	});
	const payloadB64 = toBase64Url(new TextEncoder().encode(payload));
	const key = await getHmacKey(secret);
	const signature = await crypto.subtle.sign(
		'HMAC',
		key,
		new TextEncoder().encode(payloadB64)
	);
	return `${payloadB64}.${toBase64Url(signature)}`;
}

export async function verifyAccessToken(token, secret) {
	const parts = token.split('.');
	if (parts.length !== 2) return null;
	const [payloadB64, sigB64] = parts;
	const key = await getHmacKey(secret);
	const valid = await crypto.subtle.verify(
		'HMAC',
		key,
		fromBase64Url(sigB64),
		new TextEncoder().encode(payloadB64)
	);
	if (!valid) return null;
	const payload = JSON.parse(
		new TextDecoder().decode(fromBase64Url(payloadB64))
	);
	if (payload.exp < Math.floor(Date.now() / 1000)) return null;
	return payload;
}

export function generateRefreshToken() {
	const bytes = crypto.getRandomValues(new Uint8Array(32));
	return toBase64Url(bytes);
}

export async function hashRefreshToken(token) {
	const hash = await crypto.subtle.digest(
		'SHA-256',
		new TextEncoder().encode(token)
	);
	return toBase64Url(hash);
}

export function getRefreshTokenExpiry() {
	return Math.floor(Date.now() / 1000) + REFRESH_TOKEN_TTL;
}

export function generateSessionId() {
	return toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
}
