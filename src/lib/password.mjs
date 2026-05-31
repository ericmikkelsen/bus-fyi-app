const ITERATIONS = 100_000;
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;

function toHex(buffer) {
	return [...new Uint8Array(buffer)]
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

function fromHex(hex) {
	const bytes = new Uint8Array(hex.length / 2);
	for (let i = 0; i < hex.length; i += 2) {
		bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
	}
	return bytes;
}

async function deriveKey(password, salt) {
	const keyMaterial = await crypto.subtle.importKey(
		'raw',
		new TextEncoder().encode(password),
		'PBKDF2',
		false,
		['deriveBits']
	);
	const bits = await crypto.subtle.deriveBits(
		{ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
		keyMaterial,
		KEY_LENGTH * 8
	);
	return new Uint8Array(bits);
}

export async function hashPassword(password) {
	const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
	const derived = await deriveKey(password, salt);
	return `${toHex(salt)}:${toHex(derived)}`;
}

export async function verifyPassword(password, storedHash) {
	const [saltHex, hashHex] = storedHash.split(':');
	const salt = fromHex(saltHex);
	const derived = await deriveKey(password, salt);
	const expected = fromHex(hashHex);
	if (derived.length !== expected.length) return false;
	let diff = 0;
	for (let i = 0; i < derived.length; i++) {
		diff |= derived[i] ^ expected[i];
	}
	return diff === 0;
}
