export async function handleGetArrivals(request, env) {
	const url = new URL(request.url);
	const parts = url.pathname.split('/').filter(Boolean);
	// /api/realtime/:agency/:stopId
	const agency = parts[2];
	const stopId = parts[3];

	if (!agency || !stopId) {
		return new Response(
			JSON.stringify({ error: 'Missing agency or stopId' }),
			{
				status: 400,
				headers: { 'Content-Type': 'application/json' },
			}
		);
	}

	// Validate agency name to prevent path traversal
	if (!/^[a-z0-9-]+$/.test(agency)) {
		return new Response(
			JSON.stringify({ error: `Invalid agency: ${agency}` }),
			{
				status: 400,
				headers: { 'Content-Type': 'application/json' },
			}
		);
	}

	let adapter;
	try {
		adapter = await import(`../adapters/${agency}.mjs`);
	} catch {
		return new Response(
			JSON.stringify({ error: `Unknown agency: ${agency}` }),
			{
				status: 404,
				headers: { 'Content-Type': 'application/json' },
			}
		);
	}

	const arrivals = await adapter.getArrivals(stopId, env);
	return new Response(JSON.stringify({ arrivals }), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}
