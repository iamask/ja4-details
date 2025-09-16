interface JA4Signals {
	browser_ratio_1h: number;
	cache_ratio_1h: number;
	h2h3_ratio_1h: number;
	heuristic_ratio_1h: number;
	ips_quantile_1h: number;
	ips_rank_1h: number;
	paths_rank_1h: number;
	reqs_quantile_1h: number;
	reqs_rank_1h: number;
	uas_rank_1h: number;
}

interface LogEntry {
	JA4: string;
	JA4Signals: JA4Signals;
	ClientIP: string;
	BotScore: number;
}

interface Env {
	AI: any;
	LOGS_BUCKET?: R2Bucket;
	ASSETS: Fetcher;
}

type JA4Analysis = {
	ja4: string;
	count: number;
	ips: Set<string>;
	avgBotScore: number;
	signals: JA4Signals;
};

function errorResponse(error: string, message: string, status = 400): Response {
	return new Response(JSON.stringify({ error, message }), { status, headers: { 'Content-Type': 'application/json' } });
}

async function decompressGzip(arrayBuffer: ArrayBuffer): Promise<string> {
	const stream = new ReadableStream({
		start(controller) {
			controller.enqueue(new Uint8Array(arrayBuffer));
			controller.close();
		},
	});
	const decompressedStream = stream.pipeThrough(new DecompressionStream('gzip'));
	const decompressedArrayBuffer = await new Response(decompressedStream).arrayBuffer();
	return new TextDecoder().decode(decompressedArrayBuffer);
}

async function handleAnalysis(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
	console.log('handleAnalysis function called');
	try {
		console.log('Starting analysis request');

		if (!env.AI) {
			console.log('AI binding not configured');
			return errorResponse('AI binding not configured', 'AI binding is not available. Please configure AI binding in wrangler.jsonc', 500);
		}

		if (!env.LOGS_BUCKET) {
			console.log('Logs bucket not configured');
			return errorResponse('Logs bucket not configured', 'LOGS_BUCKET binding is missing. Configure R2 and try again.', 500);
		}

		let targetJA4: string | null = null;
		if (request.method === 'POST') {
			console.log('Processing POST request');
			const body = (await request.json()) as { ja4?: string };
			targetJA4 = body.ja4 || null;
			console.log('Extracted JA4 from request:', targetJA4);
		}

		if (!targetJA4) {
			console.log('No JA4 provided in request');
			return errorResponse('JA4 fingerprint required', 'Please provide a JA4 fingerprint to analyze', 400);
		}

		const now = new Date();

		console.log(`Starting analysis for JA4: ${targetJA4}`);
		const objects = await env.LOGS_BUCKET.list();
		console.log(`Found ${objects.objects?.length || 0} files in R2 bucket`);

		const logs: LogEntry[] = [];
		let filesProcessed = 0;
		const MAX_FILES_TO_PROCESS = 50; // Limit to prevent timeouts

		// Process files to find the target JA4 (limited to prevent timeout)
		for (const obj of objects.objects || []) {
			if (filesProcessed >= MAX_FILES_TO_PROCESS) {
				console.log(`Reached file processing limit of ${MAX_FILES_TO_PROCESS}, stopping`);
				break;
			}

			filesProcessed++;
			if (filesProcessed % 10 === 0) {
				console.log(`Processed ${filesProcessed} files, found ${logs.length} matching logs so far`);
			}

			const logFile = await env.LOGS_BUCKET.get(obj.key);
			if (!logFile) continue;

			try {
				const arrayBuffer = await logFile.arrayBuffer();
				const content = await decompressGzip(arrayBuffer);
				const lines = content.split('\n').filter((line) => line.trim());

				for (const line of lines) {
					try {
						const logEntry: LogEntry = JSON.parse(line);
						if (logEntry.JA4 && logEntry.JA4Signals && logEntry.JA4 === targetJA4) {
							logs.push(logEntry);
						}
					} catch {
						// Skip invalid JSON lines
					}
				}
			} catch {
				// Skip files that can't be decompressed
			}
		}

		console.log(`Finished processing ${filesProcessed} files, found ${logs.length} total matching logs`);

		if (logs.length === 0) {
			return new Response(
				JSON.stringify({
					message: `No logs found for JA4 fingerprint ${targetJA4}`,
					timestamp: now.toISOString(),
					targetJA4,
				}),
				{ headers: { 'Content-Type': 'application/json' } }
			);
		}

		console.log(`Analyzing ${logs.length} log entries`);
		const ja4Analysis = analyzeJA4Fingerprints(logs);

		console.log(`Generating AI prompt for analysis`);
		const aiPrompt = generateAIPrompt(ja4Analysis, targetJA4);

		console.log(`Calling AI model for insights`);
		const aiResponse = await env.AI.run('@cf/meta/llama-3.1-8b-instruct', {
			prompt: aiPrompt,
			max_tokens: 2000,
		});

		console.log(`AI analysis complete, preparing response`);

		const aiInsights = extractAIInsights(aiResponse);

		const response = {
			analysis: {
				totalLogs: logs.length,
				uniqueJA4Fingerprints: ja4Analysis.length,
				targetJA4,
				fingerprints: ja4Analysis.map((item) => ({
					ja4: item.ja4,
					count: item.count,
					uniqueIPs: item.ips.size,
					avgBotScore: item.avgBotScore,
					signals: item.signals,
				})),
				aiInsights,
			},
			timestamp: now.toISOString(),
		};

		return new Response(JSON.stringify(response, null, 2), {
			headers: { 'Content-Type': 'application/json' },
		});
	} catch (error) {
		return errorResponse('Failed to process logs', error instanceof Error ? error.message : 'Unknown error', 500);
	}
}

function extractAIInsights(aiResponse: any): string {
	if (typeof aiResponse === 'string') return aiResponse;
	if (aiResponse?.response) return aiResponse.response;
	if (aiResponse && typeof aiResponse === 'object') return JSON.stringify(aiResponse, null, 2);
	return String(aiResponse);
}

function analyzeJA4Fingerprints(logs: LogEntry[]): JA4Analysis[] {
	const ja4Map = new Map<string, JA4Analysis>();

	for (const log of logs) {
		const ja4 = log.JA4;
		if (!ja4Map.has(ja4)) {
			ja4Map.set(ja4, {
				ja4,
				count: 0,
				ips: new Set(),
				avgBotScore: 0,
				signals: { ...log.JA4Signals },
			});
		}

		const analysis = ja4Map.get(ja4)!;
		analysis.count++;
		analysis.ips.add(log.ClientIP);
		analysis.avgBotScore = (analysis.avgBotScore * (analysis.count - 1) + log.BotScore) / analysis.count;
	}

	return Array.from(ja4Map.values()).sort((a, b) => b.count - a.count);
}

function generateAIPrompt(fingerprints: JA4Analysis[], targetJA4?: string | null): string {
	const prompt = targetJA4
		? `Analyze this specific JA4 fingerprint and provide a detailed security assessment: ${targetJA4}\n\n`
		: `Analyze JA4 fingerprints and provide a detailed security assessment.\n\n`;

	const fingerprintData = fingerprints
		.map(
			(item) =>
				`FINGERPRINT: ${item.ja4}
Statistics: ${item.count} requests, ${item.ips.size} unique IPs, Bot Score: ${item.avgBotScore.toFixed(2)}

JA4 Signals:
- browser_ratio_1h: ${item.signals.browser_ratio_1h}
- cache_ratio_1h: ${item.signals.cache_ratio_1h}
- h2h3_ratio_1h: ${item.signals.h2h3_ratio_1h}
- heuristic_ratio_1h: ${item.signals.heuristic_ratio_1h}
- ips_quantile_1h: ${item.signals.ips_quantile_1h}
- ips_rank_1h: ${item.signals.ips_rank_1h}
- paths_rank_1h: ${item.signals.paths_rank_1h}
- reqs_quantile_1h: ${item.signals.reqs_quantile_1h}
- reqs_rank_1h: ${item.signals.reqs_rank_1h}
- uas_rank_1h: ${item.signals.uas_rank_1h}`
		)
		.join('\n\n');

	const signalDefinitions = `
SIGNAL DEFINITIONS:
These fields represent global observations for a specific JA4 fingerprint over the past hour:

1. h2h3_ratio_1h – HTTP/2 and HTTP/3 Usage Ratio
   High values indicate modern protocols (browsers/CDN), low values suggest older clients/automation.

2. heuristic_ratio_1h – Heuristic-Based Anomaly Detection Ratio
   High values indicate abnormal/automated behavior, low values suggest typical user behavior.

3. reqs_quantile_1h – Request Volume Quantile
   High values represent large traffic volumes (scrapers, popular apps, CDN edges).

4. uas_rank_1h – User-Agent Diversity Rank
   Low values suggest many different user agents (potential evasion), high values indicate consistent clients.

5. browser_ratio_1h – Browser-Originated Traffic Ratio
   High values suggest real browsers, low values suggest non-browser tools or masking.

6. paths_rank_1h – Unique URL Path Rank
   Low values indicate crawling behavior, high values suggest focused API/application access.

7. reqs_rank_1h – Total Request Volume Rank
   Low rank = high volume, useful for identifying high-activity clients or traffic floods.

8. cache_ratio_1h – Cacheable Response Ratio
   High values indicate static content requests, low values suggest dynamic/API content.

9. ips_rank_1h – Unique Source IP Rank
   Low rank indicates wide IP distribution (proxy usage, botnet), high rank suggests localized clients.

10. ips_quantile_1h – IP Distribution Quantile
    High values indicate abnormal IP distribution, useful for detecting coordinated activity.
	
	MORE DETAILS
1. A bot score is a score from 1 to 99 that indicates how likely that request came from a bot.

For example, a score of 1 means Cloudflare is quite certain the request was automated, while a score of 99 means Cloudflare is quite certain the request came from a human.`;

	return `${prompt}${fingerprintData}

${signalDefinitions}

Provide a concise security analysis focusing on:
1. BEHAVIOR CLASSIFICATION (Bot/Browser/Crawler/etc.)
2. ALL JA4 SIGNAL INTERPRETATIONS (explain in detail what the each signals indicate)
3. SECURITY ASSESSMENT (Suspicious/Legitimate/Malicious and why)

Keep the response focused and under 500 words.`;
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		console.log('Worker fetch called, pathname:', new URL(request.url).pathname);
		const url = new URL(request.url);

		if (url.pathname === '/api/analyze') {
			console.log('Routing to handleAnalysis');
			return await handleAnalysis(request, env, ctx);
		}

		// Handle favicon requests
		if (url.pathname === '/favicon.ico') {
			return new Response(null, { status: 404 });
		}

		// Serve static assets if ASSETS binding is available
		if (env.ASSETS) {
			return env.ASSETS.fetch(request);
		}

		// Fallback for missing ASSETS binding
		return new Response('Not found', { status: 404 });
	},
} satisfies ExportedHandler<Env>;
