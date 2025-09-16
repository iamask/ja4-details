# JA4 Fingerprint Analysis

A Cloudflare Worker that analyzes specific JA4 fingerprints from log data stored in R2 bucket and provides AI-powered security insights.

## How it works

### 1. User Input

- User submits a specific JA4 fingerprint via web interface or API
- Example: `t13d141000_cbb2034c60b8_e7c285222651`

### 2. R2 Log Processing

- Worker lists all gzipped log files in the R2 bucket
- Processes up to 50 files sequentially to avoid timeouts
- Each file is:
  - Downloaded from R2
  - Decompressed (gzip)
  - Parsed line by line as JSON log entries

### 3. Filtering & Matching

- Filters log entries that contain:
  - Valid JA4 fingerprint
  - JA4 signals data
  - Exact match with target JA4
- Collects matching entries with metadata (IP, bot score, signals)

### 4. Analysis & AI Insights

- Aggregates statistics (request count, unique IPs, average bot score)
- Extracts JA4 signals for behavioral analysis
- Sends data to Cloudflare AI model for security assessment
- Returns comprehensive analysis with behavior classification

## API Usage

```bash
curl -X POST https://ja4-details.itheask.workers.dev/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"ja4": "your-ja4-fingerprint"}'
```

## Response Format

```json
{
	"analysis": {
		"totalLogs": 334,
		"targetJA4": "t13d141000_cbb2034c60b8_e7c285222651",
		"fingerprints": [
			{
				"ja4": "t13d141000_cbb2034c60b8_e7c285222651",
				"count": 334,
				"uniqueIPs": 39,
				"avgBotScore": 1,
				"signals": {
					/* JA4 behavioral signals */
				}
			}
		],
		"aiInsights": "AI-generated security analysis..."
	}
}
```

## Deployment

```bash
npx wrangler deploy
```

Requires R2 bucket (`LOGS_BUCKET`) and AI binding configured in `wrangler.jsonc`.
