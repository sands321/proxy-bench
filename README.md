# proxy-bench

Zero-dependency residential proxy purity checker, P50/P95/P99 latency benchmarker, WAF block attributor CLI, and stdio MCP server for Claude Code, Cursor, Codex, and Antigravity.

Interactive browser sanitizer & bandwidth calculator: [clydetools.com/tools/proxy-speed-test/](https://clydetools.com/tools/proxy-speed-test/)

![proxy-bench CLI preview — residential proxy purity, P50/P95 latency, and WAF block attribution](./docs/preview.png)

## Why `proxy-bench`?

When a paid "residential" proxy pool hits Cloudflare `403`, `429`, or 3-second timeouts, it is hard to tell whether you bought recycled datacenter IPs or triggered a target TLS/WAF fingerprint. `proxy-bench` answers that in seconds with zero external dependencies:

1. `P50 / P95 / P99 latency & pass rate`: Concurrent real HTTP forward and HTTPS `CONNECT` TLS tunneling benchmarks across your proxy list.
2. `Credential-safe by construction`: Parses `http(s)://user:pass@host:port`, `user:pass@host:port`, `host:port`, and `host:port:user:pass`, storing credentials behind a non-enumerable Symbol so passwords are NEVER printed in terminal tables, `--json`, `--md`, errors, or MCP responses (always masked as `***@host:port`).
3. `Transparent leak & ASN purity classification`: Detects `X-Forwarded-For` / `Via` / `Forwarded` header leaks (`elite` / `anonymous` / `transparent`) and flags cloud/hosting ASNs (AWS, GCP, Azure, Hetzner, OVH, DigitalOcean, Vultr, M247, Datacamp, etc.) vs consumer ISP ASNs with honest confidence tiers.
4. `Dirty IP vs Target WAF block attribution`: Compares proxy responses (`cf-ray`, `cf-mitigated`, Akamai, DataDome, PerimeterX, AWS WAF, `403/429/503`) against a `--direct` baseline to separate `dirty_proxy_ip` from `target_shield_or_fingerprint` or `proxy_auth_failed`.

## Quick Start (Zero API Keys)

```bash
# Audit a proxy list with direct baseline comparison (credentials auto-redacted)
npx proxy-bench-cli proxies.txt --target https://example.com --runs 3

# Audit a single authenticated proxy and export a redacted Markdown report
npx proxy-bench-cli --proxy http://user:pass@proxy.example:8080 --target https://example.com --md

# Direct baseline check only (no proxy)
npx proxy-bench-cli --direct --target https://example.com

# Instant offline datacenter vs residential ASN check
npx proxy-bench-cli --check-asn AS16509

# Compare 6 proxy & unblocker providers offline for 50 GB/mo residential traffic
npx proxy-bench-cli --compare --type residential --gb 50

# Machine-readable JSON output (zero credential leakage)
npx proxy-bench-cli proxies.txt --json
```

Supported `proxies.txt` line formats (blank lines and `#` comments ignored; duplicates skipped automatically):

```text
http://user:pass@gate.example.net:8000
https://user:pass@eu-proxy.example.net:8443
proxy-host.example.net:3128:user:pass
93.184.216.34:8080
```

## MCP Server Setup (Cursor / Claude Code / Codex / Antigravity)

Add `proxy-bench` to your `mcp_config.json`, `.mcp.json`, or `~/.cursor/mcp.json` (zero API keys required):

```json
{
  "mcpServers": {
    "proxy-bench": {
      "command": "npx",
      "args": ["-y", "proxy-bench-cli", "--mcp"]
    }
  }
}
```

Exposed MCP tools:
- `audit_proxies`: Concurrently benchmarks HTTP/HTTPS proxies (auto-redacting all credentials, SSRF-blocking private/loopback/metadata targets) and returns P50/P95/P99 latency, pass rate, leak grade, ASN purity, and block attribution.
- `check_proxy_purity`: Instant offline (+ optional zero-key ARIN RDAP) ASN/IP datacenter vs residential classifier and echoed header leak analyzer.
- `diagnose_block`: Attributes scraping blocks (`dirty_proxy_ip` vs `target_shield_or_fingerprint` vs `proxy_auth_failed`) from proxy and direct snapshots alongside objective 6-provider cost estimates.

## Proxy & Unblocker Provider Comparison

> FTC Affiliate Disclosure: Links explicitly marked `(Partner Link)` below (`ScraperAPI`, `Apify`) are affiliate links that help fund ongoing maintenance of this MIT open-source tool at zero extra cost to you. All other vendor links (`Webshare`, `Bright Data`, `Oxylabs`, `IPRoyal`) point to standard official pages. Purity scoring, latency math, and cost sorting remain strictly objective and independent.

| Provider | Residential `/GB` | ISP `/GB` | Datacenter `/GB` | Web Unlocker `/1K` | Min Monthly | Site / Pricing |
| --- | --- | --- | --- | --- | --- | --- |
| `Webshare` | `$3.50` | `$1.60` | `$0.15` | `—` | `$2.99` | [webshare.io](https://www.webshare.io/) |
| `IPRoyal` | `$3.50` | `$2.40` | `$1.39` | `—` | `$7` | [iproyal.com](https://iproyal.com/residential-proxies/) |
| `Oxylabs` | `$4.00` | `$2.00` | `$1.20` | `$2.80` | `$49` | [oxylabs.io](https://oxylabs.io/products/residential-proxy-pool) |
| `Bright Data` | `$5.04` | `$1.80` | `$0.60` | `$1.50` | `$0` | [brightdata.com](https://brightdata.com/products/residential-proxies) |
| `Apify (Proxy + Actors)` | `$8.00` | `—` | `$1.00` | `$4.50` | `$0` | [apify.com (Partner Link)](https://apify.com?fpr=i58xv4) |
| `ScraperAPI (Managed Unlocker)` | `—` | `—` | `$0.49` | `$4.90` | `$49` | [scraperapi.com (Partner Link)](https://www.scraperapi.com/?fp_ref=cheng-b117c2) |

Published list estimates in USD; verify current volume discounts directly on each provider's website.

## Security & Privacy Guarantees

- `Zero credential leakage`: Usernames, passwords, and `Proxy-Authorization` headers are hidden behind a non-enumerable Symbol and scrubbed from every report and error message.
- `Strict SSRF defenses`: Blocks `file:`, `ftp:`, `socks*`, embedded target credentials, `localhost`, loopback (`127/8`, `::1`), RFC1918 private ranges, CGNAT (`100.64/10`), cloud metadata (`169.254.169.254`, `fe80::/10`), ULA (`fc00::/7`), and IPv4-mapped IPv6 bypasses by default. Local dev proxies require explicit CLI `--allow-private` (never enabled in production MCP mode, and cloud metadata stays permanently blocked).
- `Zero telemetry`: No analytics, no cookies, no outbound reporting.

## Sponsors

Support ongoing ASN database and protocol maintenance: see [SPONSORS.md](./SPONSORS.md).

## License

MIT — Copyright (c) 2026 Clyde Labs.
