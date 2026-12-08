# 2026 Digital Agency Web Security & AI Readiness Benchmark

Anonymized primary dataset and reproducible RFC 7208 recursive SPF checker published by **Momentum AI**.

- **Interactive Benchmark Hub:** https://agents.needmomentum.com/ai-managed-agents/tools/agency-security-benchmark/
- **Free Passive Site-Gap Scanner:** https://agents.needmomentum.com/ai-managed-agents/tools/site-gap-check/
- **Proof Ledger:** https://agents.needmomentum.com/ai-managed-agents/proof/

## Headline Findings (December 8, 2026)

Passive public UDP DNS (`1.1.1.1` / `8.8.8.8`) and read-only HTTPS GET checks across **3,793 discovered digital and ecommerce agencies (3,429 live HTTP 200 to 399)**:

| Technical Control / Gap | Failing Live Sites | Share of 3,429 Live Sites |
| :--- | ---: | ---: |
| Zero DMARC enforcement (missing or `p=none`) | 2,408 (`692` missing, `1,716` `p=none`) | **70.2%** |
| Missing `/.well-known/security.txt` | 3,169 | **92.4%** |
| Missing `/llms.txt` machine-readable index | 2,017 | **58.8%** |
| Missing 4 or more of 5 baseline browser security headers | 1,817 | **53.0%** |
| Zero JSON-LD structured data on homepage | 950 | **27.7%** |
| Missing or permissive root SPF record | 899 | **26.2%** |
| Actively pitching AI services with 2+ live gaps | 601 | **17.5%** |

### Deep Headless Chromium CDP Sample (8 Live Agencies, Dec 8, 2026)

| Signal Observed (100% Passive Read-Only Load) | Observed in 8-Site Sample |
| :--- | ---: |
| Meta Pixel fired before user consent (`706ms` post-load) | 1 / 8 |
| 11 to 13 external scripts across 8 to 10 domains with 0 SRI hashes | 3 / 8 |
| Public WordPress `/wp-json/wp/v2/users` login slug exposure | 4 / 8 |
| Publicly downloadable production `.js.map` source map | 1 / 8 |
| Agencies whose public portfolio links showed exposed client sites (`6 of 7` client sites) | 4 / 8 |

## Reproducible Recursive SPF 10-Lookup Checker

Under RFC 7208 Section 4.6.4, an SPF record may trigger at most **10 recursive DNS lookups** across nested `include`, `a`, `mx`, `ptr`, `exists`, and `redirect` mechanisms. Many surface scanners report "SPF PASS" on broken 12+ lookup chains that silently evaluate to `PermError`.

```bash
python3 tools/check_spf_lookups.py example.com
```

## Privacy & Methodology

- Strictly passive public DNS resolution and standard read-only HTTPS GET inspection.
- Zero credentials, zero port scanning, zero intrusive probing, zero form submissions.
- Zero individual agency names, client names, or personal contact data are published in this repository.

## License

- Dataset files under `data/`: **Creative Commons Attribution 4.0 International (CC BY 4.0)**.
- Source scripts under `tools/`: **MIT License**.
