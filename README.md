# Onleen B2B KYB, EU VAT, SPF/DMARC & SEC Compliance (GitHub Action + MCP Server)

Real-time **B2B compliance auditing for CI/CD pipelines** and **10-tool Model Context Protocol (MCP) server for AI Agents** (`Claude`, `Cursor`, `VS Code Copilot`, `Windsurf`), powered 100% by official government and statutory registries (`EC VIES`, `GLEIF`, `Cloudflare DoH + IETF RDAP`, `US SEC EDGAR XBRL`, `EU TED v3`, `UK OCDS`, `NSF/NIH SBIR`).

- **Interactive Browser Workbench (Free Trial):** https://onleen-tools.pages.dev
- **Remote Streamable-HTTP MCP Endpoint:** `https://onleen-b2b-mcp.onleen-api-0edcb5.workers.dev/mcp`
- **Official MCP Registry ID:** `io.github.onleentech-wq/b2b-compliance-intelligence`

---

## 1. GitHub Action Usage (CI/CD & Scheduled Security Audits)

Prevent broken email deliverability (`SPF > 10 DNS lookups`, missing `DMARC` enforcement, expired `MTA-STS`) or invalid supplier `EU VAT` / `LEI` / `IBAN` records before changes ship to production.

### Get Your API Key (Free 50/mo or Pro 5,000/mo)
1. **SPF/DMARC Grader & B2B Email Fraud Risk API:** [Subscribe on RapidAPI Hub](https://rapidapi.com/OnleenTech/api/b2b-email-fraud-risk-disposable-blocker-spf-dmarc-audit)
2. **EU VAT VIES, Global LEI & SEPA IBAN KYB API:** [Subscribe on RapidAPI Hub](https://rapidapi.com/OnleenTech/api/eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator)
3. **US SEC EDGAR XBRL Company Financials & Ratios API:** [Subscribe on RapidAPI Hub](https://rapidapi.com/OnleenTech/api/us-sec-edgar-xbrl-company-financials-ratios-filings)

*(Note: A single RapidAPI account key works across every subscribed Onleen Tech API.)*

### Example A: Weekly Domain SPF, DMARC & MTA-STS Security Gate

```yaml
name: Domain Email Security Audit
on:
  schedule:
    - cron: '0 8 * * 1'
  workflow_dispatch:

jobs:
  spf-dmarc-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Audit Corporate Domains (Fail below Grade A / Score 80)
        uses: onleentech-wq/b2b-compliance-kyb-action@v1
        with:
          rapidapi_key: ${{ secrets.RAPIDAPI_KEY }}
          mode: domain-security
          targets: |
            yourcompany.com
            billing.yourcompany.com
          fail_below_score: '80'
```

### Example B: Supplier EU VIES Reverse-Charge VAT & SEPA IBAN Verification

```yaml
      - name: Verify Supplier EU VAT Numbers (Live EC VIES)
        uses: onleentech-wq/b2b-compliance-kyb-action@v1
        with:
          rapidapi_key: ${{ secrets.RAPIDAPI_KEY }}
          mode: vat-verify
          targets: IE6388047V, LU26375245
          fail_on_invalid: 'true'
```

### Supported `mode` Values
| Mode | Description | Backing RapidAPI Product |
| :--- | :--- | :--- |
| `domain-security` | Audits `SPF` (10-lookup RFC 7208 check), `DMARC`, `MX`, `MTA-STS`, `TLS-RPT`, `BIMI` & `CAA` (`0-100` score). | [B2B Email Fraud & SPF/DMARC API](https://rapidapi.com/OnleenTech/api/b2b-email-fraud-risk-disposable-blocker-spf-dmarc-audit) |
| `email-risk` | Flags disposable burner MX servers, free webmail, and newly registered (`<30d`) RDAP domains. | [B2B Email Fraud & SPF/DMARC API](https://rapidapi.com/OnleenTech/api/b2b-email-fraud-risk-disposable-blocker-spf-dmarc-audit) |
| `vat-verify` | Validates EU/UK/CH VAT format + live EC VIES reverse-charge eligibility. | [EU VAT VIES, LEI & IBAN KYB API](https://rapidapi.com/OnleenTech/api/eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator) |
| `lei-verify` | Verifies 20-char ISO 17442 Corporate LEIs or searches entities via GLEIF. | [EU VAT VIES, LEI & IBAN KYB API](https://rapidapi.com/OnleenTech/api/eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator) |
| `iban-verify` | Validates 80+ country ISO 13616 Mod-97 IBAN checksums and SEPA zone eligibility. | [EU VAT VIES, LEI & IBAN KYB API](https://rapidapi.com/OnleenTech/api/eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator) |
| `sec-financials` | Pulls standardized US-GAAP 10-K annual & 10-Q single-quarter USD revenue and margins. | [US SEC EDGAR XBRL Financials API](https://rapidapi.com/OnleenTech/api/us-sec-edgar-xbrl-company-financials-ratios-filings) |

---

## 2. Model Context Protocol (MCP) Server for AI Agents (`Claude`, `Cursor`, `VS Code`)

Connect instantly via **Streamable HTTP** (zero local installation required; includes 2 free unauthenticated preview checks/hour, or pass `X-RapidAPI-Key` and `X-Apify-Token` for full production quotas):

```json
{
  "mcpServers": {
    "onleen-b2b-intelligence": {
      "type": "streamable-http",
      "url": "https://onleen-b2b-mcp.onleen-api-0edcb5.workers.dev/mcp",
      "headers": {
        "X-RapidAPI-Key": "YOUR_RAPIDAPI_KEY",
        "X-Apify-Token": "YOUR_OPTIONAL_APIFY_TOKEN"
      }
    }
  }
}
```

### All 10 Exposed MCP Tools
1. `validate_eu_vat_vies` — Live European Commission VIES VAT validation & reverse-charge check
2. `lookup_corporate_lei_gleif` — Live GLEIF ISO 17442 Corporate LEI verification & entity search
3. `validate_sepa_iban` — Deterministic 80+ country ISO 13616 IBAN & SEPA check
4. `assess_b2b_email_fraud_risk` — B2B signup disposable MX, burner domain & RDAP age risk score
5. `audit_domain_spf_dmarc_security` — Full A+..F domain email security grader (`SPF`, `DMARC`, `MTA-STS`, `BIMI`, `CAA`)
6. `get_us_sec_company_financials` — Standardized US SEC 10-K annual & 10-Q single-quarter USD financials & margins
7. `list_us_sec_edgar_filings` — Direct US SEC EDGAR 10-K, 10-Q, 8-K & Form D archive URLs
8. `search_eu_uk_government_tenders` — [EU & UK Gov Tenders + Contract Awards Dataset on Apify Store](https://apify.com/onleen/gov-tenders-contract-awards)
9. `search_startup_funding_form_d_sbir` — [Startup Funding Rounds, SEC Form D & SBIR Grants Dataset on Apify Store](https://apify.com/onleen/startup-funding-vc-grants)
10. `search_remote_tech_hiring_signals` — [Remote Tech Jobs & Tech-Stack Hiring Signals Dataset on Apify Store](https://apify.com/onleen/remote-jobs-hiring-signals)

---

## License & Compliance
MIT License © 2026 Onleen Tech. 100% officially licensed public registries and open standards. Zero HTML anti-bot scraping, zero personal PII stored.
