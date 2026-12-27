/**
 * Onleen B2B KYB, EU VAT, SPF/DMARC & SEC Compliance Audit — GitHub Action Runner
 * Zero external npm dependencies. Compatible with Node.js 20 & Node.js 24 GitHub-hosted runners.
 */
import fs from 'node:fs';
import os from 'node:os';

export const RAPID_HOSTS = {
  kyb: {
    host: 'eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator.p.rapidapi.com',
    marketUrl: 'https://rapidapi.com/OnleenTech/api/eu-vat-vies-global-lei-sepa-iban-corporate-kyb-validator',
  },
  domain: {
    host: 'b2b-email-fraud-risk-disposable-blocker-spf-dmarc-audit.p.rapidapi.com',
    marketUrl: 'https://rapidapi.com/OnleenTech/api/b2b-email-fraud-risk-disposable-blocker-spf-dmarc-audit',
  },
  sec: {
    host: 'us-sec-edgar-xbrl-company-financials-ratios-filings.p.rapidapi.com',
    marketUrl: 'https://rapidapi.com/OnleenTech/api/us-sec-edgar-xbrl-company-financials-ratios-filings',
  },
};

function getInput(name, fallback = '') {
  const upper = name.toUpperCase();
  const val =
    process.env[`INPUT_${upper}`] ??
    process.env[`INPUT_${upper.replace(/_/g, '-')}`] ??
    fallback;
  return String(val).trim();
}

function setOutput(name, value) {
  const str = typeof value === 'string' ? value : JSON.stringify(value);
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) {
    const delim = `ghadelim_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    fs.appendFileSync(outPath, `${name}<<${delim}${os.EOL}${str}${os.EOL}${delim}${os.EOL}`, 'utf8');
  }
}

function appendSummary(markdown) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (sumPath) {
    fs.appendFileSync(sumPath, `${markdown}${os.EOL}`, 'utf8');
  }
}

function parseTargets(raw) {
  return String(raw || '')
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

async function callRapidApi({ host, path, apiKey, fetchImpl = fetch }) {
  const url = `https://${host}${path}`;
  const res = await fetchImpl(url, {
    method: 'GET',
    headers: {
      'x-rapidapi-key': apiKey,
      'x-rapidapi-host': host,
      Accept: 'application/json',
    },
  });
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = { rawStatus: res.status };
  }
  if (res.status === 401 || res.status === 403) {
    throw new Error(
      `RapidAPI authentication failed (HTTP ${res.status}) for ${host}. Subscribe (Free 50/mo or Pro 5,000/mo) at https://onleen-tools.pages.dev`
    );
  }
  if (!res.ok) {
    throw new Error(`API call ${url} returned HTTP ${res.status}: ${JSON.stringify(body).slice(0, 220)}`);
  }
  return body;
}

export async function runComplianceAudit({
  apiKey,
  mode = 'domain-security',
  targets = [],
  failBelowScore = 80,
  failOnInvalid = true,
  fetchImpl = fetch,
}) {
  if (!apiKey) {
    throw new Error(
      `Missing rapidapi_key input. Get a free or Pro RapidAPI key at:\n` +
        `  • Domain SPF/DMARC & Email Risk: ${RAPID_HOSTS.domain.marketUrl}\n` +
        `  • EU VAT VIES, LEI & IBAN KYB:   ${RAPID_HOSTS.kyb.marketUrl}\n` +
        `  • US SEC EDGAR XBRL Financials:  ${RAPID_HOSTS.sec.marketUrl}`
    );
  }
  if (!Array.isArray(targets) || targets.length === 0) {
    throw new Error('No targets supplied. Provide at least one domain, VAT, LEI, IBAN, email, or ticker in `targets`.');
  }

  const normalizedMode = mode.toLowerCase().trim();
  const rows = [];
  let failedCount = 0;
  let lowestScore = 100;

  for (const target of targets) {
    if (normalizedMode === 'domain-security') {
      const cleanDomain = target.replace(/^.*@/, '').toLowerCase();
      const d = await callRapidApi({
        host: RAPID_HOSTS.domain.host,
        path: `/deliverability-audit?domain=${encodeURIComponent(cleanDomain)}`,
        apiKey,
        fetchImpl,
      });
      const score = Number(d.securityScore ?? 0);
      if (score < lowestScore) lowestScore = score;
      const ok = failBelowScore <= 0 || score >= failBelowScore;
      if (!ok) failedCount += 1;
      rows.push({
        target: cleanDomain,
        passed: ok,
        grade: d.grade || '?',
        securityScore: score,
        spfPolicy: d.spf?.allPolicy || 'missing',
        spfLookups: d.spf?.dnsLookupMechanismCount ?? null,
        dmarcPolicy: d.dmarc?.policy || 'missing',
        mtaSts: Boolean(d.transportSecurity?.mtaStsEnabled),
      });
    } else if (normalizedMode === 'email-risk') {
      const qParam = target.includes('@') ? `email=${encodeURIComponent(target)}` : `domain=${encodeURIComponent(target)}`;
      const d = await callRapidApi({
        host: RAPID_HOSTS.domain.host,
        path: `/email-risk?${qParam}`,
        apiKey,
        fetchImpl,
      });
      const isBlocked = d.b2bSignupRecommendation === 'block' || d.isDisposable === true;
      const ok = !failOnInvalid || !isBlocked;
      if (!ok) failedCount += 1;
      rows.push({
        target: d.domain || target,
        passed: ok,
        recommendation: d.b2bSignupRecommendation,
        fraudRiskScore: d.fraudRiskScore,
        isDisposable: d.isDisposable,
        mxProvider: d.mxProvider,
      });
    } else if (normalizedMode === 'vat-verify') {
      const d = await callRapidApi({
        host: RAPID_HOSTS.kyb.host,
        path: `/vat/validate?vat=${encodeURIComponent(target)}`,
        apiKey,
        fetchImpl,
      });
      const valid = d.viesLiveValid === true || (d.viesLiveValid === null && d.formatValid === true);
      const ok = !failOnInvalid || valid;
      if (!ok) failedCount += 1;
      rows.push({
        target,
        passed: ok,
        countryCode: d.countryCode,
        viesStatus: d.viesStatus,
        reverseChargeEligible: Boolean(d.reverseChargeEligible),
        companyName: d.companyName || '—',
      });
    } else if (normalizedMode === 'lei-verify') {
      const q = /^[A-Z0-9]{20}$/i.test(target)
        ? `lei=${encodeURIComponent(target)}`
        : `query=${encodeURIComponent(target)}`;
      const d = await callRapidApi({
        host: RAPID_HOSTS.kyb.host,
        path: `/lei/lookup?${q}`,
        apiKey,
        fetchImpl,
      });
      const ent = d.entity || (Array.isArray(d.results) ? d.results[0] : null) || {};
      const active = Boolean(ent.isActiveKyb);
      const ok = !failOnInvalid || active;
      if (!ok) failedCount += 1;
      rows.push({
        target,
        passed: ok,
        lei: ent.lei || d.lei || '—',
        legalName: ent.legalName || '—',
        entityStatus: ent.entityStatus || 'NOT_FOUND',
        jurisdiction: ent.jurisdiction || '—',
      });
    } else if (normalizedMode === 'iban-verify') {
      const d = await callRapidApi({
        host: RAPID_HOSTS.kyb.host,
        path: `/iban/validate?iban=${encodeURIComponent(target)}`,
        apiKey,
        fetchImpl,
      });
      const valid = Boolean(d.isValidIban);
      const ok = !failOnInvalid || valid;
      if (!ok) failedCount += 1;
      rows.push({
        target,
        passed: ok,
        isValidIban: valid,
        countryCode: d.countryCode,
        isSepaCountry: Boolean(d.isSepaCountry),
        formattedIban: d.formattedIban || target,
      });
    } else if (normalizedMode === 'sec-financials') {
      const q = /^\d+$/.test(target) ? `cik=${encodeURIComponent(target)}` : `ticker=${encodeURIComponent(target)}`;
      const d = await callRapidApi({
        host: RAPID_HOSTS.sec.host,
        path: `/company/financials?${q}`,
        apiKey,
        fetchImpl,
      });
      rows.push({
        target,
        passed: true,
        cik: d.cik,
        entityName: d.entityName || target,
        annualRevenueUsd: d.annualMetrics?.revenue?.valueUsd ?? null,
        quarterlyRevenueUsd: d.latestQuarterlyMetrics?.revenue?.valueUsd ?? null,
        annualNetMarginPct: d.computedRatios?.annualNetMarginPct ?? null,
      });
    } else {
      throw new Error(
        `Unsupported mode "${mode}". Choose one of: domain-security, email-risk, vat-verify, lei-verify, iban-verify, sec-financials.`
      );
    }
  }

  const passed = failedCount === 0;
  const markdown = buildMarkdownSummary(normalizedMode, rows, passed);

  return {
    passed,
    checkedCount: rows.length,
    failedCount,
    lowestScore: normalizedMode === 'domain-security' ? lowestScore : null,
    results: rows,
    markdown,
  };
}

function buildMarkdownSummary(mode, rows, passed) {
  const icon = passed ? '✅' : '❌';
  const lines = [
    `### ${icon} Onleen B2B Compliance Audit (\`${mode}\`)`,
    '',
  ];
  if (mode === 'domain-security') {
    lines.push('| Domain | Status | Grade | Score | SPF Policy |DMARC Policy | MTA-STS |');
    lines.push('| :--- | :---: | :---: | :---: | :---: | :---: | :---: |');
    for (const r of rows) {
      lines.push(
        `| \`${r.target}\` | ${r.passed ? 'PASS' : 'FAIL'} | **${r.grade}** | ${r.securityScore}/100 | \`${r.spfPolicy}\` | \`${r.dmarcPolicy}\` | ${r.mtaSts ? 'Yes' : 'No'} |`
      );
    }
  } else {
    lines.push('| Target | Status | Details |');
    lines.push('| :--- | :---: | :--- |');
    for (const r of rows) {
      const { target, passed: ok, ...rest } = r;
      lines.push(`| \`${target}\` | ${ok ? 'PASS' : 'FAIL'} | \`${JSON.stringify(rest)}\` |`);
    }
  }
  lines.push('');
  lines.push(
    `_Powered by [Onleen Tech B2B Compliance & Intelligence APIs](https://onleen-tools.pages.dev)_`
  );
  return lines.join('\n');
}

async function cliEntry() {
  try {
    const apiKey = getInput('rapidapi_key');
    const mode = getInput('mode', 'domain-security');
    const targets = parseTargets(getInput('targets'));
    const failBelowScore = Number(getInput('fail_below_score', '80')) || 0;
    const failOnInvalid = getInput('fail_on_invalid', 'true').toLowerCase() !== 'false';

    const report = await runComplianceAudit({
      apiKey,
      mode,
      targets,
      failBelowScore,
      failOnInvalid,
    });

    setOutput('passed', String(report.passed));
    setOutput('checked_count', String(report.checkedCount));
    setOutput('failed_count', String(report.failedCount));
    setOutput('lowest_score', report.lowestScore !== null ? String(report.lowestScore) : '');
    setOutput('results_json', report.results);
    appendSummary(report.markdown);

    console.log(report.markdown);
    if (!report.passed) {
      console.error(`::error::Compliance threshold failed for ${report.failedCount} of ${report.checkedCount} target(s).`);
      process.exitCode = 1;
    }
  } catch (err) {
    console.error(`::error::${err.message || err}`);
    process.exitCode = 1;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  cliEntry();
}
