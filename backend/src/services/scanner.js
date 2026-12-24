import tls from "node:tls";
import { validatePublicHost } from "./targetSafety.js";

const HEADER_RULES = [
  ["strict-transport-security", "Strict-Transport-Security", "high", "Enforces HTTPS for future browser requests."],
  ["content-security-policy", "Content-Security-Policy", "high", "Restricts the sources from which content can load."],
  ["x-content-type-options", "X-Content-Type-Options", "medium", "Prevents MIME-type sniffing; expected value is nosniff."],
  ["x-frame-options", "X-Frame-Options", "medium", "Helps prevent clickjacking; CSP frame-ancestors is the modern alternative."],
  ["referrer-policy", "Referrer-Policy", "low", "Controls how much referrer information is shared."],
  ["permissions-policy", "Permissions-Policy", "low", "Restricts access to browser features and APIs."]
];

function inspectTls(hostname, port = 443) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host: hostname, port, servername: hostname, rejectUnauthorized: false,
      timeout: 9000
    });
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate(true);
      const authorized = socket.authorized;
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher()?.name || null;
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
      const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
      const daysRemaining = validTo ? Math.ceil((validTo - Date.now()) / 86400000) : null;
      const san = cert.subjectaltname || "";
      const issues = [];
      if (!authorized) issues.push({ code: "TLS_UNTRUSTED", title: "Certificate trust validation failed", severity: "critical", detail: socket.authorizationError || "Certificate chain could not be verified." });
      if (daysRemaining !== null && daysRemaining < 0) issues.push({ code: "TLS_EXPIRED", title: "TLS certificate has expired", severity: "critical", detail: `Expired ${Math.abs(daysRemaining)} day(s) ago.` });
      else if (daysRemaining !== null && daysRemaining <= 30) issues.push({ code: "TLS_EXPIRING", title: "TLS certificate is nearing expiry", severity: daysRemaining <= 7 ? "high" : "medium", detail: `${daysRemaining} day(s) remaining.` });
      if (protocol && ["TLSv1", "TLSv1.1"].includes(protocol)) issues.push({ code: "TLS_OLD_PROTOCOL", title: "Legacy TLS protocol negotiated", severity: "high", detail: `Negotiated ${protocol}.` });
      resolve({ available: true, authorized, authorizationError: socket.authorizationError || null,
        protocol, cipher, subject: cert.subject?.CN || null, issuer: cert.issuer?.O || cert.issuer?.CN || null,
        validFrom, validTo, daysRemaining, subjectAltName: san, issues });
      socket.end();
    });
    socket.once("error", (err) => resolve({ available: false, error: err.message, issues: [
      { code: "TLS_CONNECTION_FAILED", title: "TLS connection failed", severity: "critical", detail: err.message }
    ]}));
    socket.once("timeout", () => { socket.destroy(new Error("TLS connection timed out.")); });
  });
}

async function fetchHeaders(url) {
  let current = url;
  for (let i = 0; i < 4; i++) {
    current = await validatePublicHost(current.toString());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 9000);
    try {
      const response = await fetch(current, { method: "GET", redirect: "manual", signal: controller.signal,
        headers: { "User-Agent": "DriftGuard-Posture-Scanner/1.0" } });
      if ([301,302,303,307,308].includes(response.status) && response.headers.get("location")) {
        const next = new URL(response.headers.get("location"), current);
        await response.body?.cancel();
        current = next;
        continue;
      }
      const headers = Object.fromEntries(response.headers.entries());
      await response.body?.cancel();
      return { status: response.status, headers, finalUrl: current.toString() };
    } finally { clearTimeout(timer); }
  }
  throw new Error("Too many redirects.");
}

export async function runScan(target) {
  const url = await validatePublicHost(target);
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  const tlsResult = url.protocol === "https:" ? await inspectTls(hostname, 443) :
    { available: false, issues: [{ code: "HTTPS_NOT_ENABLED", title: "HTTPS is not enabled", severity: "critical", detail: "The target URL uses HTTP." }] };
  let httpResult = null, headerIssues = [];
  try {
    httpResult = await fetchHeaders(new URL("/", url));
    for (const [key, label, severity, explanation] of HEADER_RULES) {
      const value = httpResult.headers[key];
      if (!value) headerIssues.push({ code: `HEADER_MISSING_${key.toUpperCase().replaceAll("-","_")}`,
        title: `${label} header is missing`, severity, detail: explanation });
    }
    if (httpResult.headers["x-content-type-options"] &&
        httpResult.headers["x-content-type-options"].toLowerCase() !== "nosniff") {
      headerIssues.push({ code: "HEADER_WEAK_X_CONTENT_TYPE_OPTIONS", title: "X-Content-Type-Options is not nosniff",
        severity: "medium", detail: "Set the header value to nosniff." });
    }
    if (url.protocol === "https:" && !httpResult.headers["strict-transport-security"]) {
      // Already recorded as missing by the rule above.
    }
  } catch (err) {
    headerIssues.push({ code: "HTTP_PROBE_FAILED", title: "HTTP header probe failed", severity: "high", detail: err.message });
  }
  const findings = [...(tlsResult.issues || []), ...headerIssues];
  const score = Math.max(0, 100 - findings.reduce((sum, f) =>
    sum + ({ critical: 25, high: 15, medium: 8, low: 3 }[f.severity] || 0), 0));
  return {
    target: url.origin, scannedAt: new Date(), score,
    grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F",
    tls: { ...tlsResult, validFrom: tlsResult.validFrom?.toISOString() || null, validTo: tlsResult.validTo?.toISOString() || null },
    http: httpResult ? { status: httpResult.status, finalUrl: httpResult.finalUrl,
      headers: Object.fromEntries(HEADER_RULES.map(([key]) => [key, httpResult.headers[key] || null])) } : null,
    findings
  };
}
