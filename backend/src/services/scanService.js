import { pool } from "../config/db.js";
import { runScan } from "./scanner.js";

export async function scanDomain(domainId, userId) {
  const [rows] = await pool.execute(
    "SELECT id, url, owner_id FROM monitored_domains WHERE id=? AND owner_id=? AND is_active=1",
    [domainId, userId]);
  if (!rows.length) { const e = new Error("Domain not found or inactive."); e.statusCode = 404; throw e; }
  const domain = rows[0];
  const result = await runScan(domain.url);
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [scan] = await conn.execute(
      `INSERT INTO scans (domain_id, score, grade, tls_available, tls_authorized, tls_protocol,
       certificate_subject, certificate_issuer, certificate_valid_to, certificate_days_remaining,
       http_status, result_json, scanned_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [domain.id, result.score, result.grade, result.tls.available, result.tls.authorized ?? false,
       result.tls.protocol, result.tls.subject, result.tls.issuer, result.tls.validTo ? new Date(result.tls.validTo) : null,
       result.tls.daysRemaining, result.http?.status || null, JSON.stringify(result), result.scannedAt]);
    for (const f of result.findings) {
      await conn.execute(
        "INSERT INTO scan_findings (scan_id, code, title, severity, detail) VALUES (?,?,?,?,?)",
        [scan.insertId, f.code, f.title, f.severity, f.detail]);
      if (["critical","high"].includes(f.severity)) {
        const [existing] = await conn.execute(
          "SELECT id FROM alerts WHERE domain_id=? AND finding_code=? AND status='open' LIMIT 1",
          [domain.id, f.code]);
        if (!existing.length) await conn.execute(
          "INSERT INTO alerts (owner_id, domain_id, finding_code, title, severity, detail) VALUES (?,?,?,?,?,?)",
          [userId, domain.id, f.code, f.title, f.severity, f.detail]);
      }
    }
    await conn.execute("UPDATE monitored_domains SET last_scanned_at=NOW(), last_score=? WHERE id=?",
      [result.score, domain.id]);
    await conn.commit();
    return { id: scan.insertId, ...result };
  } catch (err) { await conn.rollback(); throw err; }
  finally { conn.release(); }
}
