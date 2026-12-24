import { pool } from "../config/db.js";
export async function dashboard(req,res) {
  const uid=req.user.id;
  const [[domains]]=await pool.execute("SELECT COUNT(*) AS total, SUM(is_active=1) AS active FROM monitored_domains WHERE owner_id=?",[uid]);
  const [[scans]]=await pool.execute("SELECT COUNT(*) AS total, ROUND(AVG(s.score),1) AS average_score FROM scans s JOIN monitored_domains d ON d.id=s.domain_id WHERE d.owner_id=? AND s.scanned_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)",[uid]);
  const [[alerts]]=await pool.execute("SELECT COUNT(*) AS total, SUM(severity='critical') AS critical, SUM(severity='high') AS high FROM alerts WHERE owner_id=? AND status='open'",[uid]);
  const [recent]=await pool.execute(`SELECT s.id,s.score,s.grade,s.scanned_at,d.name,d.url,d.id AS domain_id
    FROM scans s JOIN monitored_domains d ON d.id=s.domain_id WHERE d.owner_id=?
    ORDER BY s.scanned_at DESC LIMIT 6`,[uid]);
  res.json({success:true,stats:{domains:domains.total||0,activeDomains:domains.active||0,
    scansLast30Days:scans.total||0,averageScore:scans.average_score??0,openAlerts:alerts.total||0,
    criticalAlerts:alerts.critical||0,highAlerts:alerts.high||0},recent});
}
