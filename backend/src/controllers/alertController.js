import { pool } from "../config/db.js";
import { AppError } from "../utils/errors.js";
export async function listAlerts(req,res) {
 const status=["open","resolved","all"].includes(req.query.status)?req.query.status:"open";
 const severity=["critical","high","medium","low","all"].includes(req.query.severity)?req.query.severity:"all";
 const clauses=["a.owner_id=?"]; const params=[req.user.id];
 if(status!=="all"){clauses.push("a.status=?");params.push(status);}
 if(severity!=="all"){clauses.push("a.severity=?");params.push(severity);}
 const [rows]=await pool.execute(`SELECT a.id,a.finding_code,a.title,a.severity,a.detail,a.status,a.created_at,d.name AS domain_name,d.url
 FROM alerts a JOIN monitored_domains d ON d.id=a.domain_id WHERE ${clauses.join(" AND ")} ORDER BY a.created_at DESC LIMIT 200`,params);
 res.json({success:true,alerts:rows});
}
export async function resolveAlert(req,res) {
 const [r]=await pool.execute("UPDATE alerts SET status='resolved',resolved_at=NOW() WHERE id=? AND owner_id=?",[req.params.id,req.user.id]);
 if(!r.affectedRows) throw new AppError("Alert not found.",404);
 res.json({success:true,message:"Alert marked as resolved."});
}
