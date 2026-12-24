import { pool } from "../config/db.js";
import { AppError } from "../utils/errors.js";
import { validatePublicHost } from "../services/targetSafety.js";
import { scanDomain } from "../services/scanService.js";

export async function listDomains(req,res) {
  const page=Math.max(1,Number(req.query.page)||1), limit=Math.min(50,Math.max(1,Number(req.query.limit)||10));
  const search=`%${String(req.query.search||"").slice(0,100)}%`;
  const sort=["created_at","last_scanned_at","last_score","name"].includes(req.query.sort)?req.query.sort:"created_at";
  const direction=req.query.direction==="asc"?"ASC":"DESC";
  const [rows]=await pool.execute(`SELECT id,name,url,is_active,last_score,last_scanned_at,created_at FROM monitored_domains WHERE owner_id=? AND (name LIKE ? OR url LIKE ?) ORDER BY ${sort} ${direction} LIMIT ? OFFSET ?`,
    [req.user.id,search,search,limit,(page-1)*limit]);
  const [[count]]=await pool.execute("SELECT COUNT(*) AS total FROM monitored_domains WHERE owner_id=? AND (name LIKE ? OR url LIKE ?)",[req.user.id,search,search]);
  res.json({success:true,domains:rows,pagination:{page,limit,total:count.total,pages:Math.ceil(count.total/limit)}});
}
export async function createDomain(req,res) {
  const name=String(req.body.name||"").trim();
  if(name.length<2||name.length>100) throw new AppError("Domain name must be 2–100 characters.");
  const url=await validatePublicHost(String(req.body.url||""));
  try {
    const [r]=await pool.execute("INSERT INTO monitored_domains (owner_id,name,url) VALUES (?,?,?)",[req.user.id,name,url.origin]);
    res.status(201).json({success:true,domain:{id:r.insertId,name,url:url.origin,is_active:1}});
  } catch(e) { if(e.code==="ER_DUP_ENTRY") throw new AppError("This URL is already being monitored.",409); throw e; }
}
export async function updateDomain(req,res) {
  const name=String(req.body.name||"").trim();
  if(name.length<2||name.length>100) throw new AppError("Domain name must be 2–100 characters.");
  const [r]=await pool.execute("UPDATE monitored_domains SET name=?,is_active=? WHERE id=? AND owner_id=?",
    [name,req.body.is_active===false?0:1,req.params.id,req.user.id]);
  if(!r.affectedRows) throw new AppError("Domain not found.",404);
  res.json({success:true,message:"Domain updated."});
}
export async function deleteDomain(req,res) {
  const [r]=await pool.execute("DELETE FROM monitored_domains WHERE id=? AND owner_id=?",[req.params.id,req.user.id]);
  if(!r.affectedRows) throw new AppError("Domain not found.",404);
  res.json({success:true,message:"Domain and its scan history were deleted."});
}
export async function scanNow(req,res) {
  const result=await scanDomain(Number(req.params.id),req.user.id);
  res.status(201).json({success:true,scan:result});
}
export async function scanHistory(req,res) {
  const [rows]=await pool.execute(`SELECT s.id,s.score,s.grade,s.tls_available,s.tls_authorized,s.tls_protocol,
    s.certificate_valid_to,s.certificate_days_remaining,s.http_status,s.scanned_at,
    (SELECT COUNT(*) FROM scan_findings f WHERE f.scan_id=s.id) AS finding_count
    FROM scans s JOIN monitored_domains d ON d.id=s.domain_id
    WHERE d.id=? AND d.owner_id=? ORDER BY s.scanned_at DESC LIMIT 30`,[req.params.id,req.user.id]);
  res.json({success:true,scans:rows});
}
export async function scanDetail(req,res) {
  const [rows]=await pool.execute(`SELECT s.* FROM scans s JOIN monitored_domains d ON d.id=s.domain_id
    WHERE s.id=? AND d.owner_id=?`,[req.params.scanId,req.user.id]);
  if(!rows.length) throw new AppError("Scan not found.",404);
  const [findings]=await pool.execute("SELECT code,title,severity,detail FROM scan_findings WHERE scan_id=? ORDER BY FIELD(severity,'critical','high','medium','low')",[req.params.scanId]);
  res.json({success:true,scan:{...rows[0],result:JSON.parse(rows[0].result_json),findings}});
}
