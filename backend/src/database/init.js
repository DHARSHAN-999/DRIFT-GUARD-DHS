import dotenv from "dotenv";
import mysql from "mysql2/promise";
import bcrypt from "bcryptjs";
dotenv.config();
const required=["DB_HOST","DB_PORT","DB_USER","DB_PASSWORD","DB_NAME"];
for(const k of required) if(!process.env[k]) { console.error(`Missing ${k} in backend/.env`); process.exit(1); }
const dbName=process.env.DB_NAME;
if(!/^[A-Za-z0-9_]{1,64}$/.test(dbName)){console.error("DB_NAME may contain only letters, numbers and underscores (max 64).");process.exit(1);}
let server;
try {
 server=await mysql.createConnection({host:process.env.DB_HOST,port:Number(process.env.DB_PORT||3306),
  user:process.env.DB_USER,password:process.env.DB_PASSWORD,multipleStatements:false});
 await server.query(`CREATE DATABASE IF NOT EXISTS \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
 await server.changeUser({database:dbName});
 const statements=[
 `CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,name VARCHAR(80) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE,password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','analyst') NOT NULL DEFAULT 'analyst',is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
 ) ENGINE=InnoDB`,
 `CREATE TABLE IF NOT EXISTS monitored_domains (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,owner_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(100) NOT NULL,url VARCHAR(255) NOT NULL,is_active BOOLEAN NOT NULL DEFAULT TRUE,
  last_score TINYINT UNSIGNED NULL,last_scanned_at DATETIME NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_owner_url(owner_id,url),KEY idx_domain_owner(owner_id),
  CONSTRAINT fk_domain_owner FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
 ) ENGINE=InnoDB`,
 `CREATE TABLE IF NOT EXISTS scans (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,domain_id BIGINT UNSIGNED NOT NULL,
  score TINYINT UNSIGNED NOT NULL,grade CHAR(1) NOT NULL,tls_available BOOLEAN NOT NULL DEFAULT FALSE,
  tls_authorized BOOLEAN NOT NULL DEFAULT FALSE,tls_protocol VARCHAR(30) NULL,
  certificate_subject VARCHAR(255) NULL,certificate_issuer VARCHAR(255) NULL,
  certificate_valid_to DATETIME NULL,certificate_days_remaining INT NULL,http_status SMALLINT NULL,
  result_json LONGTEXT NOT NULL,scanned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_scan_domain_date(domain_id,scanned_at),
  CONSTRAINT fk_scan_domain FOREIGN KEY(domain_id) REFERENCES monitored_domains(id) ON DELETE CASCADE
 ) ENGINE=InnoDB`,
 `CREATE TABLE IF NOT EXISTS scan_findings (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,scan_id BIGINT UNSIGNED NOT NULL,
  code VARCHAR(100) NOT NULL,title VARCHAR(180) NOT NULL,
  severity ENUM('critical','high','medium','low') NOT NULL,detail TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,KEY idx_finding_scan(scan_id),
  CONSTRAINT fk_finding_scan FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
 ) ENGINE=InnoDB`,
 `CREATE TABLE IF NOT EXISTS alerts (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,owner_id BIGINT UNSIGNED NOT NULL,
  domain_id BIGINT UNSIGNED NOT NULL,finding_code VARCHAR(100) NOT NULL,
  title VARCHAR(180) NOT NULL,severity ENUM('critical','high','medium','low') NOT NULL,
  detail TEXT NOT NULL,status ENUM('open','resolved') NOT NULL DEFAULT 'open',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,resolved_at DATETIME NULL,
  KEY idx_alert_owner_status(owner_id,status),KEY idx_alert_domain(domain_id),
  CONSTRAINT fk_alert_owner FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_alert_domain FOREIGN KEY(domain_id) REFERENCES monitored_domains(id) ON DELETE CASCADE
 ) ENGINE=InnoDB`
 ];
 for(const sql of statements) await server.query(sql);
 console.log(`DriftGuard database '${dbName}' and required tables are ready. Existing records were preserved.`);
 console.log("Next: start the backend and register the first account. The first registered account receives the administrator role.");
} catch(err) {
 console.error("Database initialization failed:",err.code==="ER_ACCESS_DENIED_ERROR"?"Access denied. Verify DB_USER and DB_PASSWORD in backend/.env.":err.code==="ECONNREFUSED"?"Cannot connect. Verify MySQL/MariaDB is running and DB_HOST/DB_PORT are correct.":err.message);
 process.exitCode=1;
} finally { if(server) await server.end(); }
