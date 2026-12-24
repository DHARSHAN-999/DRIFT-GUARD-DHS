import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import cron from "node-cron";
import { config } from "./src/config/env.js";
import { pool,checkDatabase } from "./src/config/db.js";
import authRoutes from "./src/routes/authRoutes.js";
import domainRoutes from "./src/routes/domainRoutes.js";
import dashboardRoutes from "./src/routes/dashboardRoutes.js";
import alertRoutes from "./src/routes/alertRoutes.js";
import { notFound,errorHandler } from "./src/middleware/errorHandler.js";
import { scanDomain } from "./src/services/scanService.js";

const app=express();
app.use(helmet());
app.use(cors({origin:config.frontendOrigin,credentials:false}));
app.use(express.json({limit:"1mb"}));
app.use("/api/auth",rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false}));
app.get("/api/health",(req,res)=>res.json({success:true,status:"ok",service:"DriftGuard API",timestamp:new Date().toISOString()}));
app.use("/api/auth",authRoutes);
app.use("/api/domains",domainRoutes);
app.use("/api/dashboard",dashboardRoutes);
app.use("/api/alerts",alertRoutes);
app.use(notFound); app.use(errorHandler);

try {
 await checkDatabase();
 app.listen(config.port,()=>console.log(`DriftGuard API listening at http://localhost:${config.port}`));
} catch(err) { console.error("Database connection failed. Check backend/.env and ensure MySQL/MariaDB is running.",err.message); process.exit(1); }

if(config.scheduler) {
 cron.schedule(`*/${config.scanIntervalMinutes} * * * *`,async()=>{
  try {
   const [domains]=await pool.query("SELECT id,owner_id FROM monitored_domains WHERE is_active=1");
   for(const d of domains) {
    try { await scanDomain(d.id,d.owner_id); }
    catch(e) { console.error(`Scheduled scan failed for domain ${d.id}:`,e.message); }
   }
  } catch(e) { console.error("Scheduler error:",e.message); }
 });
 console.log(`Scheduled scans enabled (every ${config.scanIntervalMinutes} minutes).`);
}
process.on("SIGINT",async()=>{await pool.end();process.exit(0);});
process.on("SIGTERM",async()=>{await pool.end();process.exit(0);});
