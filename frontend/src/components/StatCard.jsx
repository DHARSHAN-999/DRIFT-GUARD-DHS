import {ArrowUpRight} from "lucide-react";
export default function StatCard({label,value,sub,icon:Icon,tone="blue"}){return <div className="stat-card"><div className="stat-top"><span>{label}</span><span className={`stat-icon ${tone}`}><Icon size={19}/></span></div><div className="stat-value">{value??"—"}</div><div className="stat-sub">{sub}<ArrowUpRight size={13}/></div></div>;}
