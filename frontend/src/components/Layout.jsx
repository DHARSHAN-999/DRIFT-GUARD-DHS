import {NavLink,Outlet,useNavigate} from "react-router-dom";
import {Activity,LayoutDashboard,Globe,ShieldAlert,LogOut,ShieldCheck,UserRound} from "lucide-react";
import {useAuth} from "../context/AuthContext";
export default function Layout(){
 const {user,logout}=useAuth();const navigate=useNavigate();
 const leave=()=>{logout();navigate("/login");};
 const links=[["/","Overview",LayoutDashboard],["/domains","Monitored assets",Globe],["/alerts","Security alerts",ShieldAlert]];
 return <div className="app-shell"><aside className="sidebar"><div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><div><b>DriftGuard</b><small>SECURITY POSTURE</small></div></div><div className="side-label">WORKSPACE</div><nav>{links.map(([to,label,Icon])=><NavLink key={to} to={to} end={to==="/"} className={({isActive})=>isActive?"nav-link active":"nav-link"}><Icon size={18}/>{label}</NavLink>)}</nav><div className="sidebar-bottom"><div className="profile-mini"><div className="avatar">{user?.name?.[0]?.toUpperCase()||"U"}</div><div className="profile-text"><b>{user?.name}</b><small>{user?.role||"analyst"}</small></div><button className="icon-button" title="Sign out" onClick={leave}><LogOut size={17}/></button></div></div></aside><main className="main-area"><header className="topbar"><div><span className="live-dot"></span><span>Monitoring workspace</span></div><div className="top-user"><UserRound size={16}/>{user?.email}</div></header><div className="page-content"><Outlet/></div></main></div>;
}
