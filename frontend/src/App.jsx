import {BrowserRouter,Routes,Route,Navigate} from "react-router-dom";
import {AuthProvider,useAuth} from "./context/AuthContext";
import Layout from "./components/Layout";
import Auth from "./pages/Auth";
import Dashboard from "./pages/Dashboard";
import Domains from "./pages/Domains";
import Alerts from "./pages/Alerts";
import "./styles/global.css";
function Guard({children}){const {user}=useAuth();return user?children:<Navigate to="/login" replace/>;}
function AppRoutes(){return <Routes><Route path="/login" element={<Auth/>}/><Route path="/register" element={<Auth mode="register"/>}/><Route path="/" element={<Guard><Layout/></Guard>}><Route index element={<Dashboard/>}/><Route path="domains" element={<Domains/>}/><Route path="alerts" element={<Alerts/>}/></Route><Route path="*" element={<Navigate to="/" replace/>}/></Routes>;}
export default function App(){return <AuthProvider><BrowserRouter><AppRoutes/></BrowserRouter></AuthProvider>;}
