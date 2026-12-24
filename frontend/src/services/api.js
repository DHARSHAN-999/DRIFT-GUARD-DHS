import axios from "axios";
const api=axios.create({baseURL:import.meta.env.VITE_API_URL||"http://localhost:5000/api",timeout:30000});
api.interceptors.request.use(config=>{const token=localStorage.getItem("dg_token");if(token)config.headers.Authorization=`Bearer ${token}`;return config;});
api.interceptors.response.use(r=>r,e=>{if(e.response?.status===401){localStorage.removeItem("dg_token");localStorage.removeItem("dg_user");if(!location.pathname.includes("/login")&&!location.pathname.includes("/register"))location.href="/login";}return Promise.reject(e);});
export default api;
