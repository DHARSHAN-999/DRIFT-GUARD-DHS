import { Router } from "express";
import { authenticate } from "../middleware/auth.js";
import { asyncHandler } from "../utils/asyncHandler.js";
import { dashboard } from "../controllers/dashboardController.js";
const router=Router(); router.get("/",authenticate,asyncHandler(dashboard)); export default router;
