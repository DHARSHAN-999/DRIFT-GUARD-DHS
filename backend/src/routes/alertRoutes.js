import { Router } from "express";
import { authenticate } from "../middleware/auth.js";
import { asyncHandler } from "../utils/asyncHandler.js";
import { listAlerts,resolveAlert } from "../controllers/alertController.js";
const router=Router(); router.use(authenticate);
router.get("/",asyncHandler(listAlerts)); router.patch("/:id/resolve",asyncHandler(resolveAlert));
export default router;
