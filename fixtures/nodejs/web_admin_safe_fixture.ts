// FIXTURE-RULES: ADMIN_ROUTE_NO_ROLE
import express from "express";
import { requireAuth, requireAdmin } from "./auth";

const router = express.Router();

router.delete("/admin/users/:id", requireAuth, requireAdmin, async (req, res) => {
  await User.destroy({ where: { id: req.params.id } });
  res.sendStatus(204);
});

export default router;
