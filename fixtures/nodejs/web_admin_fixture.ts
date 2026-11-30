// FIXTURE-RULES: ADMIN_ROUTE_NO_ROLE
import express from "express";
import { requireAuth } from "./auth";

const router = express.Router();

router.delete("/admin/users/:id", requireAuth, async (req, res) => { // EXPECT: ADMIN_ROUTE_NO_ROLE
  await User.destroy({ where: { id: req.params.id } });
  res.sendStatus(204);
});

router.get("/admin/stats", requireAuth, async (req, res) => {
  res.json(await stats());
});

export default router;
