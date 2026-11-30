// FIXTURE-RULES: MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN
import express from "express";
import multer from "multer";
import fs from "fs";
import { User } from "./models";

const app = express();

app.post("/api/register", async (req, res) => {
  const user = await User.create({
    email: req.body.email,
    password: await hash(req.body.password),
    role: req.body.role, // EXPECT: MASS_ASSIGNMENT_ROLE
  });
  res.json(user);
});

app.post("/api/signup", async (req, res) => {
  const user = await User.create(req.body); // EXPECT: MASS_ASSIGNMENT_ROLE
  res.json(user);
});

app.post("/api/register-safe", async (req, res) => {
  const user = await User.create({ email: req.body.email, role: "user" });
  res.json(user);
});

app.post("/api/register-checked", async (req, res) => {
  if (!["student", "teacher"].includes(req.body.role)) return res.status(400).end();
  const user = await User.create({ email: req.body.email, role: req.body.role });
  res.json(user);
});

app.get("/api/users", async (req, res) => {
  res.json(await User.find({ role: req.query.role }));
});

app.post("/upload", (req, res) => {
  const f = req.files.avatar;
  f.mv("public/uploads/" + f.name); // EXPECT: UNSAFE_FILE_UPLOAD
  res.send("ok");
});

app.post("/upload-safe", (req, res) => {
  const f = req.files.avatar;
  if (!["image/png", "image/jpeg"].includes(f.mimetype)) return res.status(400).end();
  f.mv("public/uploads/" + crypto.randomUUID() + ".png");
  res.send("ok");
});

app.post("/report", (req, res) => {
  const f = req.files.doc;
  fs.writeFileSync("/srv/data/reports/" + Date.now(), f.data);
  res.send(f.name);
});

const payload = "Y29uc29sZS5sb2coMSk=";
eval(Buffer.from(payload, "base64").toString()); // EXPECT: WEBSHELL_PATTERN

app.put("/profile", async (req, res) => {
  await User.findByIdAndUpdate(req.user.id, { role: req.body.role }); // EXPECT: MASS_ASSIGNMENT_ROLE
});

app.get("/profile/peers", async (req, res) => {
  res.json(await User.find({ where: { role: req.query.role } }));
});

const bakStorage = multer.diskStorage({
  destination: "public/uploads",
  filename: (req, file, cb) => cb(null, file.originalname + ".bak"), // EXPECT: UNSAFE_FILE_UPLOAD
});
