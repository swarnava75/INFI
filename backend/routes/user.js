const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { userAuth } = require("../middleware/auth");
const dotenv = require("dotenv");

dotenv.config();
const router = express.Router();

// REGISTER
router.post("/register", async (req, res) => {
  const { name, email, password, college } = req.body;
  if (!name || !email || !password || !college)
    return res.status(400).json({ message: "All fields required" });

  try {
    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ message: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ name, email, password: hashed, college });
    await user.save();
    res.json({ message: "Registered successfully, pending admin approval" });
  } catch (err) {
    res.status(500).json({ message: "Server error", error: err });
  }
});

// LOGIN
router.post("/login", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: "All fields required" });

  try {
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid email or password" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ message: "Invalid email or password" });

    if (user.status !== "approved")
      return res.status(403).json({ message: "Your account is pending approval" });

    const token = jwt.sign({ id: user._id, role: "CA" }, process.env.JWT_SECRET, { expiresIn: "1d" });
    res.json({ token, user });
  } catch (err) {
    res.status(500).json({ message: "Server error", error: err });
  }
});

// USER PROFILE (Protected)
router.get("/profile", userAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: "Server error", error: err });
  }
});

module.exports = router;