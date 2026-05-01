const express = require("express");
const userModel = require("../models/user.model");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const authRouter = express.Router();

authRouter.post("/register", async (req, res) => {
  const { name, email, password } = req.body;
  const isEmailAlreadyExists = await userModel.findOne({ email });

  if (isEmailAlreadyExists) {
    return res.status(409).json({
      msg: "user email already exists...",
    });
  }

  const hash = crypto.createHash("md5").update(password).digest("hex");

  const user = await userModel.create({
    name,
    email,
    password: hash,
  });

  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);

  res.cookie("jwt_token", token);

  res.status(201).json({
    msg: `${user.name} created suff`,
    user,
  });
});

authRouter.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await userModel.findOne({ email });
  if (!user) {
    return res.status(401).json({
      msg: "invalid email",
    });
  }

  const checkPassword =
    user.password === crypto.createHash("md5").update(password).digest("hex");
  if (!checkPassword) {
    return res.status(401).json({
      msg: "invalid password",
    });
  }

  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);

  res.cookie("jwt_token", token);

  res.status(200).json({
    msg: `${user.name} logged in suff`,
    user,
  });
});

module.exports = authRouter;
