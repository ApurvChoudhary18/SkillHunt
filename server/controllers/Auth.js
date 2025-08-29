const bcrypt = require("bcrypt");
const User = require("../models/User");
const OTP = require("../models/OTP");
const jwt = require("jsonwebtoken");
const otpGenerator = require("otp-generator");
const mailSender = require("../utils/mailSender");
const { passwordUpdated } = require("../mail/templates/passwordUpdate");
const Profile = require("../models/Profile");
require("dotenv").config();

/* ================== SIGNUP ================== */
exports.signup = async (req, res) => {
  try {
    let {
      firstName,
      lastName,
      email,
      password,
      confirmPassword,
      accountType,
      contactNumber,
      otp,
    } = req.body;

    if (!firstName || !lastName || !email || !password || !confirmPassword || !otp) {
      return res.status(403).json({ success: false, message: "All Fields are required" });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({
        success: false,
        message: "Password and Confirm Password do not match. Please try again.",
      });
    }

    email = String(email).trim().toLowerCase();

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: "User already exists. Please sign in to continue.",
      });
    }

    const otpDoc = await OTP.findOne({ email, otp: String(otp) }).sort({ createdAt: -1 });
    if (!otpDoc) {
      return res.status(400).json({ success: false, message: "The OTP is not valid" });
    }

    const ageMs = Date.now() - new Date(otpDoc.createdAt).getTime();
    if (ageMs > 5 * 60 * 1000) {
      return res.status(400).json({ success: false, message: "OTP expired. Please request a new one." });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const approved = accountType === "Instructor" ? false : true;

    const profileDetails = await Profile.create({
      gender: null,
      dateOfBirth: null,
      about: null,
      contactNumber: contactNumber || null,
    });

    const user = await User.create({
      firstName,
      lastName,
      email,
      contactNumber,
      password: hashedPassword,
      accountType,
      approved,
      additionalDetails: profileDetails._id,
      image: "",
    });

    await OTP.deleteMany({ email });

    return res.status(200).json({
      success: true,
      user,
      message: "User registered successfully",
    });
  } catch (error) {
    console.error("Signup error:", error);
    return res.status(500).json({
      success: false,
      message: "User cannot be registered. Please try again.",
    });
  }
};

/* ================== SEND OTP ================== */
exports.sendotp = async (req, res) => {
  try {
    let { email } = req.body;
    if (!email) {
      return res.status(400).json({ success: false, message: "Email is required" });
    }
    email = String(email).trim().toLowerCase();

    const checkUserPresent = await User.findOne({ email });
    if (checkUserPresent) {
      return res.status(401).json({
        success: false,
        message: `User is Already Registered`,
      });
    }

    let otp = otpGenerator.generate(6, {
      upperCaseAlphabets: false,
      lowerCaseAlphabets: false,
      specialChars: false,
      digits: true,
    });

    await OTP.deleteMany({ email });
    await OTP.create({ email, otp: String(otp) });
    console.log("Generated OTP:", otp);

    try {
      await mailSender(
        email,
        "Your OTP for Studynotion Signup",
        `<h2>Email Verification</h2>
         <p>Your OTP is: <b>${otp}</b></p>
         <p>This OTP will expire in 5 minutes.</p>`
      );
    } catch (err) {
      console.error("Error sending mail:", err?.message || err);
      if (process.env.NODE_ENV !== "production") {
        return res.status(200).json({
          success: true,
          message: "OTP generated (dev mode; email failed).",
          otp,
        });
      }
      return res.status(500).json({ success: false, message: "Failed to send OTP" });
    }

    return res.status(200).json({
      success: true,
      message: `OTP sent successfully to ${email}`,
    });
  } catch (error) {
    console.error("Error in sendotp:", error.message);
    return res.status(500).json({ success: false, error: error.message });
  }
};

/* ================== LOGIN (missing earlier) ================== */
exports.login = async (req, res) => {
  try {
    let { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ success: false, message: "Email and password are required" });

    email = String(email).trim().toLowerCase();

    const user = await User.findOne({ email }).populate("additionalDetails");
    if (!user) return res.status(401).json({ success: false, message: "Invalid credentials" });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ success: false, message: "Invalid credentials" });

    const payload = { id: user._id, email: user.email, role: user.accountType };
    const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "7d" });

    // optional: strip password
    user.password = undefined;

    // cookie (adjust secure/sameSite for your setup)
    res
      .cookie("token", token, {
        httpOnly: true,
        secure: false,      // set true if you serve over https
        sameSite: "lax",
        maxAge: 7 * 24 * 60 * 60 * 1000,
      })
      .status(200)
      .json({ success: true, token, user, message: "Logged in successfully" });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ success: false, message: "Login failed" });
  }
};

/* ================== CHANGE PASSWORD (missing earlier) ================== */
exports.changePassword = async (req, res) => {
  try {
    const userId = req.user?.id; // assumes auth middleware sets req.user
    const { oldPassword, newPassword, confirmNewPassword } = req.body;

    if (!oldPassword || !newPassword || !confirmNewPassword) {
      return res.status(400).json({ success: false, message: "All fields are required" });
    }
    if (newPassword !== confirmNewPassword) {
      return res.status(400).json({ success: false, message: "New passwords do not match" });
    }

    const user = await User.findById(userId);
    if (!user) return res.status(404).json({ success: false, message: "User not found" });

    const ok = await bcrypt.compare(oldPassword, user.password);
    if (!ok) return res.status(401).json({ success: false, message: "Old password is incorrect" });

    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();

    // optional: send email
    try {
      await mailSender(
        user.email,
        "Password Updated",
        passwordUpdated(user.firstName || "User")
      );
    } catch (e) {
      console.warn("Password update mail failed:", e?.message || e);
    }

    res.status(200).json({ success: true, message: "Password updated successfully" });
  } catch (err) {
    console.error("changePassword error:", err);
    res.status(500).json({ success: false, message: "Failed to change password" });
  }
};
