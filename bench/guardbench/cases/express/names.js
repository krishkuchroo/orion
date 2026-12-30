const express = require("express");
const authController = require("./authController");
const { isLoggedIn, asyncHandler, loginLimiter, optionalAuth, redirectIfAuthenticated, validateLogin } = require("./middleware");

const router = express.Router();

router.post("/login", authController.login.bind(authController));
router.post("/login-factory", authController.login());
router.post("/login-limited", loginLimiter, authController.login);
router.post("/login-checked", validateLogin, authController.login);
router.get("/feed", optionalAuth, authController.feed);
router.get("/signup", redirectIfAuthenticated, authController.signup);
router.get("/async", asyncHandler(authController.feed));
router.post("/validated", authController.validate, authController.feed);
router.get("/anonymous", isLoggedIn.unless, authController.feed);

module.exports = router;
