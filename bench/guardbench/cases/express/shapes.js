const express = require("express");
const users = require("./users");
const { isAuth, load, asyncHandler } = require("./middleware");

const app = express();
const chain = [isAuth, load];
const open = [load];
const mw = { isAuth };
const mine = isAuth;

app.get("/chain", chain, users.me);
app.get("/open-chain", open, users.list);
app.get("/spread", ...chain, users.me);
app.get("/required", require("./middleware").isAuth, users.me);
app.get("/computed", mw["isAuth"], users.me);
app.get("/parens", (isAuth), users.me);
app.get("/alias", mine, users.me);
app.get("/inline-guard", function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }, users.me);
app.get("/inline-check", (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); }, users.me);
app.get("/own-wrapper", function log(req, res, next) { next(); }, asyncHandler(users.list));

module.exports = app;
