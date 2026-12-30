const express = require("express");
const session = require("express-session");
const names = require("./names");
const chains = require("./chains");
const { requireAdmin, requireAuth } = require("./middleware");

const app = express();

app.use("/s", session({ secret: "x" }));
app.use("/names", names);
app.use("/admin", requireAdmin, chains);
app.use("/api", requireAuth);

module.exports = app;
