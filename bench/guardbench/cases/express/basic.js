const express = require("express");
const passport = require("passport");
const users = require("./users");
const { requireAuth, requireRole, isLoggedIn, loadAuthor, validate, rateLimit } = require("./middleware");

const app = express();

app.get("/", (req, res) => { res.send("hello"); });
app.get("/users", users.list);
app.post("/login", users.login);
app.get("/account", requireAuth, users.me);
app.get("/me", passport.authenticate("jwt", { session: false }), users.me);
app.delete("/users/:id", requireRole("admin"), users.remove);
app.post("/users", [isLoggedIn, loadAuthor], users.create);
app.get("/inline", isLoggedIn, (req, res) => { res.send("in"); });
app.get("/posts", loadAuthor, users.list);
app.post("/search", validate({ token: String }), users.list);
app.post("/signin", rateLimit({ message: "login later" }), users.login);
app.get("/wrapped", requireAuth(users.me));
app.get("/a", isLoggedIn, users.me); app.get("/b", users.list);
app.get('/x', requireAuth(false), show);

module.exports = app;
