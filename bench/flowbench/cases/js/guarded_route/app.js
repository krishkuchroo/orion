const express = require("express");
const session = require("express-session");
const users = require("./users");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

function requireLogin(req, res, next) {
  if (!req.session.userId) return res.status(401).end();
  next();
}

function listUsers(req, res) {
  users.all((err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
}

app.get("/users", requireLogin, listUsers);

app.listen(3000);
