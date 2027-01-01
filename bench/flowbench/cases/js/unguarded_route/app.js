const express = require("express");
const session = require("express-session");
const users = require("./users");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

function listUsers(req, res) {
  users.all((err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
}

app.get("/users", listUsers);

app.listen(3000);
