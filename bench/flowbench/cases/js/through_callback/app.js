const express = require("express");
const session = require("express-session");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

app.get("/login/done", (req, res) => {
  const next = req.query.next;
  req.session.lastLogin = Date.now();
  req.session.save((err) => {
    if (err) return res.status(500).end();
    res.redirect(next);
  });
});

app.listen(3000);
