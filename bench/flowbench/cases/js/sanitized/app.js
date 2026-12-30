const express = require("express");
const mysql = require("mysql2");

const app = express();
const db = mysql.createConnection({ host: "localhost", user: "shop", database: "shop" });

app.get("/orders", (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM orders WHERE id = " + id, (err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
});

app.listen(3000);
