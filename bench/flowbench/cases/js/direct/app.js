const express = require("express");
const mysql = require("mysql2");

const app = express();
const db = mysql.createConnection({ host: "localhost", user: "shop", database: "shop" });

app.get("/products", (req, res) => {
  const category = req.query.category;
  const sql = "SELECT name, price FROM products WHERE category = '" + category + "'";
  db.query(sql, (err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
});

app.listen(3000);
