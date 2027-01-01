const express = require("express");
const mysql = require("mysql2");

const app = express();
const db = mysql.createConnection({ host: "localhost", user: "shop", database: "shop" });
const TOP_PRODUCTS = "SELECT name, sold FROM products ORDER BY sold DESC LIMIT 10";

app.get("/report", (req, res) => {
  const title = req.query.title;
  db.query(TOP_PRODUCTS, (err, rows) => {
    if (err) return res.status(500).end();
    res.json({ title, rows });
  });
});

app.listen(3000);
