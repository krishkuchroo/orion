const { exec } = require("child_process");
const express = require("express");

const app = express();
app.use(express.urlencoded({ extended: false }));

function pingHost(host, done) {
  exec("ping -c 1 " + host, done);
}

app.post("/ping", (req, res) => {
  const host = req.body.host;
  pingHost(host, (err, stdout) => {
    if (err) return res.status(500).end();
    res.type("text/plain").send(stdout);
  });
});

app.listen(3000);
