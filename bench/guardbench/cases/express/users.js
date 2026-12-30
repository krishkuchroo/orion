exports.list = (req, res) => { res.json([]); };
exports.create = (req, res) => { res.status(201).end(); };
exports.remove = (req, res) => { res.status(204).end(); };
exports.me = (req, res) => { res.json(req.user); };
exports.login = function login(req, res) { res.json({ token: "t" }); };
