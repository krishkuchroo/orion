const express = require("express");
const users = require("./users");
const { isAuth, isAdmin, requireAuth } = require("./middleware");

const router = express.Router();

router.route("/items")
  .get(users.list)
  .post(isAuth, users.create)
  .delete(isAdmin, users.remove);
router.route("/pair").get(users.list).post(isAuth, users.create);
router.route("/locked").all(requireAuth).get(users.list);

module.exports = router;
