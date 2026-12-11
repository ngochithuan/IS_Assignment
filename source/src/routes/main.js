'use strict';

const express = require('express');
const { loginRequired } = require('../lib/authz');

const router = express.Router();

router.get('/', loginRequired, (_req, res) => {
  return res.render('home');
});

module.exports = router;
