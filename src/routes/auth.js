const express    = require('express');
const router     = express.Router();
const authenticate = require('../middleware/authenticate');
const {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  getMe,
} = require('../controllers/authController');

router.post('/register',    register);
router.post('/login',       login);
router.post('/refresh',     refresh);
router.post('/logout',      logout);
router.post('/logout-all',  authenticate, logoutAll);
router.get('/me',           authenticate, getMe);

module.exports = router;
