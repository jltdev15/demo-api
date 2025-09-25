const express = require('express');
const { createUser, loginUser } = require('../controller/userController');
const authMiddleware = require('../middleware/auth');

const router = express.Router();

// Public routes
router.post('/registration', createUser);
router.post('/login', loginUser);

// Protected route example
router.get('/profile', authMiddleware, (req, res) => {
  res.json({
    message: 'This is a protected route',
    user: req.user
  });
});

module.exports = router;  