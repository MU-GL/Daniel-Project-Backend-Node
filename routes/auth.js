const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodeCrypto = require('crypto');
const router = express.Router();

// In-memory user storage (in production, use a database)
const users = [
  {
    id: 1,
    email: 'daniel@gmail.com',
    // bcrypt hash of SHA-256('DanielKoren12@') so clients can send sha256(password)
    password: '$2a$12$qJdzn51PvhFki1Ff6hQmH.9hkqVkJzvgcvo1bUkUb/88mrnxLWz26',
    name: 'Daniel Koren',
    createdAt: new Date()
  }
];

// Helper: SHA-256 hex of a string
const sha256Hex = (text) => nodeCrypto.createHash('sha256').update(text, 'utf8').digest('hex');

// Helper: decrypt payload produced by Web Crypto AES-GCM in the client.
// Client concatenates [rawKey(32)][iv(12)][ciphertext||tag]. We must split out the final 16-byte tag.
const decryptClientPayload = (base64Combined) => {
  const combined = Buffer.from(base64Combined, 'base64');
  const key = combined.subarray(0, 32);
  const iv = combined.subarray(32, 44);
  const ctAndTag = combined.subarray(44);
  if (ctAndTag.length < 17) throw new Error('Invalid encrypted payload');
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const ciphertext = ctAndTag.subarray(0, ctAndTag.length - 16);
  const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
};

// Middleware to validate email format
const validateEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

// Middleware to validate password strength
const validatePassword = (password) => {
  // At least 8 characters, 1 uppercase, 1 lowercase, 1 number, 1 special character
  const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
  return passwordRegex.test(password);
};

// Register endpoint
router.post('/register', async (req, res) => {
  try {
    let body = req.body;
    if (req.body && req.body.encrypted && req.body.data) {
      try {
        body = decryptClientPayload(req.body.data);
      } catch (e) {
        return res.status(400).json({ error: 'Invalid encrypted payload' });
      }
    }

    const { email, password, name, isHashed } = body;

    // Validation
    if (!email || !password || !name) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (!validateEmail(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }

    if (!isHashed && !validatePassword(password)) {
      return res.status(400).json({ 
        error: 'Password must be at least 8 characters long and contain uppercase, lowercase, number, and special character' 
      });
    }

    // Check if user already exists
    const existingUser = users.find(user => user.email === email);
    if (existingUser) {
      return res.status(409).json({ error: 'User already exists' });
    }

    // Hash password
    const saltRounds = 12;
    const passwordToStore = isHashed ? password : sha256Hex(password);
    const hashedPassword = await bcrypt.hash(passwordToStore, saltRounds);

    // Create new user
    const newUser = {
      id: users.length + 1,
      email,
      password: hashedPassword,
      name,
      createdAt: new Date()
    };

    users.push(newUser);

    // Generate JWT token
    const token = jwt.sign(
      { userId: newUser.id, email: newUser.email },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    // Return user data (without password) and token
    const { password: _, ...userWithoutPassword } = newUser;
    res.status(201).json({
      message: 'User registered successfully',
      user: userWithoutPassword,
      token
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login endpoint
router.post('/login', async (req, res) => {
  try {
    let body = req.body;
    if (req.body && req.body.encrypted && req.body.data) {
      try {
        body = decryptClientPayload(req.body.data);
      } catch (e) {
        return res.status(400).json({ error: 'Invalid encrypted payload' });
      }
    }

    const { email, password, isHashed } = body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Find user
    const user = users.find(user => user.email === email);
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Check password
    const candidate = isHashed ? password : sha256Hex(password);
    const isPasswordValid = await bcrypt.compare(candidate, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    // Return user data (without password) and token
    const { password: _, ...userWithoutPassword } = user;
    res.status(200).json({
      message: 'Login successful',
      user: userWithoutPassword,
      token
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Verify token endpoint
router.get('/verify', (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'No token provided' });
    }

    const token = authHeader.substring(7);
    
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(401).json({ error: 'Invalid token' });
      }
      
      res.status(200).json({
        message: 'Token is valid',
        user: decoded
      });
    });

  } catch (error) {
    console.error('Token verification error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get user profile (protected route)
router.get('/profile', (req, res) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'No token provided' });
    }

    const token = authHeader.substring(7);
    
    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(401).json({ error: 'Invalid token' });
      }
      
      const user = users.find(u => u.id === decoded.userId);
      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }
      
      const { password: _, ...userWithoutPassword } = user;
      res.status(200).json({
        user: userWithoutPassword
      });
    });

  } catch (error) {
    console.error('Profile error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

module.exports = router;
