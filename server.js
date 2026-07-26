const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');

// Generate a cryptographically secure secret
const generateSecret = () => crypto.randomBytes(32).toString('hex');

const app = express();
const port = 3000;
const userPreferences = new Map();

// Security middleware
app.use(helmet());
app.disable('x-powered-by');

// Rate limiting middleware - more lenient for API endpoints
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100 // limit each IP to 100 requests per windowMs
});

// Stricter rate limiting for login attempts
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5 // limit each IP to 5 requests per windowMs
});

// Apply general rate limiting to most routes
app.use(limiter);

// Session configuration
app.use(session({
  secret: generateSecret(),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 24 * 60 * 60 * 1000, // 24 hours
    domain: process.env.DOMAIN || 'localhost'
  }
}));

// Middleware for parsing form data
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Serve static files from the same directory as this script
app.use(express.static(__dirname));

// Route to serve the welcome page
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Route to handle login
app.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  
  // Input validation
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  try {
    // In production, this would connect to a database
    const user = await validateUser(username);
    
    if (!user || !(await comparePasswords(password, user.password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    req.session.loggedIn = true;
    req.session.userId = user.id;
    req.session.dashboardTheme = userPreferences.get(user.id)?.dashboardTheme || 'dark';
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Route to handle dashboard
app.get('/dashboard', (req, res) => {
  if (req.session.loggedIn) {
    res.sendFile(path.join(__dirname, 'dashboard.html'));
  } else {
    res.redirect('/');
  }
});

// Route to handle discover
app.get('/discover', (req, res) => {
  res.sendFile(path.join(__dirname, 'discover.html'));
});

// Route to handle photographer profiles
app.get('/profile/:photographerId', (req, res) => {
  res.sendFile(path.join(__dirname, 'discover.html'));
});

app.get('/api/preferences/theme', (req, res) => {
  if (!req.session.loggedIn || !req.session.userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const storedTheme = userPreferences.get(req.session.userId)?.dashboardTheme;
  const dashboardTheme = storedTheme || req.session.dashboardTheme || 'dark';
  req.session.dashboardTheme = dashboardTheme;

  res.json({ theme: dashboardTheme });
});

app.post('/api/preferences/theme', (req, res) => {
  if (!req.session.loggedIn || !req.session.userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const { theme } = req.body;

  if (theme !== 'light' && theme !== 'dark') {
    return res.status(400).json({ error: 'Theme must be light or dark' });
  }

  req.session.dashboardTheme = theme;
  userPreferences.set(req.session.userId, { dashboardTheme: theme });

  res.json({ success: true, theme });
});

// Route to handle logout
app.get('/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) {
      return res.send('Error logging out');
    }
    res.redirect('/');
  });
});

// Route to handle sign-up
app.post('/signup', async (req, res) => {
  const { username, email, password } = req.body;
  
  // Input validation
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  try {
    // In production, this would connect to a database
    const hashedPassword = await hashPassword(password);
    // Here you would save the user to your database
    console.log('User created:', username, email);
    res.send('Sign-up successful! User created.');
  } catch (error) {
    console.error('Sign-up error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Sample albums data - In production, this would come from a database
const albumsData = [
  {
    id: '1',
    title: 'Mountain Portraits',
    photographer: 'Sarah Johnson',
    photographerId: 'sarah-johnson',
    description: 'A collection of stunning mountain landscape and portrait combinations. Captured during golden hour sessions.',
    coverImage: 'https://images.unsplash.com/photo-1506794778202-cad84cf45f1d?w=400&h=400&fit=crop',
    rating: 4.9,
    likes: 342,
    photoCount: 24,
    photos: [
      'https://images.unsplash.com/photo-1506794778202-cad84cf45f1d?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1531746020798-e6953c6e8e04?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1494790108377-be9c29b29330?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1552058544-f2b08422138a?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1510227272488-a3107017e50f?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '2',
    title: 'Urban Reflections',
    photographer: 'Michael Chen',
    photographerId: 'michael-chen',
    description: 'Modern city photography featuring reflections, architecture and street scenes from around the world.',
    coverImage: 'https://images.unsplash.com/photo-1529156069898-49953e39b3ac?w=400&h=400&fit=crop',
    rating: 4.8,
    likes: 289,
    photoCount: 32,
    photos: [
      'https://images.unsplash.com/photo-1529156069898-49953e39b3ac?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1511379938547-c1f69b13d835?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1505142468610-359e7d316be0?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1511632765486-a01980e01a18?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '3',
    title: 'Intimate Moments',
    photographer: 'Emma Rodriguez',
    photographerId: 'emma-rodriguez',
    description: 'Candid and emotional photography capturing genuine moments of connection and joy.',
    coverImage: 'https://images.unsplash.com/photo-1485033635662-3b850e1ca899?w=400&h=400&fit=crop',
    rating: 5.0,
    likes: 456,
    photoCount: 28,
    photos: [
      'https://images.unsplash.com/photo-1485033635662-3b850e1ca899?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1487180144351-b8472da7d491?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1488584749402-d20a35a2ff6e?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '4',
    title: 'Nature\'s Palette',
    photographer: 'David Thompson',
    photographerId: 'david-thompson',
    description: 'Vibrant nature and wildlife photography showcasing the incredible diversity of wildlife.',
    coverImage: 'https://images.unsplash.com/photo-1470114716159-e389f8712fda?w=400&h=400&fit=crop',
    rating: 4.7,
    likes: 523,
    photoCount: 40,
    photos: [
      'https://images.unsplash.com/photo-1470114716159-e389f8712fda?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1472099645785-5658abf4ff4e?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1509391366360-2e938aa1df42?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '5',
    title: 'Studio Elegance',
    photographer: 'Jessica Wong',
    photographerId: 'jessica-wong',
    description: 'Professional studio photography featuring fashion, beauty, and product work with artistic lighting.',
    coverImage: 'https://images.unsplash.com/photo-1531746020798-e6953c6e8e04?w=400&h=400&fit=crop',
    rating: 4.9,
    likes: 378,
    photoCount: 35,
    photos: [
      'https://images.unsplash.com/photo-1531746020798-e6953c6e8e04?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1494790108377-be9c29b29330?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1552058544-f2b08422138a?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '6',
    title: 'Wanderlust',
    photographer: 'Alex Martinez',
    photographerId: 'alex-martinez',
    description: 'Travel photography exploring exotic locations and cultural moments from around the globe.',
    coverImage: 'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=400&h=400&fit=crop',
    rating: 4.8,
    likes: 412,
    photoCount: 45,
    photos: [
      'https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1510227272488-a3107017e50f?w=300&h=300&fit=crop',
      'https://images.unsplash.com/photo-1511632765486-a01980e01a18?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '7',
    title: 'Golden Hour Sessions',
    photographer: 'Sarah Johnson',
    photographerId: 'sarah-johnson',
    description: 'Beautiful golden hour portrait photography with natural light and scenic backdrops.',
    coverImage: 'https://images.unsplash.com/photo-1552208530-4dfed6e829d3?w=400&h=400&fit=crop',
    rating: 4.9,
    likes: 389,
    photoCount: 22,
    photos: [
      'https://images.unsplash.com/photo-1552208530-4dfed6e829d3?w=300&h=300&fit=crop'
    ]
  },
  {
    id: '8',
    title: 'Neon Dreams',
    photographer: 'Michael Chen',
    photographerId: 'michael-chen',
    description: 'Contemporary urban night photography with vibrant neon lights and city energy.',
    coverImage: 'https://images.unsplash.com/photo-1514306688900-26409bbd9be1?w=400&h=400&fit=crop',
    rating: 4.8,
    likes: 301,
    photoCount: 29,
    photos: [
      'https://images.unsplash.com/photo-1514306688900-26409bbd9be1?w=300&h=300&fit=crop'
    ]
  }
];

// API endpoint to get featured albums
app.get('/api/albums', (req, res) => {
  res.json(albumsData);
});

// Custom 404 handler
app.use((req, res) => {
  res.status(404).send("Sorry can't find that!");
});

// Custom error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).send('Something broke!');
});

// Start the server
app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}/`);
});

// Helper functions for password management
async function hashPassword(password) {
  const salt = await crypto.randomBytes(16).toString('hex');
  const hash = crypto.createHmac('sha512', salt)
    .update(password)
    .digest('hex');
  return { salt, hash };
}

async function comparePasswords(password, hash) {
  const newHash = crypto.createHmac('sha512', hash.salt)
    .update(password)
    .digest('hex');
  return newHash === hash.hash;
}

async function validateUser(username) {
  // In production, this would query your database
  // For demonstration purposes, we'll use a mock user
  if (username === 'admin') {
    return { id: 1, password: await hashPassword('password') };
  }
  return null;
}
