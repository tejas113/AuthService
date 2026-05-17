require('dotenv').config();

const express     = require('express');
const cors        = require('cors');
const authRoutes  = require('./src/routes/auth');
const errorHandler = require('./src/middleware/errorHandler');
const pool        = require('./src/db/index');

const app = express();

app.use(cors({ origin: 'http://localhost:5173' }));
app.use(express.json({ limit: '10kb' }));

app.use('/api/auth', authRoutes);

app.use(errorHandler);

const PORT = process.env.PORT || 3000;

app.listen(PORT, async () => {
  try {
    await pool.query('SELECT 1');
    console.log('Database connection successful');
  } catch (err) {
    console.error('Database connection failed:', err.message);
  }
  console.log(`Server running on port ${PORT}`);
});
