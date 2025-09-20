const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');

const app = express();
const port = 3000;
const JWT_SECRET = 'your_jwt_secret_key';

// Middleware
app.use(cors());
app.use(bodyParser.json());

// Database connection pool
const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '', // sesuaikan dengan password MySQL Anda
    database: 'portal_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Hapus fungsi initDB karena tabel sudah ada

// Endpoint API untuk registrasi
app.post('/api/register', async (req, res) => {
    try {
        console.log('Register request received:', req.body);
        const { email, password, name } = req.body;
        
        // Validasi input
        if (!email || !password || !name) {
            console.log('Validation failed: Missing fields');
            return res.status(400).json({ message: 'All fields are required' });
        }
        
        // Hash password
        console.log('Hashing password...');
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // Simpan user ke database sesuai struktur tabel yang sudah ada
        console.log('Connecting to database...');
        const connection = await pool.getConnection();
        console.log('Executing query...');
        
        // Perhatikan: query telah disesuaikan dengan struktur tabel yang ada
        await connection.query(
            'INSERT INTO users (username, email, password, full_name) VALUES (?, ?, ?, ?)',
            [email, email, hashedPassword, name] // username diisi dengan email untuk sementara
        );
        connection.release();
        console.log('User registered successfully!');
        
        res.status(201).json({ message: 'User registered successfully' });
    } catch (error) {
        console.error('Registration error details:', error);
        // Cek jika error karena email duplikat
        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({ message: 'Email already registered' });
        }
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

// Endpoint API untuk login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // Validasi input
        if (!email || !password) {
            return res.status(400).json({ message: 'Email and password are required' });
        }
        
        // Cari user di database
        const connection = await pool.getConnection();
        const [users] = await connection.query(
            'SELECT * FROM users WHERE email = ?',
            [email]
        );
        connection.release();
        
        const user = users[0];
        
        // Jika user tidak ditemukan
        if (!user) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }
        
        // Verifikasi password
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }
        
        // Buat token JWT
        const token = jwt.sign(
            { id: user.id, email: user.email },
            JWT_SECRET,
            { expiresIn: '1h' }
        );
        
        // Kirim token sebagai respons
        res.json({
            message: 'Login successful',
            user: {
                id: user.id,
                email: user.email,
                name: user.full_name // Sesuaikan dengan field di tabel
            },
            token
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

// Middleware untuk verifikasi token
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ message: 'Authentication required' });
    }
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Invalid or expired token' });
        }
        req.user = user;
        next();
    });
}

// Endpoint API yang memerlukan autentikasi
app.get('/api/user', authenticateToken, async (req, res) => {
    try {
        const connection = await pool.getConnection();
        const [users] = await connection.query(
            'SELECT id, email, username, full_name FROM users WHERE id = ?',
            [req.user.id]
        );
        connection.release();
        
        const user = users[0];
        
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }
        
        res.json({ 
            user: {
                id: user.id,
                email: user.email,
                username: user.username,
                name: user.full_name
            } 
        });
    } catch (error) {
        console.error('Get user error:', error);
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

// Mulai server
app.listen(port, () => {
    console.log(`Server is running at http://localhost:${port}`);
});