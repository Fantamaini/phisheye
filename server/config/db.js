const mysql = require('mysql2/promise');
require('dotenv').config();

const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'phishhunter',
    waitForConnections: true,
    connectionLimit: 10
});

const initDB = async () => {
    try {
        const connection = await pool.getConnection();
        console.log('MySQL connecté');

        await connection.query(`
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(255) NOT NULL UNIQUE,
                email VARCHAR(255) NOT NULL UNIQUE,
                password VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
        console.log('Table users prête');
        connection.release();
    } catch (error) {
        console.error('Erreur MySQL:', error.message);
        process.exit(1);
    }
};

module.exports = { pool, initDB };
