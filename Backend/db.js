const path = require("path");
const mysql = require("mysql2");

require("dotenv").config({ path: path.join(__dirname, ".env") });

const requiredEnvironmentVariables = [
    "DB_HOST",
    "DB_USER",
    "DB_PASSWORD",
    "DB_NAME",
];
const missingEnvironmentVariables = requiredEnvironmentVariables.filter(
    (name) => process.env[name] === undefined
);

if (missingEnvironmentVariables.length > 0) {
    throw new Error(
        `Missing database environment variables: ${missingEnvironmentVariables.join(", ")}`
    );
}

const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    port: Number(process.env.DB_PORT || "3306"),
});

db.connect((err) => {
    if (err) {
        console.error("MySQL connection failed:", err.message);
        return;
    }

    console.log("Connected to MySQL database!");
});

module.exports = db;
