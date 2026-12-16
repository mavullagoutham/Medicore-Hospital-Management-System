const bcrypt = require("bcryptjs");
const db = require("./db");

const accounts = [
    {
        email: "patient@test.com",
        password: "patient"
    },
    {
        email: "doctor@test.com",
        password: "patient"
    }
];

let completed = 0;

accounts.forEach((account) => {

    const sql = `
        SELECT
            id,
            name,
            email,
            role,
            password_hash
        FROM users
        WHERE email = ?
    `;

    db.query(
        sql,
        [account.email],
        (err, results) => {

            if (err) {
                console.error(
                    "Database error:",
                    err
                );

                return;
            }

            console.log("\n================================");
            console.log("Testing:", account.email);
            console.log("================================");

            if (results.length === 0) {
                console.log("❌ Account not found");
            } else {

                const user = results[0];

                console.log(
                    "User ID:",
                    user.id
                );

                console.log(
                    "Role:",
                    user.role
                );

                console.log(
                    "Hash length:",
                    user.password_hash.length
                );

                console.log(
                    "Hash starts with:",
                    user.password_hash.substring(0, 7)
                );

                const passwordMatch =
                    bcrypt.compareSync(
                        account.password,
                        user.password_hash
                    );

                console.log(
                    "Password match:",
                    passwordMatch
                        ? "✅ YES"
                        : "❌ NO"
                );
            }

            completed++;

            if (completed === accounts.length) {
                db.end();
            }
        }
    );
});