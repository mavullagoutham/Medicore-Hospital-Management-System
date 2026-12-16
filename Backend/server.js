const express = require("express");
const cors = require("cors");

const bcrypt = require("bcryptjs");
const db = require("./db");

const app = express();

app.use(cors());
app.use(express.json());

// ===============================
// ROLE AUTHENTICATION MIDDLEWARE
// ===============================

function requireRole(allowedRoles) {

    return (req, res, next) => {

        const userId = req.headers["user-id"];

        if (!userId) {
            return res.status(401).json({
                message: "User not logged in"
            });
        }

        const sql = `
            SELECT id, name, email, role, patient_id, doctor_id
            FROM users
            WHERE id = ?
        `;

        db.query(sql, [userId], (err, results) => {

            if (err) {
                console.error("Authentication error:", err);

                return res.status(500).json({
                    message: "Authentication failed"
                });
            }

            if (results.length === 0) {
                return res.status(401).json({
                    message: "Invalid user"
                });
            }

            const user = results[0];

            if (!allowedRoles.includes(user.role)) {
                return res.status(403).json({
                    message: "You do not have permission to perform this action"
                });
            }

            req.user = user;

            next();
        });
    };
}

// ===============================
// AUTHENTICATION API
// ===============================

// REGISTER
app.post("/api/auth/register", (req, res) => {

    let {
        name,
        email,
        password,
        role,
        age,
        gender
    } = req.body;

    // =====================================
    // BASIC VALIDATION
    // =====================================

    if (!name || !email || !password || !role) {
        return res.status(400).json({
            message: "All fields are required"
        });
    }

    // Remove unnecessary spaces
    name = String(name).trim();

    // Normalize email
    email = String(email).trim().toLowerCase();

    // =====================================
    // EMAIL VALIDATION
    // =====================================

    const emailPattern =
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailPattern.test(email)) {
        return res.status(400).json({
            message: "Please enter a valid email address"
        });
    }

    // =====================================
    // PASSWORD VALIDATION
    // =====================================

    if (typeof password !== "string") {
        return res.status(400).json({
            message: "Invalid password"
        });
    }

    if (password.length < 6) {
        return res.status(400).json({
            message: "Password must be at least 6 characters"
        });
    }

    // =====================================
    // ROLE VALIDATION
    // =====================================

    if (
        role !== "patient" &&
        role !== "doctor"
    ) {
        return res.status(400).json({
            message: "Invalid role"
        });
    }

    // Check whether email already exists
    const checkSql = `
        SELECT id
        FROM users
        WHERE email = ?
    `;

    db.query(checkSql, [email], (err, results) => {

        if (err) {
            console.error("Registration check error:", err);

            return res.status(500).json({
                message: "Registration failed"
            });
        }

        if (results.length > 0) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        // =====================================
        // REGISTER PATIENT
        // =====================================
        if (role === "patient") {

            // =====================================
            // PATIENT AGE & GENDER VALIDATION
            // =====================================

            if (!age || !gender) {
                return res.status(400).json({
                    message: "Age and gender are required for patient registration"
                });
            }

            // Convert age to number
            const patientAge = Number(age);

            // Check whether age is a valid number
            if (!Number.isFinite(patientAge)) {
                return res.status(400).json({
                    message: "Age must be a valid number"
                });
            }

            // Age must be a whole number
            if (!Number.isInteger(patientAge)) {
                return res.status(400).json({
                    message: "Age must be a whole number"
                });
            }

            // Age must be greater than 0
            if (patientAge <= 0) {
                return res.status(400).json({
                    message: "Age must be greater than 0"
                });
            }

            // Set a reasonable maximum age
            if (patientAge > 120) {
                return res.status(400).json({
                    message: "Please enter a valid age"
                });
            }

            const patientSql = `
                INSERT INTO patients
                (name, age, gender)
                VALUES (?, ?, ?)
            `;

            db.query(
                patientSql,
                [name, patientAge, gender],
                (err, patientResult) => {

                    if (err) {
                        console.error(
                            "Patient profile creation error:",
                            err
                        );

                        return res.status(500).json({
                            message: "Patient registration failed"
                        });
                    }

                    const patientId = patientResult.insertId;

                    const userSql = `
                        INSERT INTO users
                        (
                            name,
                            email,
                            password_hash,
                            role,
                            patient_id
                        )
                        VALUES (?, ?, ?, 'patient', ?)
                    `;
                    const hashedPassword = bcrypt.hashSync(password, 10);
                    db.query(
                        userSql,
                        [
                            name,
                            email,
                            hashedPassword,
                            patientId
                        ],
                        (userErr, userResult) => {

                            if (userErr) {

                                // Remove patient profile
                                // if user creation fails
                                db.query(
                                    "DELETE FROM patients WHERE id = ?",
                                    [patientId]
                                );

                                console.error(
                                    "User creation error:",
                                    userErr
                                );

                                return res.status(500).json({
                                    message:
                                        "Patient registration failed"
                                });
                            }

                            return res.status(201).json({

                                message:
                                    "Registration successful",

                                userId:
                                    userResult.insertId,

                                patientId:
                                    patientId,

                                name: name,

                                email: email,

                                role: "patient"
                            });
                        }
                    );
                }
            );

            return;
        }

        // =====================================
        // REGISTER DOCTOR
        // =====================================
        if (role === "doctor") {

            const doctorSql = `
                INSERT INTO doctors
                (name)
                VALUES (?)
            `;

            db.query(doctorSql, [name], (err, doctorResult) => {

                if (err) {
                    console.error("Doctor profile creation error:", err);

                    return res.status(500).json({
                        message: "Failed to create doctor profile"
                    });
                }

                const doctorId = doctorResult.insertId;

                const userSql = `
                    INSERT INTO users
                    (name, email, password_hash, role, doctor_id)
                    VALUES (?, ?, ?, ?, ?)
                `;

                // Hash doctor password before storing it
                const hashedPassword = bcrypt.hashSync(password, 10);

                db.query(
                    userSql,
                    [name, email, hashedPassword, role, doctorId],
                    (err, userResult) => {

                        if (err) {
                            console.error("Doctor account creation error:", err);

                            // Remove doctor profile if user creation fails
                            db.query(
                                "DELETE FROM doctors WHERE id = ?",
                                [doctorId]
                            );

                            return res.status(500).json({
                                message: "Registration failed"
                            });
                        }

                        return res.status(201).json({
                            message: "Doctor account created successfully",
                            userId: userResult.insertId,
                            profileId: doctorId,
                            name: name,
                            email: email,
                            role: role
                        });
                    }
                );
            });

            return;
        }
    });
});

// LOGIN
app.post("/api/auth/login", (req, res) => {

    const email = typeof req.body.email === "string"
        ? req.body.email.trim().toLowerCase()
        : "";
    const password = typeof req.body.password === "string"
        ? req.body.password
        : "";

    if (!email || !password) {
        return res.status(400).json({
            message: "Email and password are required"
        });
    }

        const sql = `
        SELECT
            id,
            name,
            email,
            password_hash,
            role,
            patient_id,
            doctor_id
        FROM users
        WHERE LOWER(email) = ?
    `;

    db.query(sql, [email], (err, results) => {

        if (err) {
            console.error("Login error:", err);

            return res.status(500).json({
                message: "Login failed"
            });
        }

        if (results.length === 0) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        const user = results[0];

        if (!bcrypt.compareSync(password, user.password_hash)) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        res.json({
            message: "Login successful",

            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role,
                patient_id: user.patient_id,
                doctor_id: user.doctor_id
            }
        });
    });
});

app.get("/", (req, res) => {
    res.json({
        message: "MediCore HMS Backend is running!"
    });
});


// ===============================
// PATIENT API
// ===============================

// Add a new patient
app.post("/api/patients", requireRole(["admin", "doctor"]), (req, res) => {

    let { name, age, gender, disease } = req.body;

    // ===============================
    // BASIC VALIDATION
    // ===============================

    if (!name || !String(name).trim()) {
        return res.status(400).json({
            message: "Patient name is required"
        });
    }

    name = String(name).trim();

    // ===============================
    // AGE VALIDATION
    // ===============================

    const patientAge = Number(age);

    if (!Number.isInteger(patientAge) || patientAge < 1 || patientAge > 120) {
        return res.status(400).json({
            message: "Please enter a valid age between 1 and 120"
        });
    }

    // ===============================
    // GENDER VALIDATION
    // ===============================

    if (!gender) {
        return res.status(400).json({
            message: "Gender is required"
        });
    }

    // ===============================
    // INSERT PATIENT
    // ===============================

    const sql = `
        INSERT INTO patients (name, age, gender, disease)
        VALUES (?, ?, ?, ?)
    `;

    db.query(
        sql,
        [name, patientAge, gender, disease || null],
        (err, result) => {

            if (err) {
                console.error("Error adding patient:", err);

                return res.status(500).json({
                    message: "Failed to add patient"
                });
            }

            res.status(201).json({
                message: "Patient added successfully",
                patientId: result.insertId
            });
        }
    );
});

// ===============================
// DOCTOR API
// ===============================

// Add a new doctor
// ===============================
// ADD NEW DOCTOR
// ===============================

app.post("/api/doctors", requireRole(["admin"]), (req, res) => {

    let {
        name,
        specialization,
        experience
    } = req.body;

    // ===============================
    // NAME VALIDATION
    // ===============================

    if (!name || !String(name).trim()) {
        return res.status(400).json({
            message: "Doctor name is required"
        });
    }

    name = String(name).trim();

    // Allow letters, spaces, periods, apostrophes, and hyphens only
    if (
        name.length < 2 ||
        name.length > 50 ||
        !/^[A-Za-z][A-Za-z .'-]*[A-Za-z]$/.test(name)
    ) {
        return res.status(400).json({
            message: "Please enter a valid doctor name"
        });
    }

    // ===============================
    // SPECIALIZATION VALIDATION
    // ===============================

    if (
        !specialization ||
        !String(specialization).trim()
    ) {
        return res.status(400).json({
            message: "Doctor specialization is required"
        });
    }

    specialization = String(specialization).trim();

    if (
        specialization.length < 2 ||
        specialization.length > 100 ||
        specialization.includes("<") ||
        specialization.includes(">")
    ) {
        return res.status(400).json({
            message: "Please enter a valid specialization"
        });
    }

    // ===============================
    // EXPERIENCE VALIDATION
    // ===============================

    const doctorExperience = Number(experience);

    if (
        !Number.isInteger(doctorExperience) ||
        doctorExperience < 0 ||
        doctorExperience > 70
    ) {
        return res.status(400).json({
            message: "Please enter valid experience between 0 and 70 years"
        });
    }

    // ===============================
    // INSERT DOCTOR
    // ===============================

    const sql = `
        INSERT INTO doctors
        (name, specialization, experience)
        VALUES (?, ?, ?)
    `;

    db.query(
        sql,
        [
            name,
            specialization,
            doctorExperience
        ],
        (err, result) => {

            if (err) {
                console.error(
                    "Error adding doctor:",
                    err
                );

                return res.status(500).json({
                    message: "Failed to add doctor"
                });
            }

            res.status(201).json({
                message: "Doctor added successfully",
                doctorId: result.insertId
            });
        }
    );
});

// Get all doctors
app.get("/api/doctors", requireRole(["admin", "doctor", "patient"]), (req, res) => {

    const sql = "SELECT * FROM doctors ORDER BY id DESC";

    db.query(sql, (err, results) => {

        if (err) {
            console.error("Error fetching doctors:", err);

            return res.status(500).json({
                message: "Failed to fetch doctors"
            });
        }

        res.json(results);
    });
});

app.get("/api/patients", requireRole(["admin", "doctor"]), (req, res) => {
    const sql = "SELECT * FROM patients";
    db.query(sql, (err, results) => {
        if (err) {
            console.error("Error fetching patients:", err);

            return res.status(500).json({
                message: "Failed to fetch patients"
            });
        }
        res.json(results);
    });
});

// Delete a patient
app.delete("/api/patients/:id", requireRole(["admin"]), (req, res) => {
    const patientId = req.params.id;
    const dependencySql = `
        SELECT
            EXISTS (
                SELECT 1
                FROM users
                WHERE patient_id = ?
                  AND role = 'patient'
            ) AS has_account,
            EXISTS (
                SELECT 1
                FROM bills
                WHERE patient_id = ?
            ) AS has_bills,
            EXISTS (
                SELECT 1
                FROM appointments
                WHERE patient_id = ?
            ) AS has_appointments
    `;

    db.query(
        dependencySql,
        [patientId, patientId, patientId],
        (checkErr, dependencies) => {
            if (checkErr) {
                console.error("Error checking patient dependencies:", checkErr);
                return res.status(500).json({
                    message: "Failed to verify whether the patient can be deleted"
                });
            }

            if (
                dependencies[0].has_account ||
                dependencies[0].has_bills ||
                dependencies[0].has_appointments
            ) {
                return res.status(409).json({
                    message: "Cannot delete a patient with a linked account, bills, or appointments"
                });
            }

            const sql = "DELETE FROM patients WHERE id = ?";
            db.query(sql, [patientId], (err, result) => {
                if (err) {
                    console.error("Error deleting patient:", err);
                    return res.status(500).json({
                        message: "Failed to delete patient"
                    });
                }
                res.json({
                    message: "Patient deleted successfully"
                });
            });
        }
    );
});

// Delete a doctor
app.delete("/api/doctors/:id", requireRole(["admin"]), (req, res) => {
    const doctorId = req.params.id;
    const sql = "DELETE FROM doctors WHERE id = ?";
    db.query(sql, [doctorId], (err, result) => {
        if (err) {
            console.error("Error deleting doctor:", err);
            return res.status(500).json({
                message: "Failed to delete doctor"
            });
        }
        res.json({
            message: "Doctor deleted successfully"
        });
    });
});

// ===============================
// ADD APPOINTMENT
// ===============================

app.post(
    "/api/appointments",
    requireRole(["admin", "doctor", "patient"]),
    (req, res) => {

        let {
            patient_id,
            doctor_id,
            appointment_date,
            appointment_time
        } = req.body;

        // =====================================
        // PATIENT
        // =====================================

        if (req.user.role === "patient") {

            if (!req.user.patient_id) {
                return res.status(400).json({
                    message: "Patient profile not linked to this account"
                });
            }

            // Never trust patient_id sent by frontend
            patient_id = req.user.patient_id;
        }

        // =====================================
        // VALIDATION
        // =====================================

        if (
            !patient_id ||
            !doctor_id ||
            !appointment_date ||
            !appointment_time
        ) {
            return res.status(400).json({
                message: "All appointment fields are required"
            });
        }

        // =====================================
        // APPOINTMENT DATE & TIME VALIDATION
        // =====================================

        // Check date format: YYYY-MM-DD
        const datePattern = /^\d{4}-\d{2}-\d{2}$/;

        if (!datePattern.test(appointment_date)) {
            return res.status(400).json({
                message: "Invalid appointment date format"
            });
        }

        // Check time format: HH:MM or HH:MM:SS
        const timePattern =
            /^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/;

        if (!timePattern.test(appointment_time)) {
            return res.status(400).json({
                message: "Invalid appointment time"
            });
        }

        // Create appointment date
        const appointmentDate = new Date(
            appointment_date + "T00:00:00"
        );

        // Check whether date is valid
        if (Number.isNaN(appointmentDate.getTime())) {
            return res.status(400).json({
                message: "Invalid appointment date"
            });
        }

        // Get today's date
        const now = new Date();

        const today = new Date();
        today.setHours(0, 0, 0, 0);

        // Reject past dates
        if (appointmentDate < today) {
            return res.status(400).json({
                message: "Appointment date cannot be in the past"
            });
        }

        // =====================================
        // IF APPOINTMENT IS TODAY,
        // CHECK THE APPOINTMENT TIME
        // =====================================

        if (
            appointmentDate.getTime() ===
            today.getTime()
        ) {
            const timeParts = appointment_time.split(":");

            const appointmentHour =
                Number(timeParts[0]);

            const appointmentMinute =
                Number(timeParts[1]);

            const appointmentSecond =
                timeParts.length === 3
                    ? Number(timeParts[2])
                    : 0;

            const appointmentDateTime = new Date();

            appointmentDateTime.setHours(
                appointmentHour,
                appointmentMinute,
                appointmentSecond,
                0
            );

            // Reject a time that has already passed
            if (appointmentDateTime <= now) {
                return res.status(400).json({
                    message:
                        "Appointment time cannot be in the past"
                });
            }
        }
        // =====================================
        // VERIFY PATIENT EXISTS
        // =====================================

        const patientCheck = `
            SELECT id
            FROM patients
            WHERE id = ?
        `;

        db.query(
            patientCheck,
            [patient_id],
            (err, patientResult) => {

                if (err) {
                    console.error(err);

                    return res.status(500).json({
                        message: "Failed to verify patient"
                    });
                }

                if (patientResult.length === 0) {
                    return res.status(404).json({
                        message: "Patient not found"
                    });
                }

                // =====================================
                // VERIFY DOCTOR EXISTS
                // =====================================

                const doctorCheck = `
                    SELECT id
                    FROM doctors
                    WHERE id = ?
                `;

                db.query(
                    doctorCheck,
                    [doctor_id],
                    (err, doctorResult) => {

                        if (err) {
                            console.error(err);

                            return res.status(500).json({
                                message: "Failed to verify doctor"
                            });
                        }

                        if (doctorResult.length === 0) {
                            return res.status(404).json({
                                message: "Doctor not found"
                            });
                        }

                        // =====================================
                        // CREATE APPOINTMENT
                        // =====================================

                        const sql = `
                            INSERT INTO appointments
                            (
                                patient_id,
                                doctor_id,
                                appointment_date,
                                appointment_time,
                                status
                            )
                            VALUES (?, ?, ?, ?, 'Confirmed')
                        `;

                        db.query(
                            sql,
                            [
                                patient_id,
                                doctor_id,
                                appointment_date,
                                appointment_time
                            ],
                            (err, result) => {

                                if (err) {
                                    console.error(
                                        "Error adding appointment:",
                                        err
                                    );

                                    return res.status(500).json({
                                        message:
                                            "Failed to add appointment"
                                    });
                                }

                                res.status(201).json({
                                    message:
                                        "Appointment added successfully",
                                    appointmentId:
                                        result.insertId
                                });
                            }
                        );
                    }
                );
            }
        );
    }
);

// ===============================
// GET APPOINTMENTS
// ===============================

app.get(
    "/api/appointments",
    requireRole(["admin", "doctor", "patient"]),
    (req, res) => {

        let sql = `
            SELECT
                a.id,
                a.patient_id,
                a.doctor_id,
                p.name AS patient_name,
                d.name AS doctor_name,
                a.appointment_date,
                a.appointment_time,
                a.status,
                a.created_at
            FROM appointments a
            JOIN patients p
                ON a.patient_id = p.id
            JOIN doctors d
                ON a.doctor_id = d.id
        `;

        const params = [];

        // =====================================
        // PATIENT → ONLY OWN APPOINTMENTS
        // =====================================

        if (req.user.role === "patient") {

            if (!req.user.patient_id) {
                return res.status(400).json({
                    message: "Patient profile not linked"
                });
            }

            sql += `
                WHERE a.patient_id = ?
            `;

            params.push(req.user.patient_id);
        }

        // =====================================
        // DOCTOR → ONLY THEIR APPOINTMENTS
        // =====================================

        else if (req.user.role === "doctor") {

            if (!req.user.doctor_id) {
                return res.status(400).json({
                    message: "Doctor profile not linked"
                });
            }

            sql += `
                WHERE a.doctor_id = ?
            `;

            params.push(req.user.doctor_id);
        }

        // =====================================
        // ADMIN → ALL APPOINTMENTS
        // =====================================

        sql += `
            ORDER BY
                a.appointment_date DESC,
                a.appointment_time DESC
        `;

        db.query(
            sql,
            params,
            (err, results) => {

                if (err) {

                    console.error(
                        "Error fetching appointments:",
                        err
                    );

                    return res.status(500).json({
                        message:
                            "Failed to fetch appointments"
                    });
                }

                res.json(results);
            }
        );
    }
);

// ===============================
// CANCEL APPOINTMENT
// ===============================

app.put(
    "/api/appointments/:id/cancel",
    requireRole(["admin", "doctor", "patient"]),
    (req, res) => {

        const appointmentId =
            Number(req.params.id);

        if (
            !Number.isInteger(appointmentId) ||
            appointmentId <= 0
        ) {
            return res.status(400).json({
                message: "Invalid appointment id"
            });
        }

        // ===============================
        // PATIENT
        // ===============================

        if (req.user.role === "patient") {

            if (!req.user.patient_id) {
                return res.status(400).json({
                    message: "Patient profile not linked to this account"
                });
            }

            const sql = `
                UPDATE appointments
                SET status = 'Cancelled'
                WHERE id = ?
                  AND patient_id = ?
            `;

            db.query(
                sql,
                [
                    appointmentId,
                    req.user.patient_id
                ],
                (err, result) => {

                    if (err) {
                        console.error(
                            "Error cancelling appointment:",
                            err
                        );

                        return res.status(500).json({
                            message: "Failed to cancel appointment"
                        });
                    }

                    if (result.affectedRows === 0) {
                        return res.status(403).json({
                            message:
                                "You can only cancel your own appointments"
                        });
                    }

                    res.json({
                        message:
                            "Appointment cancelled successfully"
                    });
                }
            );

            return;
        }

        // ===============================
        // DOCTOR
        // ===============================

        if (req.user.role === "doctor") {

            if (!req.user.doctor_id) {
                return res.status(400).json({
                    message: "Doctor profile not linked to this account"
                });
            }

            const sql = `
                UPDATE appointments
                SET status = 'Cancelled'
                WHERE id = ?
                  AND doctor_id = ?
            `;

            db.query(
                sql,
                [
                    appointmentId,
                    req.user.doctor_id
                ],
                (err, result) => {

                    if (err) {
                        console.error(
                            "Error cancelling appointment:",
                            err
                        );

                        return res.status(500).json({
                            message: "Failed to cancel appointment"
                        });
                    }

                    if (result.affectedRows === 0) {
                        return res.status(403).json({
                            message:
                                "You can only cancel appointments assigned to you"
                        });
                    }

                    res.json({
                        message:
                            "Appointment cancelled successfully"
                    });
                }
            );

            return;
        }

        // ===============================
        // ADMIN
        // ===============================

        const sql = `
            UPDATE appointments
            SET status = 'Cancelled'
            WHERE id = ?
        `;

        db.query(
            sql,
            [appointmentId],
            (err, result) => {

                if (err) {
                    console.error(
                        "Error cancelling appointment:",
                        err
                    );

                    return res.status(500).json({
                        message: "Failed to cancel appointment"
                    });
                }

                if (result.affectedRows === 0) {
                    return res.status(404).json({
                        message: "Appointment not found"
                    });
                }

                res.json({
                    message:
                        "Appointment cancelled successfully"
                });
            }
        );
    }
);

// =====================================
// ADMIN / DOCTOR: GENERATE BILL
// =====================================

app.post(
    "/api/bills",
    requireRole(["admin"]),
    (req, res) => {

        const {
            patient_id,
            consultation_fee,
            medicine_fee,
            test_fee
        } = req.body;

        if (!patient_id) {
            return res.status(400).json({
                message: "Please select a patient"
            });
        }

        // =====================================
        // BILLING FEE VALIDATION
        // =====================================

        const consultation = Number(consultation_fee) || 0;
        const medicine = Number(medicine_fee) || 0;
        const test = Number(test_fee) || 0;

        // Reject negative fee values
        if (
            consultation < 0 ||
            medicine < 0 ||
            test < 0
        ) {
            return res.status(400).json({
                message: "Fee amounts cannot be negative"
            });
        }

        // Reject decimal values
        if (
            !Number.isInteger(consultation) ||
            !Number.isInteger(medicine) ||
            !Number.isInteger(test)
        ) {
            return res.status(400).json({
                message: "Fee amounts must be whole numbers"
            });
        }

        // Reject invalid numeric values
        if (
            !Number.isFinite(consultation) ||
            !Number.isFinite(medicine) ||
            !Number.isFinite(test)
        ) {
            return res.status(400).json({
                message: "Please enter valid fee amounts"
            });
        }

        const total =
            consultation +
            medicine +
            test;

        // At least one fee must be greater than zero
        if (total <= 0) {
            return res.status(400).json({
                message: "Please enter at least one fee"
            });
        }

        const sql = `
            INSERT INTO bills
            (
                patient_id,
                consultation_fee,
                medicine_fee,
                test_fee,
                total_amount,
                payment_status
            )
            VALUES (?, ?, ?, ?, ?, 'Unpaid')
        `;

        db.query(
            sql,
            [
                patient_id,
                consultation,
                medicine,
                test,
                total
            ],
            (err, result) => {

                if (err) {

                    console.error(
                        "Error adding bill:",
                        err
                    );

                    return res.status(500).json({
                        message:
                            "Failed to generate bill"
                    });
                }

                res.status(201).json({

                    message:
                        "Bill generated successfully",

                    billId:
                        result.insertId,

                    total:
                        total
                });
            }
        );
    }
);

// =====================================
// ADMIN / DOCTOR: VIEW ALL BILLS
// =====================================

app.get(
    "/api/bills",
    requireRole(["admin"]),
    (req, res) => {

        const sql = `
            SELECT
                b.id,
                b.patient_id,
                p.name AS patient_name,
                b.consultation_fee,
                b.medicine_fee,
                b.test_fee,
                b.total_amount,
                b.payment_status,
                b.paid_at,
                b.created_at
            FROM bills b
            JOIN patients p
                ON b.patient_id = p.id
            ORDER BY b.created_at DESC
        `;

        db.query(
            sql,
            (err, results) => {

                if (err) {
                    console.error(
                        "Error fetching bills:",
                        err
                    );

                    return res.status(500).json({
                        message: "Failed to fetch bills"
                    });
                }

                res.json(results);
            }
        );
    }
);


// =====================================
// PATIENT: VIEW OWN BILLS
// =====================================

app.get(
    "/api/my-bills",
    requireRole(["patient"]),
    (req, res) => {

        if (!req.user.patient_id) {
            return res.status(400).json({
                message: "Patient profile not linked"
            });
        }

        const sql = `
            SELECT
                b.id,
                b.patient_id,
                p.name AS patient_name,
                b.consultation_fee,
                b.medicine_fee,
                b.test_fee,
                b.total_amount,
                b.payment_status,
                b.paid_at,
                b.created_at
            FROM bills b
            JOIN patients p
                ON b.patient_id = p.id
            WHERE b.patient_id = ?
            ORDER BY b.created_at DESC
        `;

        db.query(
            sql,
            [req.user.patient_id],
            (err, results) => {

                if (err) {
                    console.error(
                        "Error fetching patient bills:",
                        err
                    );

                    return res.status(500).json({
                        message: "Failed to fetch your bills"
                    });
                }

                res.json(results);
            }
        );
    }
);


// =====================================
// PATIENT: PAY OWN BILL
// =====================================

app.put(
    "/api/bills/:id/pay",
    requireRole(["patient"]),
    (req, res) => {

        if (!req.user.patient_id) {
            return res.status(400).json({
                message: "Patient profile not linked"
            });
        }

        const billId = req.params.id;

        const sql = `
            UPDATE bills
            SET
                payment_status = 'Paid',
                paid_at = NOW()
            WHERE id = ?
              AND patient_id = ?
              AND payment_status = 'Unpaid'
        `;

        db.query(
            sql,
            [
                billId,
                req.user.patient_id
            ],
            (err, result) => {

                if (err) {
                    console.error(
                        "Error paying bill:",
                        err
                    );

                    return res.status(500).json({
                        message: "Payment failed"
                    });
                }

                if (result.affectedRows === 0) {
                    return res.status(400).json({
                        message:
                            "Bill not found or already paid"
                    });
                }

                res.json({
                    message: "Payment successful"
                });
            }
        );
    }
);

// ===============================
// PATIENT HISTORY API
// ===============================

app.get(
  "/api/patients/:patientId/history",
  requireRole(["admin", "doctor", "patient"]),
  (req, res) => {

    let patientId = req.params.patientId;

    // Patient can access ONLY their own history
    if (req.user.role === "patient") {
      patientId = req.user.patient_id;

      if (!patientId) {
        return res.status(403).json({
          message: "Patient account is not linked to a patient record"
        });
      }
    }

    // Admin and doctor can access the requested patient
    const patientSql = `
      SELECT
        id,
        name,
        age,
        gender,
        disease
      FROM patients
      WHERE id = ?
    `;

    db.query(patientSql, [patientId], (err, patientResults) => {
      if (err) {
        console.error("Patient history error:", err);
        return res.status(500).json({
          message: "Failed to load patient information"
        });
      }

      if (patientResults.length === 0) {
        return res.status(404).json({
          message: "Patient not found"
        });
      }

      const patient = patientResults[0];

      const appointmentSql = `
        SELECT
          a.id,
          a.appointment_date,
          a.appointment_time,
          a.status,
          d.name AS doctor_name,
          d.specialization
        FROM appointments a
        LEFT JOIN doctors d
          ON a.doctor_id = d.id
        WHERE a.patient_id = ?
        ORDER BY a.appointment_date DESC, a.appointment_time DESC
      `;

      db.query(
        appointmentSql,
        [patientId],
        (err, appointmentResults) => {
          if (err) {
            console.error("Appointment history error:", err);
            return res.status(500).json({
              message: "Failed to load appointment history"
            });
          }

          const billSql = `
            SELECT
              id,
              consultation_fee,
              medicine_fee,
              test_fee,
              total_amount,
              payment_status,
              paid_at,
              created_at
            FROM bills
            WHERE patient_id = ?
            ORDER BY created_at DESC
          `;

          db.query(billSql, [patientId], (err, billResults) => {
            if (err) {
              console.error("Billing history error:", err);
              return res.status(500).json({
                message: "Failed to load billing history"
              });
            }

            res.json({
              patient,
              appointments: appointmentResults,
              bills: billResults
            });
          });
        }
      );
    });
  }
);

// ===============================
// DASHBOARD API
// ===============================

app.get(
    "/api/dashboard",
    requireRole(["admin", "doctor", "patient"]),
    (req, res) => {

        // ==========================================
        // PATIENT DASHBOARD
        // ==========================================

        if (req.user.role === "patient") {

            if (!req.user.patient_id) {
                return res.status(400).json({
                    message: "Patient profile not linked"
                });
            }

            const patientId =
                req.user.patient_id;

            const queries = {

                totalPatients: `
                    SELECT COUNT(*) AS total
                    FROM patients
                    WHERE id = ?
                `,

                totalDoctors: `
                    SELECT COUNT(*) AS total
                    FROM doctors
                `,

                todayAppointments: `
                    SELECT COUNT(*) AS total
                    FROM appointments
                    WHERE patient_id = ?
                      AND appointment_date = CURDATE()
                `,

                upcomingAppointments: `
                    SELECT COUNT(*) AS total
                    FROM appointments
                    WHERE patient_id = ?
                      AND appointment_date > CURDATE()
                      AND appointment_date <= DATE_ADD(
                          CURDATE(),
                          INTERVAL 2 MONTH
                      )
                      AND status != 'Cancelled'
                `,

                totalAppointments: `
                    SELECT COUNT(*) AS total
                    FROM appointments
                    WHERE patient_id = ?
                `,

                totalRevenue: `
                    SELECT COALESCE(
                        SUM(total_amount),
                        0
                    ) AS total
                    FROM bills
                    WHERE patient_id = ?
                `,

                upcomingAppointmentList: `
                    SELECT
                        a.id,
                        p.name AS patient_name,
                        d.name AS doctor_name,
                        a.appointment_date,
                        a.appointment_time,
                        a.status
                    FROM appointments a
                    JOIN patients p
                        ON a.patient_id = p.id
                    JOIN doctors d
                        ON a.doctor_id = d.id
                    WHERE a.patient_id = ?
                      AND a.appointment_date > CURDATE()
                      AND a.appointment_date <= DATE_ADD(
                          CURDATE(),
                          INTERVAL 2 MONTH
                      )
                      AND a.status != 'Cancelled'
                    ORDER BY
                        a.appointment_date ASC,
                        a.appointment_time ASC
                    LIMIT 10
                `
            };

            db.query(
                queries.totalPatients,
                [patientId],
                (err, patientResult) => {

                    if (err) {
                        console.error(err);
                        return res.status(500).json({
                            message: "Failed to get patient count"
                        });
                    }

                    db.query(
                        queries.totalDoctors,
                        (err, doctorResult) => {

                            if (err) {
                                console.error(err);
                                return res.status(500).json({
                                    message:
                                        "Failed to get doctor count"
                                });
                            }

                            db.query(
                                queries.todayAppointments,
                                [patientId],
                                (err, todayResult) => {

                                    if (err) {
                                        console.error(err);
                                        return res.status(500).json({
                                            message:
                                                "Failed to get today's appointments"
                                        });
                                    }

                                    db.query(
                                        queries.upcomingAppointments,
                                        [patientId],
                                        (err, upcomingResult) => {

                                            if (err) {
                                                console.error(err);
                                                return res.status(500).json({
                                                    message:
                                                        "Failed to get upcoming appointments"
                                                });
                                            }

                                            db.query(
                                                queries.totalAppointments,
                                                [patientId],
                                                (err, totalResult) => {

                                                    if (err) {
                                                        console.error(err);
                                                        return res.status(500).json({
                                                            message:
                                                                "Failed to get total appointments"
                                                        });
                                                    }

                                                    db.query(
                                                        queries.totalRevenue,
                                                        [patientId],
                                                        (err, revenueResult) => {

                                                            if (err) {
                                                                console.error(err);
                                                                return res.status(500).json({
                                                                    message:
                                                                        "Failed to get billing total"
                                                                });
                                                            }

                                                            db.query(
                                                                queries.upcomingAppointmentList,
                                                                [patientId],
                                                                (err, upcomingList) => {

                                                                    if (err) {
                                                                        console.error(err);
                                                                        return res.status(500).json({
                                                                            message:
                                                                                "Failed to get appointment details"
                                                                        });
                                                                    }

                                                                    return res.json({
                                                                        totalPatients:
                                                                            patientResult[0].total,

                                                                        totalDoctors:
                                                                            doctorResult[0].total,

                                                                        todayAppointments:
                                                                            todayResult[0].total,

                                                                        upcomingAppointments:
                                                                            upcomingResult[0].total,

                                                                        totalAppointments:
                                                                            totalResult[0].total,

                                                                        totalRevenue:
                                                                            revenueResult[0].total,

                                                                        upcomingAppointmentList:
                                                                            upcomingList
                                                                    });
                                                                }
                                                            );
                                                        }
                                                    );
                                                }
                                            );
                                        }
                                    );
                                }
                            );
                        }
                    );
                }
            );

            return;
        }

        // ==========================================
// ADMIN / DOCTOR DASHBOARD
// ==========================================

const isDoctor =
    req.user.role === "doctor";


// ==========================================
// ADMIN DASHBOARD
// ==========================================

if (req.user.role === "admin") {

    const queries = {

        totalPatients: `
            SELECT COUNT(*) AS total
            FROM patients
        `,

        totalDoctors: `
            SELECT COUNT(*) AS total
            FROM doctors
        `,

        todayAppointments: `
            SELECT COUNT(*) AS total
            FROM appointments
            WHERE appointment_date = CURDATE()
        `,

        upcomingAppointments: `
            SELECT COUNT(*) AS total
            FROM appointments
            WHERE appointment_date > CURDATE()
              AND appointment_date <= DATE_ADD(
                  CURDATE(),
                  INTERVAL 2 MONTH
              )
              AND status != 'Cancelled'
        `,

        totalRevenue: `
            SELECT COALESCE(
                SUM(total_amount),
                0
            ) AS total
            FROM bills
        `,

        upcomingAppointmentList: `
            SELECT
                a.id,
                p.name AS patient_name,
                d.name AS doctor_name,
                a.appointment_date,
                a.appointment_time,
                a.status
            FROM appointments a

            JOIN patients p
                ON a.patient_id = p.id

            JOIN doctors d
                ON a.doctor_id = d.id

            WHERE a.appointment_date > CURDATE()
              AND a.appointment_date <= DATE_ADD(
                  CURDATE(),
                  INTERVAL 2 MONTH
              )
              AND a.status != 'Cancelled'

            ORDER BY
                a.appointment_date ASC,
                a.appointment_time ASC

            LIMIT 10
        `
    };


    db.query(
        queries.totalPatients,
        (err, patientResult) => {

            if (err) {
                console.error(err);

                return res.status(500).json({
                    message:
                        "Failed to get patient count"
                });
            }


            db.query(
                queries.totalDoctors,
                (err, doctorResult) => {

                    if (err) {
                        console.error(err);

                        return res.status(500).json({
                            message:
                                "Failed to get doctor count"
                        });
                    }


                    db.query(
                        queries.todayAppointments,
                        (err, todayResult) => {

                            if (err) {
                                console.error(err);

                                return res.status(500).json({
                                    message:
                                        "Failed to get today's appointments"
                                });
                            }


                            db.query(
                                queries.upcomingAppointments,
                                (err, upcomingResult) => {

                                    if (err) {
                                        console.error(err);

                                        return res.status(500).json({
                                            message:
                                                "Failed to get upcoming appointments"
                                        });
                                    }


                                    db.query(
                                        queries.totalRevenue,
                                        (err, revenueResult) => {

                                            if (err) {
                                                console.error(err);

                                                return res.status(500).json({
                                                    message:
                                                        "Failed to get total revenue"
                                                });
                                            }


                                            db.query(
                                                queries.upcomingAppointmentList,
                                                (err, upcomingList) => {

                                                    if (err) {
                                                        console.error(err);

                                                        return res.status(500).json({
                                                            message:
                                                                "Failed to get appointment details"
                                                        });
                                                    }


                                                    res.json({

                                                        totalPatients:
                                                            patientResult[0].total,

                                                        totalDoctors:
                                                            doctorResult[0].total,

                                                        todayAppointments:
                                                            todayResult[0].total,

                                                        upcomingAppointments:
                                                            upcomingResult[0].total,

                                                        totalRevenue:
                                                            revenueResult[0].total,

                                                        upcomingAppointmentList:
                                                            upcomingList
                                                    });

                                                }
                                            );

                                        }
                                    );

                                }
                            );

                        }
                    );

                }
            );

        }
    );

    return;
}


// ==========================================
// DOCTOR DASHBOARD
// ==========================================

if (isDoctor) {

    if (!req.user.doctor_id) {

        return res.status(400).json({
            message:
                "Doctor profile not linked"
        });
    }


    const doctorId =
        req.user.doctor_id;


    const queries = {

        // Patients associated with this doctor
        totalPatients: `
            SELECT COUNT(DISTINCT patient_id) AS total
            FROM appointments
            WHERE doctor_id = ?
        `,


        // Total doctors in hospital
        totalDoctors: `
            SELECT COUNT(*) AS total
            FROM doctors
        `,


        // Today's appointments for this doctor
        todayAppointments: `
            SELECT COUNT(*) AS total
            FROM appointments
            WHERE doctor_id = ?
              AND appointment_date = CURDATE()
        `,


        // Upcoming appointments for this doctor
        upcomingAppointments: `
            SELECT COUNT(*) AS total
            FROM appointments
            WHERE doctor_id = ?
              AND appointment_date > CURDATE()
              AND appointment_date <= DATE_ADD(
                  CURDATE(),
                  INTERVAL 2 MONTH
              )
              AND status != 'Cancelled'
        `,


        // Revenue related to patients handled by this doctor
        totalRevenue: `
            SELECT COALESCE(
                SUM(b.total_amount),
                0
            ) AS total
            FROM bills b
            WHERE b.patient_id IN (
                SELECT DISTINCT patient_id
                FROM appointments
                WHERE doctor_id = ?
            )
        `,


        // Doctor's upcoming appointments
        upcomingAppointmentList: `
            SELECT
                a.id,
                p.name AS patient_name,
                d.name AS doctor_name,
                a.appointment_date,
                a.appointment_time,
                a.status
            FROM appointments a

            JOIN patients p
                ON a.patient_id = p.id

            JOIN doctors d
                ON a.doctor_id = d.id

            WHERE a.doctor_id = ?
              AND a.appointment_date > CURDATE()
              AND a.appointment_date <= DATE_ADD(
                  CURDATE(),
                  INTERVAL 2 MONTH
              )
              AND a.status != 'Cancelled'

            ORDER BY
                a.appointment_date ASC,
                a.appointment_time ASC

            LIMIT 10
        `
    };


    db.query(
        queries.totalPatients,
        [doctorId],
        (err, patientResult) => {

            if (err) {
                console.error(err);

                return res.status(500).json({
                    message:
                        "Failed to get doctor patients"
                });
            }


            db.query(
                queries.totalDoctors,
                (err, doctorResult) => {

                    if (err) {
                        console.error(err);

                        return res.status(500).json({
                            message:
                                "Failed to get doctor count"
                        });
                    }


                    db.query(
                        queries.todayAppointments,
                        [doctorId],
                        (err, todayResult) => {

                            if (err) {
                                console.error(err);

                                return res.status(500).json({
                                    message:
                                        "Failed to get today's appointments"
                                });
                            }


                            db.query(
                                queries.upcomingAppointments,
                                [doctorId],
                                (err, upcomingResult) => {

                                    if (err) {
                                        console.error(err);

                                        return res.status(500).json({
                                            message:
                                                "Failed to get upcoming appointments"
                                        });
                                    }


                                    db.query(
                                        queries.totalRevenue,
                                        [doctorId],
                                        (err, revenueResult) => {

                                            if (err) {
                                                console.error(err);

                                                return res.status(500).json({
                                                    message:
                                                        "Failed to get billing information"
                                                });
                                            }


                                            db.query(
                                                queries.upcomingAppointmentList,
                                                [doctorId],
                                                (err, upcomingList) => {

                                                    if (err) {
                                                        console.error(err);

                                                        return res.status(500).json({
                                                            message:
                                                                "Failed to get appointment details"
                                                        });
                                                    }


                                                    res.json({

                                                        totalPatients:
                                                            patientResult[0].total,

                                                        totalDoctors:
                                                            doctorResult[0].total,

                                                        todayAppointments:
                                                            todayResult[0].total,

                                                        upcomingAppointments:
                                                            upcomingResult[0].total,

                                                        totalRevenue:
                                                            revenueResult[0].total,

                                                        upcomingAppointmentList:
                                                            upcomingList
                                                    });

                                                }
                                            );

                                        }
                                    );

                                }
                            );

                        }
                    );

                }
            );

        }
    );

    return;
    }
}
);

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`MediCore backend running on port ${PORT}`);
});
