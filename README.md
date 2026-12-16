# MediCore – Hospital Management System

A full-stack Hospital Management System designed to simplify hospital operations through centralized patient management, doctor management, appointment scheduling, billing, and patient history.

MediCore provides separate access for Admin, Doctors, and Patients, with role-based features and database-backed operations.

## Features

### 1. Role-Based Authentication
- User registration and login.
- Password hashing using bcrypt.
- Separate access for Admin, Doctor, and Patient roles.
- Role-based navigation and API permissions.

### 2. Admin Dashboard
- View hospital statistics.
- Manage patients and doctors.
- View and manage appointments.
- Generate and view patient bills.
- Access patient history.

### 3. Doctor Dashboard
- View assigned appointments.
- Access patient information.
- Add and manage patient records.
- View patient history.
- Cancel appointments.

### 4. Patient Dashboard
- View personal dashboard information.
- Book and cancel appointments.
- View personal appointment history.
- View bills and payment status.
- Use the simulated bill payment flow.

### 5. Appointment Management
- Book appointments with available doctors.
- Validate appointment dates and times.
- Prevent booking appointments in the past.
- View and cancel appointments according to user permissions.

### 6. Billing and Payment
- Generate bills with consultation, medicine, and test fees.
- Calculate total bill amounts.
- Track paid and unpaid bills.
- Simulated patient payment workflow.

**Note:** The payment functionality is a project demonstration and does not process real financial transactions.

## Technology Stack

| Component | Technologies |
|---|---|
| Frontend | HTML5, CSS3, JavaScript |
| Backend | Node.js, Express.js |
| Database | MySQL |
| Authentication | bcryptjs, role-based middleware |
| API Communication | REST APIs |
| Version Control | Git and GitHub |

## Project Structure

```text
Medicore-Hospital-Management-System/
│
├── Frontend/
│   └── index.html
│
├── Backend/
│   ├── server.js
│   ├── db.js
│   ├── package.json
│   ├── package-lock.json
│   └── .env
│
├── Database/
│   └── medicore_db.sql
│
├── .gitignore
├── LICENSE
└── README.md
```

The `.env` file and `node_modules/` directory must not be committed to GitHub.

## Installation and Setup

### Prerequisites

Install the following:
- Node.js and npm
- MySQL Server
- MySQL Workbench (optional)
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/mavullagoutham/Medicore-Hospital-Management-System.git
```

```bash
cd Medicore-Hospital-Management-System
```

### 2. Set Up the Database

1. Start your MySQL Server.
2. Create a database named `medicore_db`.
3. Import the SQL file from the `Database` folder once it has been added.
4. Configure your database connection details in the backend environment configuration.

### 3. Configure the Backend

Open the Backend directory:

```bash
cd Backend
```

Install dependencies:

```bash
npm install
```

Create a `.env` file using the variable names expected by `db.js`. Add your local MySQL connection details there.

### 4. Start the Backend

```bash
node server.js
```

The backend runs locally on port `5000`.

```text
http://localhost:5000
```

### 5. Run the Frontend

Open `Frontend/index.html` using a local development server, such as the VS Code Live Server extension.

Ensure the frontend API URL points to the running backend.

## User Roles

| Role | Main Permissions |
|---|---|
| Admin | Manage patients, doctors, appointments, billing, and history |
| Doctor | Manage patient records, view assigned appointments, and access history |
| Patient | Book appointments, view personal records and bills, and simulate payments |

## Security Notes

- Passwords are hashed using bcryptjs.
- Backend endpoints enforce role-based access.
- Patient-specific records are restricted by account ownership.
- Database credentials must be stored in environment variables and never committed to the repository.

The current authentication implementation is intended for project demonstration and should be upgraded to a secure session or token-based authentication system before real-world deployment.

## Future Enhancements

- Secure JWT/session-based authentication.
- Online hosting for the backend and database.
- Integration with a real payment gateway.
- Email and SMS appointment notifications.
- Improved audit logging and security controls.

## Author

**Goutham Phanindra Mavulla**

GitHub: [@mavullagoutham](https://github.com/mavullagoutham)

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.

---

If you find this project interesting, consider giving the repository a ⭐.
