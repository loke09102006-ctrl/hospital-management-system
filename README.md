<<<<<<< HEAD
# MediCore HMS – Hospital Management System

## Quick Start

1. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

2. Run the app:
   ```
   python app.py
   ```

3. Open in browser: **http://localhost:5000**

## Default Login
- **Username:** admin
- **Password:** admin123

## Role-Based Access

| Role         | Access |
|--------------|--------|
| Admin        | Full access + User Management |
| Doctor       | Own patients, appointments, lab reports |
| Receptionist | Patients, appointments, billing, wards |
| Laboratory   | View patients, update test status (Pending → Under Process → Completed) |
| Pharmacy     | Medicine inventory management |

## Registering New Users
Visit **/register** or click "Create an account" on the login page.
Select your role and fill in details. Admin can manage all users at /admin/users.

## Database
SQLite database (`hospital.db`) is auto-created on first run.
Delete `hospital.db` to reset all data.
=======
# hospital-management-system
>>>>>>> f5b7b9ad3c1b9657a286d69cc25e01e13b388aaf
