from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = "medicore-secret-key-2025-hms"

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

ROLES = ['admin', 'doctor', 'receptionist', 'laboratory', 'pharmacy']

class User(UserMixin):
    def __init__(self, id, username, role, full_name=""):
        self.id = id
        self.username = username
        self.role = role
        self.full_name = full_name

@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return User(user['id'], user['username'], user['role'], user['full_name']) if user else None

def get_db():
    conn = sqlite3.connect("hospital.db", detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    return conn

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role not in roles:
                flash("Access denied: insufficient permissions.", "danger")
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        full_name TEXT DEFAULT '',
        email TEXT DEFAULT '',
        phone TEXT DEFAULT '',
        department TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        status TEXT DEFAULT 'Active')''')
    c.execute('''CREATE TABLE IF NOT EXISTS patients (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        age INTEGER,
        gender TEXT,
        phone TEXT DEFAULT '',
        address TEXT DEFAULT '',
        blood_group TEXT DEFAULT '',
        department TEXT,
        doctor TEXT,
        admitted_date TEXT,
        status TEXT DEFAULT 'Admitted')''')
    c.execute('''CREATE TABLE IF NOT EXISTS doctors (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        specialization TEXT,
        experience INTEGER,
        schedule TEXT,
        patients_today INTEGER DEFAULT 0,
        status TEXT DEFAULT 'Active')''')
    c.execute('''CREATE TABLE IF NOT EXISTS appointments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient TEXT,
        patient_id TEXT DEFAULT '',
        doctor TEXT,
        department TEXT,
        date TEXT,
        time TEXT,
        type TEXT,
        notes TEXT DEFAULT '',
        status TEXT DEFAULT 'Scheduled')''')
    c.execute('''CREATE TABLE IF NOT EXISTS billing (
        invoice_id TEXT PRIMARY KEY,
        patient TEXT,
        services TEXT,
        amount REAL,
        insurance REAL DEFAULT 0,
        net REAL,
        date TEXT,
        status TEXT DEFAULT 'Pending')''')
    c.execute('''CREATE TABLE IF NOT EXISTS laboratory (
        test_id TEXT PRIMARY KEY,
        patient TEXT,
        patient_id TEXT DEFAULT '',
        test_name TEXT,
        doctor TEXT,
        requested_date TEXT,
        result TEXT DEFAULT '',
        status TEXT DEFAULT 'Pending')''')
    c.execute('''CREATE TABLE IF NOT EXISTS pharmacy (
        name TEXT PRIMARY KEY,
        category TEXT,
        stock INTEGER DEFAULT 0,
        unit_price REAL,
        expiry TEXT,
        supplier TEXT,
        status TEXT DEFAULT 'In Stock')''')
    c.execute('''CREATE TABLE IF NOT EXISTS wards (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        ward_type TEXT,
        total_beds INTEGER NOT NULL,
        notes TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS emergency (
        case_id TEXT PRIMARY KEY,
        patient_name TEXT,
        age_gender TEXT,
        condition TEXT,
        priority TEXT,
        arrival_time TEXT,
        doctor TEXT,
        notes TEXT,
        current_status TEXT DEFAULT 'Under evaluation')''')
    if not c.execute("SELECT 1 FROM users WHERE username = 'admin'").fetchone():
        hashed = generate_password_hash("admin123", method='pbkdf2:sha256')
        c.execute("INSERT INTO users (username, password_hash, role, full_name, email) VALUES (?,?,?,?,?)",
                  ("admin", hashed, "admin", "System Administrator", "admin@medicore.com"))
    conn.commit()
    conn.close()

init_db()

@app.route('/')
@login_required
def index():
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], password):
            if user['status'] != 'Active':
                flash("Your account is inactive. Contact admin.", "danger")
                return redirect(url_for('login'))
            login_user(User(user['id'], user['username'], user['role'], user['full_name']))
            flash(f"Welcome, {user['full_name'] or user['username']}!", "success")
            return redirect(url_for('dashboard'))
        flash("Invalid username or password.", "danger")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
@login_required
def register():
    if current_user.role != 'admin':
        flash("Access denied. Only administrators can create new accounts.", "danger")
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username   = request.form.get('username', '').strip()
        password   = request.form.get('password', '')
        confirm    = request.form.get('confirm_password', '')
        role       = request.form.get('role', '')
        full_name  = request.form.get('full_name', '').strip()
        email      = request.form.get('email', '').strip()
        phone      = request.form.get('phone', '').strip()
        department = request.form.get('department', '').strip()
        if not username or not password or not role or not full_name:
            flash("All required fields must be filled.", "danger")
            return render_template('register.html', roles=ROLES)
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template('register.html', roles=ROLES)
        if role not in ROLES:
            flash("Invalid role selected.", "danger")
            return render_template('register.html', roles=ROLES)
        conn = get_db()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            conn.close()
            flash("Username already exists.", "danger")
            return render_template('register.html', roles=ROLES)
        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        conn.execute("INSERT INTO users (username, password_hash, role, full_name, email, phone, department) VALUES (?,?,?,?,?,?,?)",
                     (username, hashed, role, full_name, email, phone, department))
        conn.commit()
        conn.close()
        flash(f"Account created for {full_name}.", "success")
        return redirect(url_for('admin_users'))
    return render_template('register.html', roles=ROLES)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Logged out successfully.", "info")
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    c = conn.cursor()
    role = current_user.role
    today = datetime.now().strftime('%Y-%m-%d')

    if role == 'doctor':
        doctor_name = current_user.full_name
        my_patients    = c.execute("SELECT * FROM patients WHERE doctor = ? AND status != 'Discharged'", (doctor_name,)).fetchall()
        my_appointments= c.execute("SELECT * FROM appointments WHERE doctor = ? AND date >= ? ORDER BY date, time", (doctor_name, today)).fetchall()
        my_lab_tests   = c.execute("SELECT * FROM laboratory WHERE doctor = ? ORDER BY requested_date DESC LIMIT 20", (doctor_name,)).fetchall()
        conn.close()
        return render_template('dashboard_doctor.html', my_patients=my_patients, my_appointments=my_appointments, my_lab_tests=my_lab_tests)

    elif role == 'laboratory':
        pending_tests = c.execute("SELECT * FROM laboratory WHERE status != 'Completed' ORDER BY requested_date DESC").fetchall()
        all_tests     = c.execute("SELECT * FROM laboratory ORDER BY requested_date DESC LIMIT 50").fetchall()
        conn.close()
        return render_template('dashboard_lab.html', pending_tests=pending_tests, all_tests=all_tests)

    elif role == 'pharmacy':
        medicines = c.execute("SELECT * FROM pharmacy ORDER BY name").fetchall()
        low_stock = c.execute("SELECT COUNT(*) FROM pharmacy WHERE status='Low Stock'").fetchone()[0]
        expiring  = c.execute("SELECT COUNT(*) FROM pharmacy WHERE expiry <= ?",
                              ((datetime.now()+timedelta(days=30)).strftime('%Y-%m-%d'),)).fetchone()[0]
        conn.close()
        return render_template('dashboard_pharmacy.html', medicines=medicines, low_stock=low_stock, expiring=expiring)

    elif role == 'receptionist':
        patients     = c.execute("SELECT * FROM patients ORDER BY admitted_date DESC LIMIT 30").fetchall()
        today_appts  = c.execute("SELECT * FROM appointments WHERE date = ? ORDER BY time", (today,)).fetchall()
        doctors_list = c.execute("SELECT name, specialization FROM doctors WHERE status='Active' ORDER BY name").fetchall()
        conn.close()
        return render_template('dashboard_receptionist.html', patients=patients, today_appts=today_appts, doctors_list=doctors_list)

    else:  # admin
        total_patients   = c.execute("SELECT COUNT(*) FROM patients").fetchone()[0]
        occupied_beds    = c.execute("SELECT COUNT(*) FROM patients WHERE status NOT IN ('Discharged')").fetchone()[0]
        today_admissions = c.execute("SELECT COUNT(*) FROM patients WHERE admitted_date = ?", (today,)).fetchone()[0]
        today_completed  = c.execute("SELECT COUNT(*) FROM appointments WHERE date = ? AND status = 'Completed'", (today,)).fetchone()[0]
        total_users      = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        pending_tests    = c.execute("SELECT COUNT(*) FROM laboratory WHERE status != 'Completed'").fetchone()[0]
        revenue_labels, revenue_data = [], []
        for i in range(6, -1, -1):
            d = (datetime.now() - timedelta(days=i)).strftime('%Y-%m-%d')
            revenue_labels.append(d[5:])
            rev = c.execute("SELECT COALESCE(SUM(net), 0) FROM billing WHERE date = ?", (d,)).fetchone()[0]
            revenue_data.append(round(rev / 1000, 1))
        critical_count = c.execute("SELECT COUNT(*) FROM emergency WHERE priority = 'Red'").fetchone()[0]
        role_counts = {r: c.execute("SELECT COUNT(*) FROM users WHERE role=?", (r,)).fetchone()[0] for r in ROLES}
        conn.close()
        return render_template('dashboard.html',
            total_patients=total_patients, occupied_beds=occupied_beds,
            today_admissions=today_admissions, today_completed=today_completed,
            revenue_labels=revenue_labels, revenue_data=revenue_data,
            critical_count=critical_count, total_users=total_users,
            pending_tests=pending_tests, role_counts=role_counts)

@app.route('/patients', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'receptionist', 'doctor')
def patients():
    conn = get_db()
    if request.method == 'POST':
        pid = request.form.get('id')
        if pid:
            try:
                conn.execute('''INSERT OR REPLACE INTO patients
                    (id, name, age, gender, phone, address, blood_group, department, doctor, admitted_date, status)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                    (pid, request.form.get('name'), request.form.get('age') or None,
                     request.form.get('gender'), request.form.get('phone',''),
                     request.form.get('address',''), request.form.get('blood_group',''),
                     request.form.get('department'), request.form.get('doctor'),
                     request.form.get('admitted_date') or datetime.now().strftime('%Y-%m-%d'),
                     request.form.get('status','Admitted')))
                conn.commit()
                flash("Patient saved.", "success")
            except Exception as e:
                flash(f"Error: {e}", "danger")
    search = request.args.get('search','')
    if search:
        pts = conn.execute("SELECT * FROM patients WHERE name LIKE ? OR id LIKE ? ORDER BY admitted_date DESC",
                           (f'%{search}%', f'%{search}%')).fetchall()
    else:
        pts = conn.execute("SELECT * FROM patients ORDER BY admitted_date DESC").fetchall()
    conn.close()
    return render_template('patients.html', patients=pts, search=search)

@app.route('/patients/delete/<id>', methods=['POST'])
@login_required
@role_required('admin')
def delete_patient(id):
    conn = get_db()
    conn.execute("DELETE FROM patients WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash(f"Patient {id} deleted.", "success")
    return redirect(url_for('patients'))

@app.route('/doctors', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'receptionist')
def doctors():
    conn = get_db()
    if request.method == 'POST':
        did = request.form.get('id')
        if did:
            try:
                conn.execute('''INSERT OR REPLACE INTO doctors
                    (id, name, specialization, experience, schedule, patients_today, status)
                    VALUES (?,?,?,?,?,?,?)''',
                    (did, request.form.get('name'), request.form.get('specialization'),
                     request.form.get('experience') or 0, request.form.get('schedule'),
                     request.form.get('patients_today') or 0, request.form.get('status','Active')))
                conn.commit()
                flash("Doctor saved.", "success")
            except Exception as e:
                flash(f"Error: {e}", "danger")
    docs = conn.execute("SELECT * FROM doctors ORDER BY name").fetchall()
    conn.close()
    return render_template('doctors.html', doctors=docs)

@app.route('/doctors/delete/<id>', methods=['POST'])
@login_required
@role_required('admin')
def delete_doctor(id):
    conn = get_db()
    conn.execute("DELETE FROM doctors WHERE id = ?", (id,))
    conn.commit()
    conn.close()
    flash(f"Doctor {id} deleted.", "success")
    return redirect(url_for('doctors'))

@app.route('/appointments', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'receptionist', 'doctor')
def appointments():
    conn = get_db()
    if request.method == 'POST':
        try:
            conn.execute('''INSERT INTO appointments
                (patient, patient_id, doctor, department, date, time, type, notes, status)
                VALUES (?,?,?,?,?,?,?,?,?)''',
                (request.form.get('patient'), request.form.get('patient_id',''),
                 request.form.get('doctor'), request.form.get('department'),
                 request.form.get('date'), request.form.get('time'),
                 request.form.get('type','Consultation'), request.form.get('notes',''),
                 request.form.get('status','Scheduled')))
            conn.commit()
            flash("Appointment booked.", "success")
        except Exception as e:
            flash(f"Error: {e}", "danger")
    filter_date  = request.args.get('date','')
    if filter_date:
        appts = conn.execute("SELECT * FROM appointments WHERE date = ? ORDER BY time", (filter_date,)).fetchall()
    else:
        appts = conn.execute("SELECT * FROM appointments ORDER BY date DESC, time DESC").fetchall()
    doctors_list = conn.execute("SELECT name, specialization FROM doctors WHERE status='Active' ORDER BY name").fetchall()
    conn.close()
    return render_template('appointments.html', appointments=appts, doctors_list=doctors_list, filter_date=filter_date)

@app.route('/appointments/cancel/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'receptionist')
def cancel_appointment(id):
    conn = get_db()
    conn.execute("UPDATE appointments SET status='Cancelled' WHERE id=?", (id,))
    conn.commit(); conn.close()
    flash("Appointment cancelled.", "success")
    return redirect(url_for('appointments'))

@app.route('/appointments/complete/<int:id>', methods=['POST'])
@login_required
@role_required('admin', 'doctor', 'receptionist')
def complete_appointment(id):
    conn = get_db()
    conn.execute("UPDATE appointments SET status='Completed' WHERE id=?", (id,))
    conn.commit(); conn.close()
    flash("Appointment completed.", "success")
    return redirect(url_for('appointments'))

@app.route('/laboratory', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'laboratory', 'doctor')
def laboratory():
    conn = get_db()
    if request.method == 'POST':
        test_id = request.form.get('test_id')
        if test_id:
            try:
                conn.execute('''INSERT OR REPLACE INTO laboratory
                    (test_id, patient, patient_id, test_name, doctor, requested_date, result, status)
                    VALUES (?,?,?,?,?,?,?,?)''',
                    (test_id, request.form.get('patient'), request.form.get('patient_id',''),
                     request.form.get('test_name'), request.form.get('doctor'),
                     request.form.get('requested_date') or datetime.now().strftime('%Y-%m-%d'),
                     request.form.get('result',''), request.form.get('status','Pending')))
                conn.commit()
                flash("Lab test saved.", "success")
            except Exception as e:
                flash(f"Error: {e}", "danger")
    tests         = conn.execute("SELECT * FROM laboratory ORDER BY requested_date DESC").fetchall()
    patients_list = conn.execute("SELECT id, name FROM patients ORDER BY name").fetchall()
    doctors_list  = conn.execute("SELECT name FROM doctors ORDER BY name").fetchall()
    conn.close()
    return render_template('laboratory.html', tests=tests, patients_list=patients_list, doctors_list=doctors_list)

@app.route('/lab/update-status/<test_id>', methods=['POST'])
@login_required
@role_required('admin', 'laboratory')
def lab_update_status(test_id):
    status = request.form.get('status')
    result = request.form.get('result','')
    if status not in ['Pending', 'Under Process', 'Completed']:
        flash("Invalid status.", "danger")
        return redirect(url_for('laboratory'))
    conn = get_db()
    conn.execute("UPDATE laboratory SET status=?, result=? WHERE test_id=?", (status, result, test_id))
    conn.commit(); conn.close()
    flash(f"Test {test_id} → '{status}'.", "success")
    return redirect(request.referrer or url_for('laboratory'))

@app.route('/pharmacy', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'pharmacy')
def pharmacy():
    conn = get_db()
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        if name:
            try:
                conn.execute('''INSERT OR REPLACE INTO pharmacy
                    (name, category, stock, unit_price, expiry, supplier, status)
                    VALUES (?,?,?,?,?,?,?)''',
                    (name, request.form.get('category'), int(request.form.get('stock') or 0),
                     float(request.form.get('unit_price') or 0), request.form.get('expiry'),
                     request.form.get('supplier'), request.form.get('status','In Stock')))
                conn.commit()
                flash("Medicine saved.", "success")
            except Exception as e:
                flash(f"Error: {e}", "danger")
    meds = conn.execute("SELECT * FROM pharmacy ORDER BY name").fetchall()
    conn.close()
    return render_template('pharmacy.html', medicines=meds)

@app.route('/pharmacy/restock/<path:name>', methods=['POST'])
@login_required
@role_required('admin', 'pharmacy')
def pharmacy_restock(name):
    qty = int(request.form.get('qty', 50))
    conn = get_db()
    conn.execute("UPDATE pharmacy SET stock=stock+?, status='In Stock' WHERE name=?", (qty, name))
    conn.commit(); conn.close()
    flash(f"Restocked {name} (+{qty}).", "success")
    return redirect(url_for('pharmacy'))

@app.route('/billing', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'receptionist')
def billing():
    conn = get_db()
    if request.method == 'POST':
        amount    = float(request.form.get('amount', 0))
        insurance = float(request.form.get('insurance', 0))
        try:
            conn.execute('''INSERT INTO billing
                (invoice_id, patient, services, amount, insurance, net, date, status)
                VALUES (?,?,?,?,?,?,?,?)''',
                (request.form.get('invoice_id'), request.form.get('patient'),
                 request.form.get('services'), amount, insurance, amount-insurance,
                 request.form.get('date') or datetime.now().strftime('%Y-%m-%d'),
                 request.form.get('status','Pending')))
            conn.commit()
            flash("Invoice created.", "success")
        except Exception as e:
            flash(f"Error: {e}", "danger")
    invoices = conn.execute("SELECT * FROM billing ORDER BY date DESC").fetchall()
    conn.close()
    return render_template('billing.html', invoices=invoices)

@app.route('/billing/mark-paid/<invoice_id>', methods=['POST'])
@login_required
@role_required('admin', 'receptionist')
def mark_paid(invoice_id):
    conn = get_db()
    conn.execute("UPDATE billing SET status='Paid' WHERE invoice_id=?", (invoice_id,))
    conn.commit(); conn.close()
    flash(f"Invoice {invoice_id} marked as Paid.", "success")
    return redirect(url_for('billing'))

@app.route('/wards-beds', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'receptionist')
def wards_beds():
    conn = get_db()
    if request.method == 'POST':
        try:
            conn.execute("INSERT INTO wards (name, ward_type, total_beds, notes) VALUES (?,?,?,?)",
                         (request.form.get('ward_name'), request.form.get('ward_type'),
                          int(request.form.get('total_beds', 0)), request.form.get('notes')))
            conn.commit()
            flash("Ward added.", "success")
        except Exception as e:
            flash(f"Error: {e}", "danger")
    wards = conn.execute("SELECT * FROM wards ORDER BY name").fetchall()
    total_beds = conn.execute("SELECT SUM(total_beds) FROM wards").fetchone()[0] or 0
    conn.close()
    return render_template('wards_beds.html', wards=wards, total_beds=total_beds,
                           occupied_beds=0, available_beds=total_beds, occupancy_percent=0, icu_occupancy=0)

@app.route('/emergency', methods=['GET', 'POST'])
@login_required
@role_required('admin', 'doctor', 'receptionist')
def emergency():
    conn = get_db()
    if request.method == 'POST':
        case_id = request.form.get('case_id')
        if case_id:
            try:
                conn.execute('''INSERT OR REPLACE INTO emergency
                    (case_id, patient_name, age_gender, condition, priority, arrival_time, doctor, notes, current_status)
                    VALUES (?,?,?,?,?,?,?,?,?)''',
                    (case_id, request.form.get('patient_name'), request.form.get('age_gender'),
                     request.form.get('condition'), request.form.get('priority'),
                     request.form.get('arrival_time') or datetime.now().strftime('%Y-%m-%d %H:%M'),
                     request.form.get('doctor'), request.form.get('notes'),
                     request.form.get('current_status','Under evaluation')))
                conn.commit()
                flash("Emergency case registered.", "success")
            except Exception as e:
                flash(f"Error: {e}", "danger")
    cases          = conn.execute("SELECT * FROM emergency ORDER BY arrival_time DESC").fetchall()
    critical_count = conn.execute("SELECT COUNT(*) FROM emergency WHERE priority='Red'").fetchone()[0]
    urgent_count   = conn.execute("SELECT COUNT(*) FROM emergency WHERE priority='Orange'").fetchone()[0]
    stable_count   = conn.execute("SELECT COUNT(*) FROM emergency WHERE priority IN ('Yellow','Green')").fetchone()[0]
    conn.close()
    return render_template('emergency.html', emergency_cases=cases,
                           critical_count=critical_count, urgent_count=urgent_count,
                           stable_count=stable_count, discharged_today=0)

@app.route('/admin/users')
@login_required
@role_required('admin')
def admin_users():
    conn = get_db()
    users = conn.execute("SELECT * FROM users ORDER BY role, full_name").fetchall()
    conn.close()
    return render_template('admin_users.html', users=users)

@app.route('/admin/users/toggle/<int:uid>', methods=['POST'])
@login_required
@role_required('admin')
def toggle_user(uid):
    conn = get_db()
    user = conn.execute("SELECT status FROM users WHERE id=?", (uid,)).fetchone()
    if user:
        new_status = 'Inactive' if user['status'] == 'Active' else 'Active'
        conn.execute("UPDATE users SET status=? WHERE id=?", (new_status, uid))
        conn.commit()
        flash(f"User status → {new_status}.", "success")
    conn.close()
    return redirect(url_for('admin_users'))

@app.route('/admin/users/delete/<int:uid>', methods=['POST'])
@login_required
@role_required('admin')
def delete_user(uid):
    if uid == current_user.id:
        flash("Cannot delete your own account.", "danger")
        return redirect(url_for('admin_users'))
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit(); conn.close()
    flash("User deleted.", "success")
    return redirect(url_for('admin_users'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
