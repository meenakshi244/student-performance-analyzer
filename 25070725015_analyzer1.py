"""
25070725015_analyzer.py — Student Performance Analyzer (Python + MySQL)
DBMS Project, II Year CSE (AIML), 2025-29
Irrinki Meenakshi Janaki · PRN 25070725015

Run:  python 25070725015_analyzer.py        (after running 25070725015_setup.sql)
Needs: pip install mysql-connector-python
"""

import mysql.connector
import csv, hashlib, datetime, os, getpass, secrets

# ════════════════════════════════════════════════════════════════════
# ── DATABASE CONNECTION ──
# ════════════════════════════════════════════════════════════════════

DB_CONFIG = {
    "host": os.environ.get("SPA_DB_HOST", "localhost"),
    "user": os.environ.get("SPA_DB_USER", "root"),
    "password": os.environ.get("SPA_DB_PASSWORD", "mmysql"),   # Change if needed
    "database": os.environ.get("SPA_DB_NAME", "spa_db"),
}

# Global session — populated on successful login
current_user = {"id": None, "username": None, "role": None, "student_id": None}

VALID_ROLES = ("admin", "faculty", "student")

# Passwords for the MySQL application users created from the Admin menu
MYSQL_APP_USERS = {
    "spa_admin":   "SpaAdmin@123",
    "spa_faculty": "SpaFaculty@123",
    "spa_student": "SpaStudent@123",
}


def get_connection():
    return mysql.connector.connect(**DB_CONFIG)


def run_query(sql, params=(), fetch=False, many=False):
    """Run one parameterized statement. Returns rows (fetch=True) or rowcount.
    Raises mysql.connector.Error so callers can show a context-specific message."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        if fetch:
            rows = cur.fetchall() if many else cur.fetchone()
            cols = [d[0] for d in cur.description] if cur.description else []
            return rows, cols
        conn.commit()
        return cur.rowcount, cur.lastrowid
    finally:
        conn.close()


# ════════════════════════════════════════════════════════════════════
# ── HELPERS (input + table printing) ──
# ════════════════════════════════════════════════════════════════════

def print_table(rows, headers):
    """Print rows as an aligned text table with column headers."""
    if not rows:
        print("  (no records found)")
        return
    str_rows = [["" if v is None else str(v) for v in r] for r in rows]
    widths = [max(len(str(h)), *(len(r[i]) for r in str_rows)) for i, h in enumerate(headers)]
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    print(line)
    print("| " + " | ".join(str(h).ljust(w) for h, w in zip(headers, widths)) + " |")
    print(line)
    for r in str_rows:
        print("| " + " | ".join(v.ljust(w) for v, w in zip(r, widths)) + " |")
    print(line)


def ask_text(prompt, allow_blank=False):
    while True:
        value = input(prompt).strip()
        if value or allow_blank:
            return value
        print("  ✗ This field cannot be empty.")


def ask_int(prompt):
    while True:
        value = input(prompt).strip()
        if value.isdigit():
            return int(value)
        print("  ✗ Please enter a positive whole number.")


def ask_marks(prompt, allow_blank=False):
    while True:
        value = input(prompt).strip()
        if allow_blank and value == "":
            return None
        try:
            marks = float(value)
            if 0 <= marks <= 100:
                return marks
        except ValueError:
            pass
        print("  ✗ Marks must be a number between 0 and 100.")


def pause():
    input("\nPress Enter to continue...")


# ════════════════════════════════════════════════════════════════════
# ── SECURITY: PASSWORD HASHING ──
# ════════════════════════════════════════════════════════════════════

def hash_password(password, salt=None):
    """Return 'salt$sha256(salt+password)'. A random 16-hex-char salt is made if none given."""
    if salt is None:
        salt = secrets.token_hex(8)
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return f"{salt}${digest}"


def verify_password(password, stored_hash):
    """Re-hash the typed password with the stored salt and compare in constant time."""
    try:
        salt, _ = stored_hash.split("$", 1)
    except ValueError:
        return False
    return secrets.compare_digest(hash_password(password, salt), stored_hash)


# ════════════════════════════════════════════════════════════════════
# ── AUDIT LOG ──
# ════════════════════════════════════════════════════════════════════

def log_audit(action, details=""):
    """Write one audit entry. Never raises — a logging failure must not crash the app."""
    try:
        run_query(
            "INSERT INTO audit_log (user_id, action, details) VALUES (%s, %s, %s)",
            (current_user["id"], action, str(details)[:255]),
        )
    except Exception as e:  # noqa: BLE001 — deliberately broad
        print(f"  (warning: audit log not written: {e})")


# ════════════════════════════════════════════════════════════════════
# ── LOGIN SYSTEM ──
# ════════════════════════════════════════════════════════════════════

def login(max_attempts=3):
    """Authenticate the user; fill current_user. Returns True on success."""
    print("\n" + "=" * 50)
    print("     STUDENT PERFORMANCE ANALYZER — LOGIN")
    print("=" * 50)
    for attempt in range(1, max_attempts + 1):
        username = ask_text("Username: ")
        password = getpass.getpass("Password: ")
        try:
            row, _ = run_query(
                "SELECT id, password_hash, role, is_active FROM users WHERE username = %s",
                (username,), fetch=True,
            )
        except mysql.connector.Error as e:
            print(f"  ✗ Database error during login: {e}")
            return False

        if row and verify_password(password, row[1]):
            user_id, _, role, is_active = row
            if not is_active:
                current_user["id"] = user_id
                log_audit("LOGIN_BLOCKED", f"Disabled account '{username}' tried to log in")
                current_user["id"] = None
                print("  ✗ This account is disabled. Contact the administrator.")
                return False
            current_user.update(id=user_id, username=username, role=role, student_id=None)
            if role == "student":
                try:
                    srow, _ = run_query("SELECT id FROM students WHERE user_id = %s",
                                        (user_id,), fetch=True)
                    current_user["student_id"] = srow[0] if srow else None
                except mysql.connector.Error as e:
                    print(f"  ✗ Could not load student profile: {e}")
            log_audit("LOGIN", f"User '{username}' logged in as {role}")
            print(f"\n  ✓ Welcome, {username}! Role: {role.upper()}")
            return True

        log_audit("LOGIN_FAILED", f"Failed login for username '{username}'")
        left = max_attempts - attempt
        print(f"  ✗ Invalid username or password. {left} attempt(s) left.")
    return False


def logout():
    log_audit("LOGOUT", f"User '{current_user['username']}' logged out")
    print(f"\n  Goodbye, {current_user['username']}!")
    for key in current_user:
        current_user[key] = None


# ════════════════════════════════════════════════════════════════════
# ── STUDENT CRUD ──
# ════════════════════════════════════════════════════════════════════

STUDENT_HEADERS = ["ID", "Name", "Department", "Marks", "User ID", "Enrolled At"]


def add_student():
    print("\n── Add Student ──")
    name = ask_text("Name: ")
    dept = ask_text("Department: ").upper()
    marks = ask_marks("Marks (0-100): ")
    try:
        _, new_id = run_query(
            "INSERT INTO students (name, department, marks) VALUES (%s, %s, %s)",
            (name, dept, marks),
        )
        log_audit("INSERT", f"Added student id={new_id} name='{name}' dept={dept} marks={marks}")
        print(f"  ✓ Student added with ID {new_id}.")
    except mysql.connector.Error as e:
        print(f"  ✗ Could not add student: {e}")


def view_students():
    print("\n── All Students ──")
    try:
        rows, _ = run_query(
            "SELECT id, name, department, marks, user_id, enrolled_at FROM students ORDER BY id",
            fetch=True, many=True,
        )
        print_table(rows, STUDENT_HEADERS)
        print(f"  Total: {len(rows)} student(s)")
    except mysql.connector.Error as e:
        print(f"  ✗ Could not fetch students: {e}")


def search_by_dept():
    print("\n── Search by Department ──")
    dept = ask_text("Department to search: ")
    try:
        rows, _ = run_query(
            "SELECT id, name, department, marks, user_id, enrolled_at FROM students "
            "WHERE LOWER(department) = LOWER(%s) ORDER BY id",
            (dept,), fetch=True, many=True,
        )
        print_table(rows, STUDENT_HEADERS)
    except mysql.connector.Error as e:
        print(f"  ✗ Search failed: {e}")


def get_student(student_id):
    row, _ = run_query("SELECT id, name, department, marks FROM students WHERE id = %s",
                       (student_id,), fetch=True)
    return row


def update_student():
    print("\n── Update Student ──")
    sid = ask_int("Student ID: ")
    try:
        row = get_student(sid)
        if not row:
            print(f"  ✗ No student with ID {sid}.")
            return
        print(f"  Current: {row[1]} | Dept: {row[2]} | Marks: {row[3]}")
        new_dept = ask_text("New department (blank = keep): ", allow_blank=True).upper() or row[2]
        new_marks = ask_marks("New marks (blank = keep): ", allow_blank=True)
        if new_marks is None:
            new_marks = row[3]
        run_query("UPDATE students SET department = %s, marks = %s WHERE id = %s",
                  (new_dept, new_marks, sid))
        log_audit("UPDATE", f"Student id={sid}: dept {row[2]}->{new_dept}, marks {row[3]}->{new_marks}")
        print("  ✓ Student updated.")
    except mysql.connector.Error as e:
        print(f"  ✗ Update failed: {e}")


def delete_student():
    print("\n── Delete Student (Admin) ──")
    if current_user["role"] != "admin":
        print("  ✗ Only an admin can delete students.")
        return
    sid = ask_int("Student ID: ")
    try:
        row = get_student(sid)
        if not row:
            print(f"  ✗ No student with ID {sid}.")
            return
        confirm = input(f"  Delete '{row[1]}' ({row[2]}, {row[3]})? Type YES to confirm: ").strip()
        if confirm != "YES":
            print("  Deletion cancelled.")
            return
        run_query("DELETE FROM students WHERE id = %s", (sid,))
        log_audit("DELETE", f"Deleted student id={sid} name='{row[1]}'")
        print("  ✓ Student deleted.")
    except mysql.connector.Error as e:
        print(f"  ✗ Delete failed: {e}")


def view_own_record():
    print("\n── My Record ──")
    if not current_user["student_id"]:
        print("  ✗ No student record is linked to your account.")
        return
    try:
        row, _ = run_query(
            "SELECT s.id, s.name, s.department, s.marks, g.grade, s.enrolled_at "
            "FROM students s JOIN v_student_grades g ON g.id = s.id "
            "WHERE s.user_id = %s",
            (current_user["id"],), fetch=True,
        )
        print_table([row] if row else [], ["ID", "Name", "Department", "Marks", "Grade", "Enrolled At"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not fetch your record: {e}")


# ════════════════════════════════════════════════════════════════════
# ── ANALYTICS ──
# ════════════════════════════════════════════════════════════════════

GRADE_SQL = (
    "SELECT SUM(CASE WHEN marks >= 90 THEN 1 ELSE 0 END) AS A, "
    "SUM(CASE WHEN marks >= 75 AND marks < 90 THEN 1 ELSE 0 END) AS B, "
    "SUM(CASE WHEN marks >= 60 AND marks < 75 THEN 1 ELSE 0 END) AS C, "
    "SUM(CASE WHEN marks >= 40 AND marks < 60 THEN 1 ELSE 0 END) AS D, "
    "SUM(CASE WHEN marks < 40 THEN 1 ELSE 0 END) AS F "
    "FROM students"
)


def dashboard():
    print("\n" + "═" * 50)
    print(f"  LIVE DASHBOARD   ({datetime.datetime.now():%d-%b-%Y %H:%M:%S})")
    print("═" * 50)
    try:
        s, _ = run_query(
            "SELECT COUNT(*), ROUND(AVG(marks),2), MAX(marks), MIN(marks), "
            "COUNT(DISTINCT department) FROM students", fetch=True)
        u, _ = run_query("SELECT COUNT(*), SUM(is_active) FROM users", fetch=True)
        g, _ = run_query(GRADE_SQL, fetch=True)
        top, _ = run_query("SELECT name, marks FROM students ORDER BY marks DESC LIMIT 1", fetch=True)
        print(f"  Students     : {s[0]:<8}  Departments : {s[4]}")
        print(f"  Average      : {s[1] if s[1] is not None else '-':<8}  Highest     : {s[2] if s[2] is not None else '-'}")
        print(f"  Lowest       : {s[3] if s[3] is not None else '-':<8}  Users       : {u[0]} ({u[1] or 0} active)")
        if top:
            print(f"  Topper       : {top[0]} ({top[1]})")
        total = s[0] or 1
        print("\n  Grade distribution")
        for label, count in zip("ABCDF", g):
            count = int(count or 0)
            print(f"   {label} │ {'█' * count:<20} {count} ({count * 100 / total:.0f}%)")
    except mysql.connector.Error as e:
        print(f"  ✗ Could not load dashboard: {e}")


def view_analytics():
    print("\n── Analytics ──")
    try:
        s, _ = run_query("SELECT COUNT(*), ROUND(AVG(marks),2), MAX(marks), MIN(marks) FROM students",
                         fetch=True)
        print_table([s], ["Total Students", "Average", "Highest", "Lowest"])
        g, _ = run_query(GRADE_SQL, fetch=True)
        print("\n  Grade distribution  (A ≥90, B 75-89, C 60-74, D 40-59, F <40)")
        print_table([[int(x or 0) for x in g]], ["A", "B", "C", "D", "F"])
        rows, _ = run_query(
            "SELECT department, COUNT(*), ROUND(AVG(marks),2), MAX(marks), MIN(marks) "
            "FROM students GROUP BY department ORDER BY department",
            fetch=True, many=True)
        print("\n  Department-wise statistics")
        print_table(rows, ["Department", "Count", "Average", "Highest", "Lowest"])
    except mysql.connector.Error as e:
        print(f"  ✗ Analytics failed: {e}")


def marks_distribution():
    print("\n── Marks Distribution Report ──")
    try:
        rows, _ = run_query(
            "SELECT grade, COUNT(*) FROM v_student_grades GROUP BY grade ORDER BY grade",
            fetch=True, many=True)
        counts = {grade: n for grade, n in rows}
        bands = [("A", "90 - 100"), ("B", "75 - 89"), ("C", "60 - 74"), ("D", "40 - 59"), ("F", "0 - 39")]
        print_table([[g, band, counts.get(g, 0)] for g, band in bands], ["Grade", "Marks Band", "Students"])
    except mysql.connector.Error as e:
        print(f"  ✗ Report failed: {e}")


def show_top_performers():
    print("\n── Top 3 Performers ──")
    try:
        rows, _ = run_query("SELECT name, department, marks FROM students ORDER BY marks DESC LIMIT 3",
                            fetch=True, many=True)
        print_table([[i, *r] for i, r in enumerate(rows, 1)], ["Rank", "Name", "Department", "Marks"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not fetch top performers: {e}")


def dept_leaderboard():
    print("\n── Department Leaderboard ──")
    try:
        rows, _ = run_query(
            "SELECT department, total, avg_marks, max_marks FROM v_dept_stats ORDER BY avg_marks DESC",
            fetch=True, many=True)
        print_table([[i, *r] for i, r in enumerate(rows, 1)],
                    ["Rank", "Department", "Students", "Average", "Highest"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not build leaderboard: {e}")


def leaderboard_menu():
    show_top_performers()
    dept_leaderboard()


def add_bonus_marks():
    print("\n── Add Bonus Marks ──")
    dept = ask_text("Department: ")
    bonus = ask_marks("Bonus marks to add (0-100): ")
    try:
        count, _ = run_query(
            "UPDATE students SET marks = LEAST(marks + %s, 100) WHERE LOWER(department) = LOWER(%s)",
            (bonus, dept))
        if count == 0:
            print(f"  No students changed in department '{dept}'.")
            return
        log_audit("UPDATE", f"Bonus +{bonus} to dept {dept.upper()} ({count} row(s), capped at 100)")
        print(f"  ✓ Bonus applied to {count} student(s) (capped at 100).")
    except mysql.connector.Error as e:
        print(f"  ✗ Bonus update failed: {e}")


def export_high_performers():
    print("\n── Export High Performers to CSV ──")
    threshold = ask_marks("Minimum marks to include (e.g. 75): ")
    filename = f"high_performers_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv"
    try:
        rows, cols = run_query(
            "SELECT id, name, department, marks, grade FROM v_student_grades "
            "WHERE marks >= %s ORDER BY marks DESC",
            (threshold,), fetch=True, many=True)
        if not rows:
            print("  No students at or above that mark.")
            return
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(cols)
            writer.writerows(rows)
        log_audit("EXPORT", f"Exported {len(rows)} student(s) with marks >= {threshold} to {filename}")
        print(f"  ✓ {len(rows)} record(s) written to {os.path.abspath(filename)}")
    except (mysql.connector.Error, OSError) as e:
        print(f"  ✗ Export failed: {e}")


# ════════════════════════════════════════════════════════════════════
# ── USER MANAGEMENT (Admin) ──
# ════════════════════════════════════════════════════════════════════

def create_user():
    print("\n── Create User Account ──")
    username = ask_text("New username: ")
    while True:
        password = getpass.getpass("Password (min 6 chars): ")
        if len(password) < 6:
            print("  ✗ Password too short.")
        elif password != getpass.getpass("Confirm password: "):
            print("  ✗ Passwords do not match.")
        else:
            break
    role = ""
    while role not in VALID_ROLES:
        role = ask_text("Role (admin/faculty/student): ").lower()

    student_fields = None
    if role == "student":
        student_fields = (ask_text("Student name: "), ask_text("Department: ").upper(),
                          ask_marks("Marks (0-100): "))

    # Both inserts in ONE transaction: a student user is never created without its record
    conn = None
    try:
        conn = get_connection()
        cur = conn.cursor()
        cur.execute("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
                    (username, hash_password(password), role))
        new_user_id = cur.lastrowid
        if student_fields:
            cur.execute("INSERT INTO students (name, department, marks, user_id) VALUES (%s, %s, %s, %s)",
                        (*student_fields, new_user_id))
        conn.commit()
        log_audit("INSERT", f"Created user '{username}' (id={new_user_id}, role={role})")
        print(f"  ✓ User '{username}' created with ID {new_user_id}.")
    except mysql.connector.Error as e:
        if conn:
            conn.rollback()
        msg = "username already exists" if e.errno == 1062 else str(e)
        print(f"  ✗ Could not create user: {msg}")
    finally:
        if conn:
            conn.close()


def list_users():
    print("\n── All Users ──")
    try:
        rows, _ = run_query(
            "SELECT id, username, role, IF(is_active, 'Active', 'Disabled'), created_at "
            "FROM users ORDER BY id", fetch=True, many=True)
        print_table(rows, ["ID", "Username", "Role", "Status", "Created At"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not list users: {e}")


def toggle_user():
    print("\n── Enable / Disable User ──")
    list_users()
    uid = ask_int("User ID to toggle: ")
    if uid == current_user["id"]:
        print("  ✗ You cannot disable your own account.")
        return
    try:
        row, _ = run_query("SELECT username, is_active FROM users WHERE id = %s", (uid,), fetch=True)
        if not row:
            print(f"  ✗ No user with ID {uid}.")
            return
        run_query("UPDATE users SET is_active = 1 - is_active WHERE id = %s", (uid,))
        new_state = "Disabled" if row[1] else "Active"
        log_audit("UPDATE", f"User '{row[0]}' (id={uid}) set to {new_state}")
        print(f"  ✓ '{row[0]}' is now {new_state}.")
    except mysql.connector.Error as e:
        print(f"  ✗ Toggle failed: {e}")


def create_mysql_users():
    """Create spa_admin / spa_faculty / spa_student MySQL accounts with role-based GRANTs.
    Identifiers cannot be parameterized, so only the fixed names from MYSQL_APP_USERS are used."""
    print("\n── Create MySQL Application Users ──")
    db = DB_CONFIG["database"]
    grants = {
        "spa_admin": [f"GRANT ALL PRIVILEGES ON {db}.* TO %s@'localhost'"],
        "spa_faculty": [
            f"GRANT SELECT, INSERT, UPDATE ON {db}.students TO %s@'localhost'",
            f"GRANT SELECT ON {db}.users TO %s@'localhost'",
            f"GRANT SELECT, INSERT ON {db}.audit_log TO %s@'localhost'",
            f"GRANT SELECT ON {db}.v_student_grades TO %s@'localhost'",
            f"GRANT SELECT ON {db}.v_dept_stats TO %s@'localhost'",
        ],
        "spa_student": [
            f"GRANT SELECT ON {db}.students TO %s@'localhost'",
            f"GRANT SELECT ON {db}.users TO %s@'localhost'",
            f"GRANT INSERT ON {db}.audit_log TO %s@'localhost'",
            f"GRANT SELECT ON {db}.v_student_grades TO %s@'localhost'",
            f"GRANT SELECT ON {db}.v_dept_stats TO %s@'localhost'",
        ],
    }
    conn = None
    try:
        conn = get_connection()
        cur = conn.cursor()
        for user, pwd in MYSQL_APP_USERS.items():
            cur.execute("DROP USER IF EXISTS %s@'localhost'", (user,))
            cur.execute("CREATE USER %s@'localhost' IDENTIFIED BY %s", (user, pwd))
            for stmt in grants[user]:
                cur.execute(stmt, (user,))
            print(f"  ✓ {user}@localhost created and granted")
        cur.execute("FLUSH PRIVILEGES")
        conn.commit()
        log_audit("GRANT", "Created MySQL users spa_admin, spa_faculty, spa_student")
        print("\n  Privilege summary:")
        print_table([
            ["spa_admin", "ALL PRIVILEGES on whole database"],
            ["spa_faculty", "SELECT/INSERT/UPDATE students (no DELETE), INSERT audit_log"],
            ["spa_student", "SELECT only on data, INSERT audit_log"],
        ], ["MySQL User", "Privileges"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not create MySQL users (connected account needs CREATE USER + GRANT OPTION): {e}")
    finally:
        if conn:
            conn.close()


def view_audit_log():
    print("\n── Audit Log (20 most recent) ──")
    try:
        rows, _ = run_query(
            "SELECT a.id, COALESCE(u.username, '-'), a.action, a.details, a.timestamp "
            "FROM audit_log a LEFT JOIN users u ON u.id = a.user_id "
            "ORDER BY a.timestamp DESC, a.id DESC LIMIT 20",
            fetch=True, many=True)
        print_table(rows, ["ID", "User", "Action", "Details", "Timestamp"])
    except mysql.connector.Error as e:
        print(f"  ✗ Could not read audit log: {e}")


# ════════════════════════════════════════════════════════════════════
# ── MENUS ──
# ════════════════════════════════════════════════════════════════════

def run_menu(title, options):
    """Generic menu loop. options = list of (label, function). '0' logs out."""
    while True:
        print("\n" + "─" * 50)
        print(f"  {title}  —  logged in as {current_user['username']}")
        print("─" * 50)
        for i, (label, _) in enumerate(options, 1):
            print(f"  {i:>2}. {label}")
        print("   0. Logout")
        choice = input("Choose an option: ").strip()
        if choice == "0":
            logout()
            return
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            try:
                options[int(choice) - 1][1]()
            except KeyboardInterrupt:
                print("\n  (cancelled)")
            pause()
        else:
            print("  ✗ Invalid choice.")


def menu_admin():   # Full access
    run_menu("ADMIN MENU", [
        ("Dashboard (live stats)", dashboard),
        ("Add Student", add_student),
        ("Update Student", update_student),
        ("Delete Student", delete_student),
        ("Search by Department", search_by_dept),
        ("View All Students", view_students),
        ("Analytics", view_analytics),
        ("Marks Distribution Report", marks_distribution),
        ("Top Performers / Leaderboard", leaderboard_menu),
        ("Add Bonus Marks", add_bonus_marks),
        ("Export High Performers to CSV", export_high_performers),
        ("Create User Account", create_user),
        ("List Users", list_users),
        ("Enable / Disable User", toggle_user),
        ("View Audit Log", view_audit_log),
        ("Create MySQL Application Users", create_mysql_users),
    ])


def menu_faculty():  # No delete / no user management
    run_menu("FACULTY MENU", [
        ("Dashboard (live stats)", dashboard),
        ("Add Student", add_student),
        ("Update Student", update_student),
        ("Search by Department", search_by_dept),
        ("View All Students", view_students),
        ("Analytics", view_analytics),
        ("Marks Distribution Report", marks_distribution),
        ("Top Performers / Leaderboard", leaderboard_menu),
        ("Add Bonus Marks", add_bonus_marks),
        ("Export High Performers to CSV", export_high_performers),
    ])


def menu_student():  # Read-only: own record + leaderboard
    run_menu("STUDENT MENU", [
        ("View My Record", view_own_record),
        ("Top Performers / Leaderboard", leaderboard_menu),
    ])


def main():
    try:
        if not login():
            return
        role = current_user["role"]
        if role == "admin":
            menu_admin()
        elif role == "faculty":
            menu_faculty()
        elif role == "student":
            menu_student()
    except (KeyboardInterrupt, EOFError):
        if current_user["id"]:
            logout()
        print("\nExiting.")


if __name__ == "__main__":
    main()
    if os.name == "nt" and getattr(__import__("sys"), "frozen", False):
        input("\nPress Enter to close...")   # keep the .exe console window open
