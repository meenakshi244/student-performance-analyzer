-- =====================================================================
--  25070725015_setup.sql  —  Student Performance Analyzer (SPA) database setup
--  Irrinki Meenakshi Janaki · PRN 25070725015
--  DBMS Project, II Year CSE (AIML), 2025-29
--  Run as root:   mysql -u root -p < 25070725015_setup.sql
--  Tested on MySQL 8.0+ (CHECK constraints need 8.0.16+) and MariaDB 10.6+
-- =====================================================================

-- ── 1. DATABASE ─────────────────────────────────────────────────────
DROP DATABASE IF EXISTS spa_db;
CREATE DATABASE spa_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;          -- *_ci = case-insensitive comparisons
USE spa_db;

-- ── 2. TABLES ───────────────────────────────────────────────────────

-- Login accounts for all three roles
CREATE TABLE users (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    username       VARCHAR(50)  COLLATE utf8mb4_bin NOT NULL UNIQUE,   -- usernames are case-sensitive
    password_hash  VARCHAR(255) NOT NULL,                              -- format: salt$sha256hex
    role           VARCHAR(10)  NOT NULL,
    is_active      TINYINT(1)   NOT NULL DEFAULT 1,
    created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_users_role   CHECK (role IN ('admin', 'faculty', 'student')),
    CONSTRAINT chk_users_active CHECK (is_active IN (0, 1))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- Student academic records (one optional login per student)
CREATE TABLE students (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    name         VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    department   VARCHAR(50)  COLLATE utf8mb4_unicode_ci NOT NULL,     -- 'cse' = 'CSE' in WHERE
    marks        DECIMAL(5,2) NOT NULL DEFAULT 0,
    user_id      INT NULL UNIQUE,
    enrolled_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_students_marks CHECK (marks BETWEEN 0 AND 100),
    CONSTRAINT fk_students_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- Every data-changing action and login/logout event
CREATE TABLE audit_log (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT NULL,                                 -- NULL for failed logins of unknown users
    action     VARCHAR(30)  NOT NULL,
    details    VARCHAR(255) NULL,
    timestamp  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE INDEX idx_students_dept ON students(department);
CREATE INDEX idx_audit_time    ON audit_log(timestamp);

-- ── 3. SAMPLE DATA ──────────────────────────────────────────────────
-- Password hash = salt + '$' + SHA-256(salt + password), same scheme as hash_password() in Python.
-- Demo logins:  admin / admin123   faculty1 / faculty123   student1 / student123   student2 / student123
INSERT INTO users (username, password_hash, role) VALUES
 ('admin',    CONCAT('a1b2c3d4e5f60718', '$', SHA2(CONCAT('a1b2c3d4e5f60718', 'admin123'),   256)), 'admin'),
 ('faculty1', CONCAT('0f1e2d3c4b5a6978', '$', SHA2(CONCAT('0f1e2d3c4b5a6978', 'faculty123'), 256)), 'faculty'),
 ('student1', CONCAT('9a8b7c6d5e4f3021', '$', SHA2(CONCAT('9a8b7c6d5e4f3021', 'student123'), 256)), 'student'),
 ('student2', CONCAT('1122334455667788', '$', SHA2(CONCAT('1122334455667788', 'student123'), 256)), 'student');

INSERT INTO students (name, department, marks, user_id) VALUES
 ('Aarav Sharma',   'CSE',  92.00, 3),
 ('Diya Patel',     'AIML', 88.50, 4),
 ('Rohan Verma',    'CSE',  67.00, NULL),
 ('Ananya Iyer',    'AIML', 95.00, NULL),
 ('Kabir Singh',    'ECE',  54.00, NULL),
 ('Meera Nair',     'ECE',  78.00, NULL),
 ('Vikram Rao',     'MECH', 35.50, NULL),
 ('Sneha Kulkarni', 'AIML', 72.00, NULL),
 ('Arjun Mehta',    'CSE',  81.00, NULL),
 ('Isha Reddy',     'MECH', 46.00, NULL);

INSERT INTO audit_log (user_id, action, details) VALUES
 (1, 'SETUP', 'Database created and seeded by 25070725015_setup.sql');

-- ── 4. VIEWS ────────────────────────────────────────────────────────

-- Each student with a letter grade computed by CASE
CREATE OR REPLACE VIEW v_student_grades AS
SELECT id, name, department, marks,
       CASE WHEN marks >= 90 THEN 'A'
            WHEN marks >= 75 THEN 'B'
            WHEN marks >= 60 THEN 'C'
            WHEN marks >= 40 THEN 'D'
            ELSE 'F' END AS grade
FROM students;

-- Department-level statistics (used for the leaderboard)
CREATE OR REPLACE VIEW v_dept_stats AS
SELECT department,
       COUNT(*)              AS total,
       ROUND(AVG(marks), 2)  AS avg_marks,
       MAX(marks)            AS max_marks,
       MIN(marks)            AS min_marks
FROM students
GROUP BY department;

-- User list without password hashes (safe to expose)
CREATE OR REPLACE VIEW v_users_public AS
SELECT id, username, role, is_active, created_at FROM users;

-- ── 5. MYSQL APPLICATION USERS + GRANTS ─────────────────────────────
-- (The Python app can also (re)create these from the Admin menu.)
DROP USER IF EXISTS 'spa_admin'@'localhost';
DROP USER IF EXISTS 'spa_faculty'@'localhost';
DROP USER IF EXISTS 'spa_student'@'localhost';

CREATE USER 'spa_admin'@'localhost'   IDENTIFIED BY 'SpaAdmin@123';
CREATE USER 'spa_faculty'@'localhost' IDENTIFIED BY 'SpaFaculty@123';
CREATE USER 'spa_student'@'localhost' IDENTIFIED BY 'SpaStudent@123';

-- Admin: full control of the application database only
GRANT ALL PRIVILEGES ON spa_db.* TO 'spa_admin'@'localhost';

-- Faculty: read/insert/update students (no DELETE), read users, write audit entries
GRANT SELECT, INSERT, UPDATE ON spa_db.students         TO 'spa_faculty'@'localhost';
GRANT SELECT                 ON spa_db.users            TO 'spa_faculty'@'localhost';
GRANT SELECT, INSERT         ON spa_db.audit_log        TO 'spa_faculty'@'localhost';
GRANT SELECT                 ON spa_db.v_student_grades TO 'spa_faculty'@'localhost';
GRANT SELECT                 ON spa_db.v_dept_stats     TO 'spa_faculty'@'localhost';

-- Student: read-only on data, may only append to the audit log (login/logout)
GRANT SELECT          ON spa_db.students         TO 'spa_student'@'localhost';
GRANT SELECT          ON spa_db.users            TO 'spa_student'@'localhost';
GRANT INSERT          ON spa_db.audit_log        TO 'spa_student'@'localhost';
GRANT SELECT          ON spa_db.v_student_grades TO 'spa_student'@'localhost';
GRANT SELECT          ON spa_db.v_dept_stats     TO 'spa_student'@'localhost';

FLUSH PRIVILEGES;
