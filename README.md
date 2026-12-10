HOW TO RUN — Student Performance Analyzer
=========================================

1. Install MySQL 8 and Python 3.9+.
2. pip install mysql-connector-python
3. Create the database (run as root):
       mysql -u root -p < 25070725015_setup.sql
4. If your MySQL root password is not "mysql", edit DB_CONFIG at the top of 25070725015_analyzer.py.
5. Run:  python 25070725015_analyzer.py

Demo logins (created by 25070725015_setup.sql):
   admin    / admin123
   faculty1 / faculty123
   student1 / student123
   student2 / student123

Build the .exe (on Windows): double-click build_exe.bat -> dist\25070725015_spa.exe
