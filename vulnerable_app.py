"""A DELIBERATELY VULNERABLE product search, used only to demonstrate the gateway.

The search builds its SQL query by pasting user input into a string, which is the
classic SQL injection mistake (CWE-89). Never write real code like this: use
parameterised queries, as server.py does for its own database.

Safety limits of this demo:
* The database is a fresh in-memory SQLite database created for every request.
  It holds only invented data and is thrown away afterwards, so an attack cannot
  change anything that persists or read any file on the computer.
* sqlite3's execute() runs a single statement, so stacked queries such as
  "; DROP TABLE" fail with an error instead of running.
* At most 50 rows are returned.
"""
import sqlite3

PRODUCTS = [(1, "Notebook", 3.50), (2, "Keyboard", 24.99), (3, "Monitor", 189.00),
            (4, "USB cable", 6.25), (5, "Desk lamp", 18.40), (6, "Webcam", 42.00)]
# Invented accounts. Storing plaintext passwords is itself a vulnerability; it is
# done here only so the impact of the injection is obvious in the demo.
USERS = [(1, "admin", "Adm1n!2026", "administrator"), (2, "ayesha", "sunflower42", "customer"),
         (3, "bilal", "qwerty-789", "customer"), (4, "sara", "letmein2026", "support")]


def _database():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
    """)
    db.executemany("INSERT INTO products VALUES(?,?,?)", PRODUCTS)
    db.executemany("INSERT INTO users VALUES(?,?,?,?)", USERS)
    return db


def search(term):
    """Search products by name. VULNERABLE: the term is concatenated into the SQL."""
    sql = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"
    db = _database()
    try:
        rows = [list(r) for r in db.execute(sql).fetchmany(50)]
        return {"sql": sql, "rows": rows, "error": None}
    except sqlite3.Error as e:  # errors are shown, as many badly built apps do
        return {"sql": sql, "rows": [], "error": f"Database error: {e}"}
    finally:
        db.close()
