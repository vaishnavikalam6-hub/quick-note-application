from flask import Flask, render_template, request, jsonify, session, redirect
import sqlite3
import hashlib
import secrets

app = Flask(__name__)

app.secret_key = secrets.token_hex(32)

DATABASE = "database.db"


# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


# ---------------- SECURITY HELPERS ----------------

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return session["csrf_token"]


def check_csrf():
    token = request.headers.get("X-CSRF-Token")

    return token and token == session.get("csrf_token")


def logged_in():
    return "user_id" in session


# ---------------- HOME ----------------

@app.route("/")
def home():
    if logged_in():
        return redirect("/dashboard")

    return redirect("/login")


# ---------------- SIGN UP ----------------

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if logged_in():
        return redirect("/dashboard")

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            return render_template(
                "signup.html",
                error="Please fill all fields."
            )

        if len(username) < 3:
            return render_template(
                "signup.html",
                error="Username must be at least 3 characters."
            )

        if len(password) < 8:
            return render_template(
                "signup.html",
                error="Password must be at least 8 characters."
            )

        conn = get_db()

        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password))
            )

            conn.commit()
            conn.close()

            return redirect("/login")

        except sqlite3.IntegrityError:
            conn.close()

            return render_template(
                "signup.html",
                error="Username already exists."
            )

    return render_template("signup.html")


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if logged_in():
        return redirect("/dashboard")

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ? AND password = ?",
            (username, hash_password(password))
        ).fetchone()

        conn.close()

        if user:

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_hex(32)

            return redirect("/dashboard")

        return render_template(
            "login.html",
            error="Invalid username or password."
        )

    return render_template("login.html")


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
def dashboard():

    if not logged_in():
        return redirect("/login")

    return render_template(
        "dashboard.html",
        username=session["username"],
        csrf_token=csrf_token()
    )


# ---------------- GET NOTES ----------------

@app.route("/api/notes", methods=["GET"])
def get_notes():

    if not logged_in():
        return jsonify({"error": "Unauthorized"}), 401

    conn = get_db()

    notes = conn.execute(
        "SELECT id, content FROM notes WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()

    conn.close()

    return jsonify([dict(note) for note in notes])


# ---------------- SAVE NOTE ----------------

@app.route("/api/notes", methods=["POST"])
def save_note():

    if not logged_in():
        return jsonify({"error": "Unauthorized"}), 401

    if not check_csrf():
        return jsonify({"error": "Invalid request"}), 400

    data = request.get_json()

    if not data:
        return jsonify({"error": "Invalid data"}), 400

    content = data.get("content", "").strip()

    if not content:
        return jsonify({"error": "Note cannot be empty"}), 400

    conn = get_db()

    cursor = conn.execute(
        "INSERT INTO notes (user_id, content) VALUES (?, ?)",
        (session["user_id"], content)
    )

    note_id = cursor.lastrowid

    conn.commit()
    conn.close()

    return jsonify({
        "id": note_id,
        "content": content,
        "message": "Note saved successfully!"
    }), 201


# ---------------- DELETE NOTE ----------------

@app.route("/api/notes/<int:note_id>", methods=["DELETE"])
def delete_note(note_id):

    if not logged_in():
        return jsonify({"error": "Unauthorized"}), 401

    if not check_csrf():
        return jsonify({"error": "Invalid request"}), 400

    conn = get_db()

    cursor = conn.execute(
        "DELETE FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"])
    )

    conn.commit()

    deleted = cursor.rowcount > 0

    conn.close()

    if not deleted:
        return jsonify({"error": "Note not found"}), 404

    return jsonify({"message": "Note deleted successfully!"})


# ---------------- LOGOUT ----------------

@app.route("/logout", methods=["POST"])
def logout():

    if not logged_in():
        return redirect("/login")

    if not check_csrf():
        return "Invalid request", 400

    session.clear()

    return redirect("/login")


# ---------------- RUN ----------------

if __name__ == "__main__":
    init_db()
    app.run(debug=True)