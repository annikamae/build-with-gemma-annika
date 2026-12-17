import sqlite3
from flask import Flask, request, render_template

app = Flask(__name__)

# Hardcoded secret
JWT_SECRET = "super-secret-jwt-key-12345"

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    # Vulnerable SQL Injection
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()

    if user:
        return "Welcome, " + username
    return "Invalid login"
