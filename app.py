from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)
app.secret_key = 'supersecretkey'  # можешь заменить на любую строку


# -----------------------------
# Подключение к базе данных
# -----------------------------
def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn


# -----------------------------
# Создание базы данных (если нет)
# -----------------------------
def init_db():
    if not os.path.exists('database.db'):
        conn = get_db_connection()
        conn.execute('''CREATE TABLE users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE,
                        password TEXT NOT NULL
                    )''')
        conn.commit()
        conn.close()
        print("✅ База данных создана успешно!")


# -----------------------------
# Главная страница (Dashboard)
# -----------------------------
@app.route('/')
def dashboard():
    if 'username' in session:
        return render_template('dashboard.html', username=session['username'])
    return redirect(url_for('login'))


# -----------------------------
# Страница входа
# -----------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username').strip()
        password = request.form.get('password').strip()

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password'], password):
            session['username'] = username
            flash('Вы успешно вошли!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Неверное имя пользователя или пароль', 'danger')
            return redirect(url_for('login'))

    return render_template('login.html')


# -----------------------------
# Страница регистрации
# -----------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username').strip()
        password = request.form.get('password').strip()
        confirm_password = request.form.get('confirm_password').strip()

        if password != confirm_password:
            flash('Пароли не совпадают!', 'danger')
            return redirect(url_for('register'))

        conn = get_db_connection()
        existing_user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if existing_user:
            flash('Такой пользователь уже существует.', 'danger')
            conn.close()
            return redirect(url_for('register'))

        hashed_password = generate_password_hash(password)
        conn.execute('INSERT INTO users (username, password) VALUES (?, ?)', (username, hashed_password))
        conn.commit()
        conn.close()

        flash('Регистрация успешна! Теперь войдите в систему.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


# -----------------------------
# Страница смены пароля
# -----------------------------
@app.route('/change_password', methods=['GET', 'POST'])
def change_password():
    if 'username' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        old_password = request.form.get('old_password')
        new_password = request.form.get('new_password')

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (session['username'],)).fetchone()

        if user and check_password_hash(user['password'], old_password):
            new_hashed = generate_password_hash(new_password)
            conn.execute('UPDATE users SET password = ? WHERE username = ?', (new_hashed, session['username']))
            conn.commit()
            conn.close()
            flash('Пароль успешно изменён!', 'success')
            return redirect(url_for('dashboard'))
        else:
            conn.close()
            flash('Неверный старый пароль.', 'danger')
            return redirect(url_for('change_password'))

    return render_template('change_password.html')


# -----------------------------
# Выход
# -----------------------------
@app.route('/logout')
def logout():
    session.pop('username', None)
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('login'))


# -----------------------------
# Запуск приложения
# -----------------------------
if __name__ == '__main__':
    init_db()
    app.run(debug=True)
