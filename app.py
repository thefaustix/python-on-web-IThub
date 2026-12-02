import os
import secrets

import mysql.connector
from mysql.connector import IntegrityError
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

dbconfig = {
    'host': os.environ.get('DB_HOST', '127.0.0.1'),
    'user': os.environ.get('DB_USER', 'root'),
    'password': os.environ.get('DB_PASSWORD', ''),
    'database': 'music_library',
    'charset': 'utf8mb4',
}


def get_connection():
    return mysql.connector.connect(**dbconfig)


@app.before_request
def check_form_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    if request.method == 'POST':
        if request.form.get('csrf_token') != session['csrf_token']:
            abort(400)


@app.route('/')
def index():
    return render_template('index.html', the_title='Music Library')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm', '')

        if not 3 <= len(username) <= 50:
            flash('Логин должен содержать от 3 до 50 символов.', 'error')
        elif not 8 <= len(password) <= 128:
            flash('Пароль должен содержать от 8 до 128 символов.', 'error')
        elif password != confirm:
            flash('Пароли не совпадают.', 'error')
        else:
            conn = get_connection()
            cursor = conn.cursor()
            try:
                _SQL = 'SELECT id FROM users WHERE username = %s'
                cursor.execute(_SQL, (username,))
                user = cursor.fetchone()

                if user is not None:
                    flash('Пользователь с таким логином уже существует.', 'error')
                else:
                    password_hash = generate_password_hash(password)
                    _SQL = 'INSERT INTO users (username, password_hash) VALUES (%s, %s)'
                    cursor.execute(_SQL, (username, password_hash))
                    conn.commit()
                    flash('Регистрация прошла успешно. Теперь войдите в аккаунт.', 'success')
                    return redirect(url_for('login'))
            except IntegrityError as error:
                conn.rollback()
                if error.errno != 1062:
                    raise
                flash('Пользователь с таким логином уже существует.', 'error')
            finally:
                cursor.close()
                conn.close()

    return render_template('register.html', the_title='Регистрация')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn = get_connection()
        cursor = conn.cursor()
        try:
            _SQL = 'SELECT id, username, password_hash FROM users WHERE username = %s'
            cursor.execute(_SQL, (username,))
            user = cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

        if user is not None and check_password_hash(user[2], password):
            session.clear()
            session['user_id'] = user[0]
            session['username'] = user[1]
            return redirect(url_for('collection'))
        flash('Неверный логин или пароль.', 'error')

    return render_template('login.html', the_title='Вход')


@app.route('/collection')
def collection():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    conn = get_connection()
    cursor = conn.cursor()
    try:
        _SQL = '''SELECT id, artist, title, genre FROM albums
                  WHERE user_id = %s ORDER BY id DESC'''
        cursor.execute(_SQL, (session['user_id'],))
        albums = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()
    return render_template('collection.html', the_title='Моя коллекция', albums=albums)


@app.route('/add', methods=['POST'])
def add_album():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    artist = request.form.get('artist', '').strip()
    title = request.form.get('title', '').strip()
    genre = request.form.get('genre', '').strip()
    if not artist or not title or not genre or max(len(artist), len(title), len(genre)) > 100:
        flash('Заполните все поля (не более 100 символов в каждом).', 'error')
        return redirect(url_for('collection'))

    conn = get_connection()
    cursor = conn.cursor()
    try:
        _SQL = '''INSERT INTO albums (user_id, artist, title, genre)
                  VALUES (%s, %s, %s, %s)'''
        cursor.execute(_SQL, (session['user_id'], artist, title, genre))
        conn.commit()
    finally:
        cursor.close()
        conn.close()
    flash('Альбом добавлен.', 'success')
    return redirect(url_for('collection'))


@app.route('/delete/<int:album_id>', methods=['POST'])
def delete_album(album_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    conn = get_connection()
    cursor = conn.cursor()
    try:
        _SQL = 'DELETE FROM albums WHERE id = %s AND user_id = %s'
        cursor.execute(_SQL, (album_id, session['user_id']))
        deleted = cursor.rowcount
        conn.commit()
    finally:
        cursor.close()
        conn.close()
    if deleted:
        flash('Альбом удалён.', 'success')
    else:
        flash('Альбом не найден.', 'error')
    return redirect(url_for('collection'))


@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run()
