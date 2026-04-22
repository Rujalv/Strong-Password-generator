from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import secrets
import string
import os

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ── Database Models ──

class User(db.Model):
    id         = db.Column(db.Integer,     primary_key=True)
    username   = db.Column(db.String(80),  unique=True, nullable=False)
    email      = db.Column(db.String(120), unique=True, nullable=False)
    password   = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime,    default=datetime.utcnow)
    passwords  = db.relationship('SavedPassword', backref='user', lazy=True)


class SavedPassword(db.Model):
    id         = db.Column(db.Integer,     primary_key=True)
    password   = db.Column(db.String(200), nullable=False)
    strength   = db.Column(db.String(20),  nullable=False)
    length     = db.Column(db.Integer,     nullable=False)
    encrypted  = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.DateTime,    default=datetime.utcnow)
    user_id    = db.Column(db.Integer,     db.ForeignKey('user.id'), nullable=False)


# ── Helper Functions ──

def generate_password(length, use_upper, use_lower,
                      use_digits, use_symbols):
    characters = ""
    if use_upper:   characters += string.ascii_uppercase
    if use_lower:   characters += string.ascii_lowercase
    if use_digits:  characters += string.digits
    if use_symbols: characters += string.punctuation

    if not characters:
        return None

    return ''.join(secrets.choice(characters) for i in range(length))


def check_strength(password):
    strength = 0
    if len(password) >= 12:                strength += 1
    if any(c.isupper() for c in password): strength += 1
    if any(c.islower() for c in password): strength += 1
    if any(c.isdigit() for c in password): strength += 1
    if any(c in string.punctuation
           for c in password):             strength += 1

    return {
        5: "VERY STRONG",
        4: "STRONG",
        3: "MEDIUM",
        2: "WEAK",
        1: "VERY WEAK"
    }.get(strength, "VERY WEAK")


def encrypt_password(password):
    # Simple XOR encryption for storage
    key        = "CyberSecurityKey"
    encrypted  = ""
    for i, char in enumerate(password):
        encrypted += chr(ord(char) ^ ord(key[i % len(key)]))
    return encrypted.encode('latin-1').hex()


def decrypt_password(encrypted_hex):
    key       = "CyberSecurityKey"
    encrypted = bytes.fromhex(encrypted_hex).decode('latin-1')
    decrypted = ""
    for i, char in enumerate(encrypted):
        decrypted += chr(ord(char) ^ ord(key[i % len(key)]))
    return decrypted


def get_recommendation(strength):
    recommendations = {
        "VERY STRONG": [
            "Excellent password! Store it in a password manager.",
            "Enable two-factor authentication for extra security.",
            "Never share this password with anyone.",
        ],
        "STRONG": [
            "Good password! Consider adding more symbols.",
            "Use a different password for each account.",
            "Change your passwords every 3 months.",
        ],
        "MEDIUM": [
            "Try increasing the password length to 16+ characters.",
            "Add uppercase and special symbols to strengthen it.",
            "Avoid using dictionary words in passwords.",
        ],
        "WEAK": [
            "Password is too weak! Increase length immediately.",
            "Mix uppercase, lowercase, numbers and symbols.",
            "Never use personal information in passwords.",
        ],
        "VERY WEAK": [
            "Very dangerous! Change this password immediately.",
            "Use at least 12 characters with mixed types.",
            "Consider using a password manager to generate strong passwords.",
        ]
    }
    return recommendations.get(strength, recommendations["WEAK"])


# ── Routes ──

@app.route('/')
def index():
    user = None
    if 'user_id' in session:
        user = User.query.get(session['user_id'])
    return render_template('index.html', user=user)


# User Registration
@app.route('/register', methods=['POST'])
def register():
    data     = request.get_json()
    username = data.get('username', '').strip()
    email    = data.get('email',    '').strip()
    password = data.get('password', '').strip()

    if not username or not email or not password:
        return jsonify({'error': 'All fields are required!'}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already exists!'}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Email already registered!'}), 400

    hashed = generate_password_hash(password)
    user   = User(username=username, email=email, password=hashed)
    db.session.add(user)
    db.session.commit()

    session['user_id']   = user.id
    session['username']  = user.username

    return jsonify({
        'success' : True,
        'message' : f'Welcome {username}!',
        'username': username
    })


# User Login
@app.route('/login', methods=['POST'])
def login():
    data     = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    user = User.query.filter_by(username=username).first()

    if not user or not check_password_hash(user.password, password):
        return jsonify({'error': 'Invalid username or password!'}), 401

    session['user_id']  = user.id
    session['username'] = user.username

    return jsonify({
        'success' : True,
        'message' : f'Welcome back {username}!',
        'username': username
    })


# User Logout
@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True})


# Generate Password
@app.route('/generate', methods=['POST'])
def generate():
    data        = request.get_json()
    length      = int(data.get('length',    16))
    use_upper   = bool(data.get('uppercase', True))
    use_lower   = bool(data.get('lowercase', True))
    use_digits  = bool(data.get('numbers',   True))
    use_symbols = bool(data.get('symbols',   True))

    password = generate_password(length, use_upper,
                                 use_lower, use_digits,
                                 use_symbols)

    if not password:
        return jsonify({'error': 'Select at least one option!'}), 400

    strength        = check_strength(password)
    recommendations = get_recommendation(strength)

    return jsonify({
        'password'       : password,
        'strength'       : strength,
        'length'         : len(password),
        'recommendations': recommendations,
        'time'           : datetime.now().strftime("%H:%M:%S")
    })


# Save Password
@app.route('/save_password', methods=['POST'])
def save_password():
    if 'user_id' not in session:
        return jsonify({'error': 'Please login to save passwords!'}), 401

    data     = request.get_json()
    password = data.get('password', '')
    strength = data.get('strength', '')

    encrypted = encrypt_password(password)

    saved = SavedPassword(
        password  = password,
        strength  = strength,
        length    = len(password),
        encrypted = encrypted,
        user_id   = session['user_id']
    )
    db.session.add(saved)
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Password saved securely!'
    })


# Dashboard
@app.route('/dashboard', methods=['GET'])
def dashboard():
    if 'user_id' not in session:
        return jsonify({'error': 'Please login first!'}), 401

    user      = User.query.get(session['user_id'])
    passwords = SavedPassword.query.filter_by(
        user_id=session['user_id']
    ).order_by(SavedPassword.created_at.desc()).all()

    strength_count = {
        'VERY STRONG': 0,
        'STRONG'     : 0,
        'MEDIUM'     : 0,
        'WEAK'       : 0,
        'VERY WEAK'  : 0
    }

    for p in passwords:
        if p.strength in strength_count:
            strength_count[p.strength] += 1

    return jsonify({
        'username'      : user.username,
        'email'         : user.email,
        'total_saved'   : len(passwords),
        'member_since'  : user.created_at.strftime("%Y-%m-%d"),
        'strength_count': strength_count,
        'passwords'     : [{
            'id'        : p.id,
            'password'  : p.password,
            'strength'  : p.strength,
            'length'    : p.length,
            'encrypted' : p.encrypted,
            'created_at': p.created_at.strftime("%Y-%m-%d %H:%M")
        } for p in passwords]
    })


# Delete Password
@app.route('/delete_password/<int:pwd_id>', methods=['DELETE'])
def delete_password(pwd_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Please login first!'}), 401

    password = SavedPassword.query.filter_by(
        id=pwd_id,
        user_id=session['user_id']
    ).first()

    if not password:
        return jsonify({'error': 'Password not found!'}), 404

    db.session.delete(password)
    db.session.commit()

    return jsonify({'success': True, 'message': 'Password deleted!'})


# Create tables
with app.app_context():
    db.create_all()


if __name__ == '__main__':
    from waitress import serve
    print("=" * 45)
    print("   Strong Password Generator")
    print("   Running on Windows")
    print("   Open: http://localhost:5000")
    print("=" * 45)
    serve(app, host='0.0.0.0', port=5000)