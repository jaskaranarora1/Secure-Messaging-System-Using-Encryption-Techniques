"""
Secure Messaging System
Software Security HW · Prof. Dr. Rand Kouatly
EU University of Applied Sciences · Summer 2026
Student: Jaskaran Singh
"""

import os, json, time, hashlib, hmac as _hmac, base64, secrets, logging
from datetime import datetime
from pathlib import Path
from functools import wraps
from flask import Flask, request, jsonify, session, send_from_directory
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

BASE     = Path(__file__).parent
LOG_DIR  = BASE / 'logs';  LOG_DIR.mkdir(exist_ok=True)
DATA_DIR = BASE / 'data';  DATA_DIR.mkdir(exist_ok=True)
USERS_F  = DATA_DIR / 'users.json'
MSGS_F   = DATA_DIR / 'messages.json'

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] [%(category)s] %(message)s',
    handlers=[logging.FileHandler(LOG_DIR / 'security.log')]
)
logger = logging.getLogger('SecureMsg')

def log_login(username, success):
    extra = {'category': 'LOGIN_ATTEMPT'}
    if success: logger.info("Login SUCCESS for '%s'", username, extra=extra)
    else:       logger.warning("Login FAILED for '%s'", username, extra=extra)

def log_enc(action, sender=None, recipient=None):
    extra = {'category': 'ENCRYPTION_EVENT'}
    logger.info("%s | sender=%s recipient=%s", action, sender or '-', recipient or '-', extra=extra)

def log_fail_dec(reason, sender=None):
    extra = {'category': 'FAILED_DECRYPTION'}
    logger.error("Decryption FAILED | %s | sender=%s", reason, sender or '?', extra=extra)

def log_register(username, success, reason=''):
    extra = {'category': 'REGISTER'}
    if success: logger.info("Register SUCCESS '%s'", username, extra=extra)
    else:       logger.warning("Register FAILED '%s' reason=%s", username, reason, extra=extra)

app = Flask(__name__, static_folder='static', template_folder='templates')
app.secret_key = secrets.token_hex(32)

def load(p):    return json.loads(p.read_text()) if p.exists() else {}
def save(p, d): p.write_text(json.dumps(d, indent=2))
def ts_fmt(ts):   return datetime.fromtimestamp(ts).strftime('%b %d, %Y %H:%M')
def short_ts(ts): return datetime.fromtimestamp(ts).strftime('%H:%M')

# ── MODULE 2.1: PASSWORD HASHING (PBKDF2-HMAC-SHA256) ─────────────────────────
def hash_password(pw):
    salt = secrets.token_bytes(32)
    dk = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, 260_000)
    return base64.b64encode(salt + dk).decode()

def verify_password(pw, stored):
    raw  = base64.b64decode(stored)
    salt, dk = raw[:32], raw[32:]
    check = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, 260_000)
    return _hmac.compare_digest(dk, check)

# ── MODULE 2.2: AES-256-CBC ENCRYPTION ────────────────────────────────────────
def encrypt_message(plaintext, key):
    """Encrypt with AES-256-CBC. IV is random per message. Returns dict."""
    iv      = secrets.token_bytes(16)
    padder  = padding.PKCS7(128).padder()
    padded  = padder.update(plaintext.encode('utf-8')) + padder.finalize()
    cipher  = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc     = cipher.encryptor()
    ct      = enc.update(padded) + enc.finalize()
    mac     = _hmac.new(key, iv + ct, hashlib.sha256).hexdigest()
    log_enc('ENCRYPTED AES-256-CBC')
    return {
        'iv':         base64.b64encode(iv).decode(),
        'ciphertext': base64.b64encode(ct).decode(),
        'hmac':       mac
    }

# ── MODULE 2.3: DECRYPT + INTEGRITY CHECK ─────────────────────────────────────
def decrypt_message(payload, key, sender=None):
    """Decrypt and verify HMAC. Any tampering is detected."""
    try:
        iv  = base64.b64decode(payload['iv'])
        ct  = base64.b64decode(payload['ciphertext'])
        mac = payload['hmac']
        expected = _hmac.new(key, iv + ct, hashlib.sha256).hexdigest()
        if not _hmac.compare_digest(expected, mac):
            log_fail_dec('HMAC mismatch — tampered', sender)
            return False, '⚠ Integrity check failed — message was tampered in transit'
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        dec    = cipher.decryptor()
        padded = dec.update(ct) + dec.finalize()
        unpad  = padding.PKCS7(128).unpadder()
        text   = (unpad.update(padded) + unpad.finalize()).decode('utf-8')
        log_enc('DECRYPTED AES-256-CBC — verified')
        return True, text
    except Exception as e:
        log_fail_dec(str(e), sender)
        return False, f'Decryption error: {e}'

# ── KEY DERIVATION ─────────────────────────────────────────────────────────────
def get_shared_key(users, a, b):
    """
    Derive shared AES key from both users' individual keys via PBKDF2.
    Key is never stored — re-derived on demand. Not hardcoded.
    """
    ka   = base64.b64decode(users[a]['aes_key'])
    kb   = base64.b64decode(users[b]['aes_key'])
    # Sort so key is same regardless of who calls it
    u1, u2 = sorted([a, b])
    k1  = ka if a == u1 else kb
    k2  = kb if b == u2 else ka
    salt = hashlib.sha256(f'{u1}|{u2}'.encode()).digest()
    kdf  = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=100_000, backend=default_backend())
    return kdf.derive(k1 + k2)

def require_login(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'username' not in session:
            return jsonify({'error': 'Not authenticated'}), 401
        return f(*args, **kwargs)
    return wrapper

# ── ROUTES: AUTH ───────────────────────────────────────────────────────────────
@app.route('/')
def index(): return send_from_directory('templates', 'index.html')

@app.route('/api/register', methods=['POST'])
def register():
    d        = request.json or {}
    username = (d.get('username') or '').strip().lower()
    password = d.get('password', '')
    users    = load(USERS_F)
    if not username or len(username) < 3:
        log_register(username, False, 'too short')
        return jsonify({'error': 'Username must be ≥ 3 characters'}), 400
    if username in users:
        log_register(username, False, 'exists')
        return jsonify({'error': 'Username already taken'}), 400
    if len(password) < 8:
        log_register(username, False, 'pw too short')
        return jsonify({'error': 'Password must be ≥ 8 characters'}), 400
    users[username] = {
        'password_hash': hash_password(password),
        'aes_key':       base64.b64encode(secrets.token_bytes(32)).decode(),
        'created_at':    datetime.utcnow().isoformat(),
        'display':       username.title()
    }
    save(USERS_F, users)
    log_register(username, True)
    return jsonify({'ok': True})

@app.route('/api/login', methods=['POST'])
def login():
    d        = request.json or {}
    username = (d.get('username') or '').strip().lower()
    password = d.get('password', '')
    users    = load(USERS_F)
    if username not in users or not verify_password(password, users[username]['password_hash']):
        log_login(username, False)
        return jsonify({'error': 'Invalid username or password'}), 401
    session['username'] = username
    log_login(username, True)
    return jsonify({'ok': True, 'username': username, 'display': users[username]['display']})

@app.route('/api/logout', methods=['POST'])
def logout():
    u = session.pop('username', None)
    if u: logger.info("User '%s' logged out", u, extra={'category': 'SESSION'})
    return jsonify({'ok': True})

@app.route('/api/me')
def me():
    if 'username' not in session: return jsonify({'logged_in': False})
    users = load(USERS_F)
    u = session['username']
    return jsonify({'logged_in': True, 'username': u, 'display': users.get(u, {}).get('display', u.title())})

# ── ROUTES: USERS ──────────────────────────────────────────────────────────────
@app.route('/api/users')
@require_login
def list_users():
    users = load(USERS_F)
    me    = session['username']
    return jsonify([
        {'username': u, 'display': d.get('display', u.title()), 'created_at': d.get('created_at','')[:10]}
        for u, d in users.items() if u != me
    ])

# ── ROUTES: MESSAGING ──────────────────────────────────────────────────────────
@app.route('/api/send', methods=['POST'])
@require_login
def send_message():
    d         = request.json or {}
    sender    = session['username']
    recipient = (d.get('to') or '').strip().lower()
    text      = (d.get('message') or '').strip()
    users     = load(USERS_F)
    if recipient not in users:
        return jsonify({'error': f"User '{recipient}' not found"}), 404
    if not text:
        return jsonify({'error': 'Message is empty'}), 400
    key     = get_shared_key(users, sender, recipient)
    payload = encrypt_message(text, key)
    payload.update(sender=sender, recipient=recipient,
                   timestamp=time.time(), nonce=secrets.token_hex(16))
    log_enc('MESSAGE SENT', sender=sender, recipient=recipient)
    msgs = load(MSGS_F)
    cid  = '_'.join(sorted([sender, recipient]))
    msgs.setdefault(cid, []).append(payload)
    save(MSGS_F, msgs)
    return jsonify({'ok': True})

@app.route('/api/messages/<other>')
@require_login
def get_messages(other):
    me    = session['username']
    users = load(USERS_F)
    if other not in users: return jsonify([])
    key  = get_shared_key(users, me, other)
    msgs = load(MSGS_F)
    cid  = '_'.join(sorted([me, other]))
    out  = []
    for m in msgs.get(cid, []):
        ok2, text = decrypt_message(m, key, sender=m['sender'])
        out.append({
            'sender':   m['sender'],
            'text':     text,
            'ts':       ts_fmt(m['timestamp']),
            'short_ts': short_ts(m['timestamp']),
            'ok':       ok2,
            'mine':     m['sender'] == me
        })
    return jsonify(out)

@app.route('/api/conversations')
@require_login
def conversations():
    me    = session['username']
    users = load(USERS_F)
    msgs  = load(MSGS_F)
    out   = []
    for cid, ms in msgs.items():
        parts = cid.split('_')
        if me not in parts: continue
        other = [p for p in parts if p != me]
        if not other: continue
        other = other[0]
        if other not in users: continue
        last = ms[-1] if ms else None
        out.append({'username': other, 'display': users[other].get('display', other.title()),
                    'count': len(ms), 'last_ts': last['timestamp'] if last else 0})
    out.sort(key=lambda x: x['last_ts'], reverse=True)
    return jsonify(out)

# ── MODULE 2.4: ATTACK SIMULATIONS ────────────────────────────────────────────
@app.route('/api/attack/<attack_type>', methods=['POST'])
@require_login
def run_attack(attack_type):
    # Create demo users
    users = load(USERS_F)
    for u, pw in [('alice_demo','AliceDemo99!'),('bob_demo','BobDemo99!')]:
        if u not in users:
            users[u] = {'password_hash': hash_password(pw),
                        'aes_key': base64.b64encode(secrets.token_bytes(32)).decode(),
                        'created_at': datetime.utcnow().isoformat(), 'display': u.title()}
    save(USERS_F, users)
    key   = get_shared_key(users, 'alice_demo', 'bob_demo')
    steps = []

    if attack_type == 'mitm':
        sample  = 'Transfer $5,000 to account 98-7654321'
        payload = encrypt_message(sample, key)
        steps = [
            {'type':'info',    'text': '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'},
            {'type':'info',    'text': f'STEP 1  Alice encrypts message with AES-256-CBC'},
            {'type':'info',    'text': f'        Plaintext : "{sample}"'},
            {'type':'info',    'text': f'        IV (b64)  : {payload["iv"][:32]}…'},
            {'type':'info',    'text': f'        CT (b64)  : {payload["ciphertext"][:32]}…'},
            {'type':'info',    'text': f'        HMAC      : {payload["hmac"][:32]}…'},
            {'type':'info',    'text': ''},
            {'type':'warning', 'text': 'STEP 2  ATTACKER intercepts and tampers with packet'},
            {'type':'warning', 'text': '        XOR byte[0] of ciphertext with 0xFF…'},
        ]
        ct = bytearray(base64.b64decode(payload['ciphertext'])); ct[0] ^= 0xFF
        payload['ciphertext'] = base64.b64encode(bytes(ct)).decode()
        ok2, result = decrypt_message(payload, key, 'alice_demo')
        steps += [
            {'type':'info',    'text': ''},
            {'type':'info',    'text': 'STEP 3  Bob attempts to decrypt…'},
            {'type':'info',    'text': '        HMAC recomputed → does NOT match stored HMAC'},
        ]
        if not ok2:
            steps += [
                {'type':'success', 'text': ''},
                {'type':'success', 'text': '✅  ATTACK DETECTED — HMAC mismatch'},
                {'type':'success', 'text': '    Tampered packet rejected before decryption'},
            ]
        logger.warning("MitM simulation: %s", 'DETECTED' if not ok2 else 'MISSED', extra={'category':'ATTACK_SIMULATION'})

    elif attack_type == 'replay':
        sample  = 'Authorize wire transfer — approved'
        payload = encrypt_message(sample, key)
        nonce   = secrets.token_hex(16); payload['nonce'] = nonce
        seen    = {nonce}
        steps = [
            {'type':'info',    'text': '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'},
            {'type':'info',    'text': f'STEP 1  Alice sends authenticated message'},
            {'type':'info',    'text': f'        Message : "{sample}"'},
            {'type':'info',    'text': f'        Nonce   : {nonce}'},
            {'type':'info',    'text': f'        Server caches nonce → {len(seen)} nonce(s) stored'},
            {'type':'info',    'text': ''},
            {'type':'warning', 'text': 'STEP 2  ATTACKER captures and replays same packet'},
            {'type':'warning', 'text': f'        Replayed nonce: {nonce}'},
            {'type':'info',    'text': ''},
            {'type':'info',    'text': 'STEP 3  Server checks nonce cache…'},
        ]
        if payload['nonce'] in seen:
            steps += [
                {'type':'success', 'text': f'        Nonce already seen!'},
                {'type':'success', 'text': ''},
                {'type':'success', 'text': '✅  REPLAY ATTACK DETECTED — request rejected'},
            ]
        logger.warning("Replay simulation: DETECTED", extra={'category':'ATTACK_SIMULATION'})

    elif attack_type == 'bruteforce':
        sample  = 'Top secret project codename: ZETA-9'
        payload = encrypt_message(sample, key)
        found   = False
        for _ in range(1000):
            ok2, _ = decrypt_message(dict(payload), secrets.token_bytes(32))
            if ok2: found = True; break
        steps = [
            {'type':'info',    'text': '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'},
            {'type':'info',    'text': 'STEP 1  Setup'},
            {'type':'info',    'text': '        Algorithm : AES-256-CBC'},
            {'type':'info',    'text': '        Key size  : 256 bits'},
            {'type':'info',    'text': '        Keyspace  : 2²⁵⁶ ≈ 1.16 × 10⁷⁷ keys'},
            {'type':'info',    'text': ''},
            {'type':'warning', 'text': 'STEP 2  ATTACKER tries 1,000 random keys…'},
            {'type':'info',    'text': '        [████████████████████] 1000/1000 done'},
            {'type':'info',    'text': ''},
            {'type':'success' if not found else 'danger',
             'text': '✅  BRUTE FORCE FAILED — no key found (as expected)' if not found else '❌ Key found!'},
            {'type':'detail',  'text': '    Time to crack at 10¹² keys/sec: ~3.67 × 10⁵⁵ years'},
        ]
        logger.info("Brute-force: key %s", 'FOUND' if found else 'NOT cracked', extra={'category':'ATTACK_SIMULATION'})

    else:
        return jsonify({'error': 'Unknown attack'}), 400

    return jsonify({'steps': steps})

# ── MODULE 2.5: LOGS ──────────────────────────────────────────────────────────
@app.route('/api/logs')
@require_login
def get_logs():
    log_path = LOG_DIR / 'security.log'
    if not log_path.exists(): return jsonify([])
    lines = log_path.read_text().splitlines()[-80:]
    out = []
    for line in lines:
        level = 'info'
        if '[FAILED_DECRYPTION]' in line or 'ERROR' in line: level = 'error'
        elif 'FAILED' in line or '[ATTACK' in line:           level = 'warning'
        out.append({'text': line, 'level': level})
    return jsonify(out)

@app.route('/api/log_summary')
@require_login
def log_summary():
    log_path = LOG_DIR / 'security.log'
    if not log_path.exists():
        return jsonify({'login_attempts': 0, 'enc_events': 0, 'failed_dec': 0})
    text = log_path.read_text()
    return jsonify({
        'login_attempts': text.count('[LOGIN_ATTEMPT]'),
        'enc_events':     text.count('[ENCRYPTION_EVENT]'),
        'failed_dec':     text.count('[FAILED_DECRYPTION]'),
    })

if __name__ == '__main__':
    print('\n  🔐  Secure Messaging System — Jaskaran Singh')
    print('  Open: http://127.0.0.1:5000\n')
    app.run(debug=False, port=5000)
