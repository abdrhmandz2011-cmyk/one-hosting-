"""التسجيل والأمان والنقاط والباقات."""
import os, re, time, secrets
from datetime import datetime, timedelta
from urllib.parse import urlparse
from flask import request, session, redirect, render_template, jsonify, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

PLANS = {'basic': ('الأساسية', 1, 1.0), 'pro': ('المحترف', 3, 1.8), 'max': ('الأقصى', 6, 3.0)}
DAYS = {1: 5, 7: 30, 30: 110, 90: 290}
HITS = {}

def price(plan, days): return round(DAYS[days] * PLANS[plan][2])
def is_hash(p): return str(p).startswith(('scrypt:', 'pbkdf2:'))
def check_pw(stored, given):
    if not stored or not given: return False
    return check_password_hash(stored, given) if is_hash(stored) else secrets.compare_digest(str(stored).encode(), given.encode())
def hash_all(users):
    for u in users.values():
        if u.get('password') and not is_hash(u['password']):
            u['password'] = generate_password_hash(u['password'])
def limited(key, n, window):
    now = time.time(); k = (key, request.remote_addr)
    HITS[k] = [t for t in HITS.get(k, []) if now - t < window]
    if len(HITS[k]) >= n: return True
    HITS[k].append(now); return False

def init(app, m):
    base, lock = m['BASE_DIR'], m['USERS_FILE_LOCK']
    load, save = m['load_users'], m['save_users']
    key = os.environ.pop('SECRET_KEY', '')
    if not key:
        path = os.path.join(base, '.secret_key')
        if not os.path.exists(path):
            with open(path, 'w') as f: f.write(secrets.token_hex(32))
        key = open(path).read().strip()
    app.secret_key = key
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config.update(SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SECURE=bool(os.getenv('RAILWAY_ENVIRONMENT')))
    # كلمة مرور الأدمن: من المتغير، أو عشوائية بدل الافتراضية 5555
    with lock:
        users = load(); env = os.environ.pop('ADMIN_PASSWORD', '')
        admin = users['admin']
        if env or check_pw(admin.get('password'), '5555'):
            new = env or secrets.token_urlsafe(10)
            for name in ('admin', 'Vps'):
                if name in users: users[name]['password'] = new
            if not env: print('ADMIN PASSWORD:', new, flush=True)
        save(users)

    @app.before_request
    def guard():
        if request.method not in ('GET', 'HEAD', 'OPTIONS') and request.endpoint != 'serve_site':
            origin = request.headers.get('Origin')
            if origin and urlparse(origin).netloc != request.host: abort(403)
        if request.path == '/api/create' and session.get('role') != 'admin': abort(403)
        sid = (request.view_args or {}).get('server_id')
        if sid and request.path.startswith('/api/'):
            ok, obj, code = m['_bot_request_allowed'](sid)
            if not ok: return obj, code
            body = request.get_json(silent=True) if request.is_json else {}
            body = body if isinstance(body, dict) else {}
            names = [f.filename for f in request.files.getlist('file')]
            for src in (request.args, request.form, body):
                names += [src.get(k) for k in ('filename', 'folder', 'old_name', 'new_name')]
            names += body.get('filenames') or []
            root = os.path.realpath(m['get_server_dir'](sid))
            for n in filter(None, names):
                p = os.path.realpath(os.path.join(root, str(n)))
                if p != root and not p.startswith(root + os.sep): abort(400)
        if request.endpoint == 'projects_page' and request.method == 'POST' and session.get('role') == 'user':
            exp = m['get_user_effective_expiry'](load(), session['user'])
            if not exp or exp < datetime.now(): return redirect('/account')

    @app.after_request
    def headers(r):
        r.headers['X-Content-Type-Options'] = 'nosniff'
        r.headers['Referrer-Policy'] = 'same-origin'
        if request.endpoint == 'serve_site':  # عزل مواقع المستخدمين عن جلسة اللوحة
            r.headers['Content-Security-Policy'] = 'sandbox allow-scripts allow-forms allow-popups'
        else:
            r.headers['X-Frame-Options'] = 'SAMEORIGIN'
        return r

    def start(name, role):
        session.clear(); session['user'] = name; session['role'] = role
        return redirect('/admin' if role == 'admin' else '/account')

    def login():
        error = None
        if request.method == 'POST':
            name = request.form.get('username', '').strip(); pw = request.form.get('password', '')
            if limited('login', 10, 300): error = 'محاولات كثيرة، انتظر 5 دقائق.'
            else:
                u = load().get(name)
                if u and check_pw(u.get('password'), pw):
                    return start('Vps', 'admin') if name in ('admin', 'Vps') else start(name, 'user')
                error = 'اسم المستخدم أو كلمة المرور غير صحيحة.'
        return render_template('auth.html', mode='login', error=error)
    app.view_functions['login'] = login

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        error = None
        if request.method == 'POST':
            name = request.form.get('username', '').strip(); pw = request.form.get('password', '')
            if not re.fullmatch(r'[A-Za-z0-9_]{3,24}', name): error = 'الاسم من 3 إلى 24 حرفاً إنجليزياً أو رقماً أو _'
            elif len(pw) < 8: error = 'كلمة المرور 8 أحرف على الأقل.'
            elif pw != request.form.get('confirm'): error = 'كلمتا المرور غير متطابقتين.'
            else:
                with lock:
                    users = load()
                    if name.lower() in (x.lower() for x in [*users, 'admin', 'vps']): error = 'هذا الاسم مستخدم.'
                    elif limited('register', 3, 86400): error = 'تجاوزت حد التسجيل لهذا اليوم.'
                    else:
                        users[name] = {'password': pw, 'role': 'user', 'servers': [], 'points': int(os.getenv('SIGNUP_BONUS', 0))}
                        save(users); return start(name, 'user')
        return render_template('auth.html', mode='register', error=error)

    def log(u, text):
        u['history'] = ([f"{datetime.now():%Y-%m-%d %H:%M}  {text}"] + u.get('history', []))[:20]

    @app.route('/account', methods=['GET', 'POST'])
    def account():
        if session.get('role') != 'user': return redirect('/login')
        name, msg, f = session['user'], None, request.form
        with lock:
            users = load(); u = users.get(name)
            if u is None: session.clear(); return redirect('/login')
            exp = m['get_user_effective_expiry'](users, name)
            left = max(timedelta(), exp - datetime.now()) if exp else timedelta()
            points = u.get('points', 0); action = f.get('action')
            if action == 'buy':
                plan, days = f.get('plan'), f.get('days', type=int)
                old = u.get('plan', 'basic')
                if plan not in PLANS or days not in DAYS: abort(400)
                if left and PLANS[plan][2] < PLANS[old][2]: msg = 'يمكن النزول لباقة أقل بعد انتهاء الحالية.'
                elif points < price(plan, days): msg = 'رصيدك لا يكفي. اشحن نقاطك أولاً.'
                else:
                    # عند الترقية تُحوَّل المدة المتبقية حسب فرق السعر
                    end = datetime.now() + left * (PLANS[old][2] / PLANS[plan][2]) + timedelta(days=days)
                    u['points'] = points - price(plan, days); u['plan'] = plan
                    log(u, f"باقة {PLANS[plan][0]} {days} يوم (-{price(plan, days)})")
                    m['sync_user_expiry'](users, name, end); m['restore_expired_user_projects'](users, name)
                    save(users); return redirect('/account')
            elif action == 'redeem':
                codes = u_codes = users['admin'].get('codes', {})
                code = f.get('code', '').strip().upper()
                if limited('redeem', 10, 600): msg = 'محاولات كثيرة، انتظر قليلاً.'
                elif code not in codes: msg = 'الكود غير صحيح أو مستخدم.'
                else:
                    value = u_codes.pop(code); u['points'] = points + value
                    log(u, f'شحن بكود (+{value})'); save(users); return redirect('/account')
            elif action == 'password':
                if not check_pw(u['password'], f.get('current', '')): msg = 'كلمة المرور الحالية خاطئة.'
                elif len(f.get('new', '')) < 8: msg = 'الجديدة 8 أحرف على الأقل.'
                else: u['password'] = f['new']; save(users); msg = 'تم تغيير كلمة المرور.'
        hours = int(left.total_seconds() // 3600)
        return render_template('account.html', name=name, u=u, msg=msg, plans=PLANS, days=DAYS, price=price,
                               left=divmod(hours, 24), active=bool(left), plan=PLANS.get(u.get('plan'), ('بدون',))[0])

    @app.route('/admin/points', methods=['GET', 'POST'])
    def admin_points():
        if session.get('role') != 'admin': return redirect('/login')
        msg = None
        with lock:
            users = load()
            if request.method == 'POST':
                n = request.form.get('amount', 0, type=int); name = request.form.get('username', '').strip()
                if not name and 0 < n <= 100000:
                    code = secrets.token_hex(5).upper()
                    users['admin'].setdefault('codes', {})[code] = n; msg = f'كود جديد بقيمة {n}: {code}'
                elif name in users and name != 'admin':
                    u = users[name]; u['points'] = max(0, u.get('points', 0) + n)
                    log(u, f'تعديل من الإدارة ({n:+})'); msg = f"رصيد {name}: {u['points']}"
                else: msg = 'تحقق من اسم المستخدم والقيمة.'
                save(users)
        return render_template('points.html', users={k: v for k, v in users.items() if k not in ('admin', 'Vps')},
                               codes=users['admin'].get('codes', {}), msg=msg)
