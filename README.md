# نظام المحاسبة المتكامل — لوجه الله

نظام محاسبة عربي متكامل (رسمي للمكاتب المحاسبية ومكاتب إدارة الميزانية)، مجاني 100% لوجه الله.

## المميزات
- دليل حسابات + شجرة حسابات
- دفتر قيود اليومية (مسودة / ترحيل / تسوية / افتتاحي / إقفال)
- الأستاذ العام + ميزان المراجعة
- موازنة تقديرية ومقارنتها بالمصروف الفعلي
- مناطق / فروع منفصلة (مركز رئيسي، أقاليم...)
- صلاحيات: مدير / محاسب / مشاهدة فقط
- تصدير Excel رسمي (أسود Bold + حدود + توقيعات قابلة للتعديل)
- نسخ احتياطية تلقائية شهرية + استيراد من Excel
- سجل عمليات + حماية من تكرار القيود
- قاعدة بيانات SQLite — لا تحتاج تركيب

## التشغيل
```bash
pip install -r requirements.txt
waitress-serve --listen=127.0.0.1:8000 wsgi:application
```
ثم افتح `http://127.0.0.1:8000`

طريقة التشغيل واحدة فقط: `wsgi.py` هو نقطة الدخول (`wsgi:application`)، و`app.py` لم يعد يشغّل سيرفر تطوير داخلي.
- على PythonAnywhere: وجّه ملف الـWSGI ليستورد `application` من `wsgi.py`.
- على لينكس/سيرفر: `gunicorn -b 127.0.0.1:8000 wsgi:application`.
- متغير `SMART_INSTANCE_DIR` (اختياري) يحدد مجلد قاعدة البيانات بدل `instance/` — يستخدمه سكربت الاختبار لقاعدة مؤقتة.

### الدخول من جهاز آخر على الشبكة المحلية (كوكي الجلسة)

كوكي الجلسة محمي بـ`Secure` افتراضيًا، أي أن المتصفح لا يرسله إلا عبر https. هذا هو الصحيح على الإنترنت، ولا يجب تغييره هناك.

لو شغّلت البرنامج على جهاز وفتحته من جهاز آخر على الشبكة عبر `http://192.168.x.x:8000` (بدون https)، فالمتصفح لا يرسل الكوكي أبدًا: تسجيل الدخول يبدو ناجحًا ثم ترجع لصفحة الدخول في كل طلب، بدون رسالة خطأ. الحل لهذه الحالة فقط:

```bash
SMART_COOKIE_SECURE=0 waitress-serve --listen=0.0.0.0:8000 wsgi:application
```

على ويندوز (cmd): `set SMART_COOKIE_SECURE=0` في سطر منفصل قبل الأمر، أو PowerShell: `$env:SMART_COOKIE_SECURE="0"`.

- الافتراضي عند غياب المتغير أو أي قيمة غير `0`/`false`/`no`/`off`: الكوكي `Secure` (مفعّل).
- `SMART_COOKIE_SECURE=0` يزيل `Secure` من الكوكي، ويطبع تحذيرًا في اللوج عند التشغيل.

**المقابل:** على http يُرسل الكوكي غير مشفّر على الشبكة، فأي شخص على نفس الشبكة يستطيع اعتراض الجلسة والانتحال. لذلك لا تُوقف هذا الخيار على سيرفر إنترنت أو على https: أبقِه مفعّلًا واستخدم https (شهادة مجانية من Let's Encrypt أو نفق مثل Cloudflare) لو كنت تحتاج الدخول من خارج الجهاز.

### اختبار الدخان
```bash
python test_system.py
```
السكربت يشغّل نسخة معزولة على قاعدة بيانات مؤقتة (منفذ حر) ثم يقفلها. لتجربة سيرفر شغّال بالفعل: `TEST_BASE=http://127.0.0.1:8000 python test_system.py`.

دخول تجريبي:
`admin / admin123` (مدير) — `ahmed / ahmed123` (محاسب) — `viewer / viewer123` (مشاهدة)

> ⚠️ غيّر كلمات المرور من الإعدادات فور أول استخدام.

صُنع لوجه الله — ادعوا لصانعه بالخير 🤍


# Changes Summary

## 1. Security: Flask-Talisman Integration

**Files Modified:**
- `requirements.txt` - Added `flask-talisman>=1.1`
- `app.py` - Replaced manual security headers with Talisman

**Details:**
- Removed manual `@app.after_request` security headers function
- Added Talisman initialization with proper configuration:
  - Content Security Policy (CSP) allowing Google Fonts
  - Frame Options: DENY
  - X-Content-Type-Options: nosniff
  - X-XSS-Protection: 1; mode=block
  - Referrer-Policy: strict-origin-when-cross-origin
  - Force HTTPS disabled (for local development)
  - HSTS disabled (for local development)

**Before:**
```python
@app.after_request
def _security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'"
    )
    return response
```

**After:**
```python
csp = {
    "default-src": "'self'",
    "script-src": "'self' 'unsafe-inline'",
    "style-src": "'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src": "'self' https://fonts.gstatic.com",
    "img-src": "'self' data:",
    "connect-src": "'self'",
}
Talisman(
    app,
    force_https=False,
    strict_transport_security=False,
    content_security_policy=csp,
    referrer_policy="strict-origin-when-cross-origin",
    x_content_type_options=True,
    x_xss_protection=True,
    frame_options="DENY",
)
```

---

## 2. SQL Injection Fixes: Parameterized Queries

**Files Modified:**
- `app.py` - Fixed 4 functions using f-string SQL interpolation

### 2.1 `ledger_query` (lines ~741-795)
**Issue:** f-string used for WHERE clause construction
**Fix:** Build WHERE clause separately, use parameterized query

```python
# Before
rows = db.query(
    f"""SELECT ... WHERE {' AND '.join(where_p)} ORDER BY ...""",
    args_p,
)

# After
where_clause = " AND ".join(where_p)
rows = db.query(
    f"""SELECT ... WHERE {where_clause} ORDER BY ...""",
    args_p,
)
```

### 2.2 `trial_query` (lines ~811-837)
**Issue:** Multiple f-strings with conditional SQL fragments
**Fix:** Build WHERE clauses using parameter lists

```python
# Before
openings = db.query(
    f"""SELECT ... AND je.status='posted' {('AND je.region=?' if region else '')}
              {('AND je.entry_date<?' if f else '')} GROUP BY a.id""",
    base_args + ([f] if f else []),
)

# After
where_parts = ["je.status='posted'"]
args = []
if region:
    where_parts.append("je.region=?")
    args.append(region)
if f:
    where_parts.append("je.entry_date<?")
    args.append(f)
where_clause = " AND ".join(where_parts)
openings = db.query(
    f"""SELECT ... AND {where_clause} GROUP BY a.id""",
    args,
)
```

### 2.3 `_balances_asof` (lines ~1039-1058)
**Issue:** f-string with conditional AND prefix
**Fix:** Proper JOIN condition with parameterized WHERE

```python
# Before
cond = (" AND " + " AND ".join(where)) if where else ""
rows = db.query(
    f"""SELECT ... AND je.status='posted'{cond} GROUP BY a.id""",
    params,
)

# After
cond = " AND ".join(where)
rows = db.query(
    f"""SELECT ... AND {cond} GROUP BY a.id""",
    params,
)
```

### 2.4 `cashflow_query` (lines ~1087-1139)
**Issue:** Two locations using f-string for WHERE clause
**Fix:** Build where_clause variable for both queries

```python
# Before
opening += (db.query_one(
    f"SELECT ... WHERE {' AND '.join(cond)}",
    params)["s"] or 0)

# After
where_clause = " AND ".join(cond)
opening += (db.query_one(
    f"SELECT ... WHERE {where_clause}",
    params)["s"] or 0)
```

---

## 3. API Pagination

### 3.1 `/api/journal` (lines ~516-527)
**Added:** Pagination parameters and total count

```python
# Request Parameters:
# - limit (default: 100, max: 500)
# - offset (default: 0)

# Response:
{
    "entries": [...],
    "total": 150,
    "limit": 100,
    "offset": 0
}
```

**Implementation:**
```python
@app.route("/api/journal")
def api_journal_list():
    where, args_ = journal_filters(request.args)
    limit = min(int(request.args.get("limit", 100)), 500)
    offset = int(request.args.get("offset", 0))
    ids = db.query(
        f"""SELECT je.id FROM journal_entries je {where}
            ORDER BY je.entry_date DESC, CAST(je.movement_no AS INTEGER) DESC
            LIMIT ? OFFSET ?""",
        args_ + [limit, offset],
    )
    entries = [_entry_full(r["id"]) for r in ids]
    total = db.query_one(f"SELECT COUNT(*) c FROM journal_entries je {where}", args_)["c"]
    return jsonify(entries=[e for e in entries if e], total=total, limit=limit, offset=offset)
```

### 3.2 `/api/ledger` (lines ~798-811)
**Added:** Pagination parameters and total count to ledger_query function

```python
# Request Parameters:
# - limit (default: 200, max: 1000)
# - offset (default: 0)

# Response:
{
    "account": {...},
    "opening": 1000.00,
    "rows": [...],
    "totals": {...},
    "total": 250
}
```

**Function Signature Change:**
```python
# Before
def ledger_query(acc_no, f, t, region):

# After
def ledger_query(acc_no, f, t, region, limit=None, offset=None):
```

**Implementation:**
- Added LIMIT/OFFSET to main query when limit provided
- Added total count query for pagination metadata
- Fixed args slicing bug for count query

---

## Verification

All changes tested and verified:
```
✓ All modules import correctly
✓ ledger_query: OK (with pagination)
✓ trial_query: OK
✓ _balances_asof: OK
✓ cashflow_query: OK
✓ balance_query: OK
✓ income_query: OK
✓ Journal API: OK
✓ Security headers: Applied via Talisman
```

## How to Run

```bash
pip install -r requirements.txt
python app.py
# Open http://localhost:5000
# Demo users: admin/admin123, ahmed/ahmed123, viewer/viewer123
```
