# -*- coding: utf-8 -*-
"""ملف تشغيل للنشر على استضافة سحابية (PythonAnywhere / gunicorn / waitress)

يعمل مع متغير SMART_BASE للمجلد الذي يحتوي app.py
على PythonAnywhere يكون افتراضيا /home/<username>/SmartAccounting

التشغيل محليًا أو على سيرفر:
    waitress-serve --listen=127.0.0.1:8000 wsgi:application
    gunicorn -b 127.0.0.1:8000 wsgi:application
"""
import os
import sys

BASE = os.environ.get(
    "SMART_BASE",
    os.path.join(os.getenv("HOME", ""), "SmartAccounting"),
)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import database as db

db.init_db()

from app import app as application  # noqa: E402
