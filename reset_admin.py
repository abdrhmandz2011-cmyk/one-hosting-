import accounts, json

USERS_FILE = "users.json"

with open(USERS_FILE, "r", encoding="utf-8") as f:
    users = json.load(f)

# غيّر كلمة المرور هنا
NEW_PASSWORD = "asrom"

for name in ("admin", "Vps"):
    if name in users:
        users[name]["password"] = NEW_PASSWORD   # نص صريح مؤقتاً
        users[name]["role"] = "admin"

# هذه الدالة تشفّر كل كلمات المرور النصية تلقائياً (scrypt)
accounts.hash_all(users)

with open(USERS_FILE, "w", encoding="utf-8") as f:
    json.dump(users, f, indent=4, ensure_ascii=False)

print("✅ تم تعيين كلمة المرور الجديدة لكل من admin و Vps")