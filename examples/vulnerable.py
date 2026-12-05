# EXAMPLE — intentionally vulnerable code. Do NOT use in production.
# Used only to demonstrate the ARES scanner.
import hashlib
import os
import pickle
import random
import subprocess

PASSWORD = "admin123"  # SEC001 hardcoded secret
API_KEY = "AKIAIOSFODNN7EXAMPLE"  # SEC001 (contains EXAMPLE, demo value)

user_input = "test"
eval(user_input)  # SEC002
exec(user_input)  # SEC003
pickle.loads(b"data")  # SEC004
os.system("ls " + user_input)  # SEC005
subprocess.run("ls", shell=True)  # SEC006

query = "SELECT * FROM users WHERE id = " + user_input  # SEC007
print(query)
print(hashlib.md5(b"password").hexdigest())  # SEC008
print(random.randint(1, 10))  # SEC009
