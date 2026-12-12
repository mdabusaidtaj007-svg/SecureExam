import streamlit as st
import sqlite3, os, json, hashlib, secrets, math, time
from datetime import datetime
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

DB = "secureexam.db"
STORE = "encrypted_storage"
os.makedirs(STORE, exist_ok=True)
st.set_page_config(page_title="SecureExam | Cryptography Lab", page_icon="🔐", layout="wide")

# -------------------- Database --------------------
def db():
    con = sqlite3.connect(DB, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = db()
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, role TEXT,
        salt BLOB, password_hash BLOB, private_blob BLOB,
        rsa_n TEXT, rsa_e TEXT, eg_p TEXT, eg_g TEXT, eg_y TEXT, eg_x_blob BLOB
    )""")
    con.execute("""CREATE TABLE IF NOT EXISTS papers(
        id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, teacher_id INTEGER,
        controller_id INTEGER, created_at TEXT, encrypted_path TEXT,
        nonce BLOB, tag BLOB, encrypted_aes_key TEXT,
        original_hash TEXT, signature_r TEXT, signature_s TEXT,
        sender_name TEXT, status TEXT DEFAULT 'Pending'
    )""")
    con.commit()
    con.close()

# -------------------- Number theory: RSA --------------------
def is_probable_prime(n, rounds=16):
    if n < 2: return False
    small = [2,3,5,7,11,13,17,19,23,29,31,37]
    for p in small:
        if n == p: return True
        if n % p == 0: return False
    d, s = n-1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n-3) + 2
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for __ in range(s-1):
            x = pow(x, 2, n)
            if x == n-1: break
        else:
            return False
    return True

def generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(candidate): return candidate

def egcd(a, b):
    if b == 0: return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def mod_inverse(a, m):
    g, x, _ = egcd(a, m)
    if g != 1: raise ValueError("Modular inverse does not exist")
    return x % m

def generate_rsa(bits=2048):
    p = generate_prime(bits//2)
    q = generate_prime(bits//2)
    while q == p: q = generate_prime(bits//2)
    n = p*q
    phi = (p-1)*(q-1)
    e = 65537
    d = mod_inverse(e, phi)
    return {"n":n, "e":e, "d":d, "p":p, "q":q}

def rsa_decrypt_crt(c, key):
    p, q, d = key["p"], key["q"], key["d"]
    dp, dq = d % (p-1), d % (q-1)
    qinv = mod_inverse(q, p)
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    h = (qinv * (m1-m2)) % p
    return m2 + h*q

# -------------------- ElGamal signature --------------------
def generate_elgamal(bits=256):
    p = generate_prime(bits)
    g = 2
    x = secrets.randbelow(p-3) + 2
    y = pow(g, x, p)
    return {"p":p, "g":g, "x":x, "y":y}

def elgamal_sign(message_hash, key):
    p, g, x = key["p"], key["g"], key["x"]
    h = int(message_hash, 16) % (p-1)
    while True:
        k = secrets.randbelow(p-2) + 1
        if math.gcd(k, p-1) == 1: break
    r = pow(g, k, p)
    s = (mod_inverse(k, p-1) * (h - x*r)) % (p-1)
    return r, s

def elgamal_verify(message_hash, r, s, p, g, y):
    if not (0 < r < p and 0 < s < p-1): return False
    h = int(message_hash, 16) % (p-1)
    left = (pow(y, r, p) * pow(r, s, p)) % p
    right = pow(g, h, p)
    return left == right

# -------------------- Password-protected private keys --------------------
def derive_password_key(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000, dklen=32)

def protect_private(data, password, salt):
    key = derive_password_key(password, salt)
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(json.dumps(data).encode())
    return nonce + tag + ciphertext

def unprotect_private(blob, password, salt):
    key = derive_password_key(password, salt)
    nonce, tag, ciphertext = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    raw = cipher.decrypt_and_verify(ciphertext, tag)
    return json.loads(raw.decode())

def register_user(name, password, role):
    con = db()
    if con.execute("SELECT id FROM users WHERE name=?", (name,)).fetchone():
        con.close()
        return False, "This username already exists."
    with st.spinner("Generating RSA keys with Miller–Rabin. This may take a little time..."):
        rsa = generate_rsa(2048)
        eg = generate_elgamal(256) if role == "Teacher" else None
    salt = get_random_bytes(16)
    password_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000)
    private = {"rsa_d":str(rsa["d"]), "rsa_p":str(rsa["p"]), "rsa_q":str(rsa["q"])}
    if eg: private.update({"eg_x":str(eg["x"])})
    blob = protect_private(private, password, salt)
    con.execute("""INSERT INTO users(name,role,salt,password_hash,private_blob,rsa_n,rsa_e,eg_p,eg_g,eg_y)
        VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (name, role, salt, password_hash, blob, str(rsa["n"]), str(rsa["e"]),
         str(eg["p"]) if eg else None, str(eg["g"]) if eg else None, str(eg["y"]) if eg else None))
    con.commit()
    con.close()
    return True, "Account and cryptographic keys created successfully."

def login_user(name, password):
    con = db()
    row = con.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
    con.close()
    if not row: return None, "Account not found."
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), row["salt"], 200000)
    if not secrets.compare_digest(check, row["password_hash"]):
        return None, "Incorrect password."
    try:
        private = unprotect_private(row["private_blob"], password, row["salt"])
    except Exception:
        return None, "Could not unlock private key."
    user = dict(row)
    user["private"] = private
    return user, "Login successful."

# -------------------- Paper encryption --------------------
def encrypt_paper(file_bytes, controller, teacher):
    digest = hashlib.sha256(file_bytes).hexdigest()
    eg_key = {"p":int(teacher["eg_p"]), "g":int(teacher["eg_g"]), "x":int(teacher["private"]["eg_x"])}
    r, s = elgamal_sign(digest, eg_key)
    aes_key = get_random_bytes(32)
    cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(file_bytes)
    n, e = int(controller["rsa_n"]), int(controller["rsa_e"])
    encrypted_key = pow(int.from_bytes(aes_key, "big"), e, n)
    filename = secrets.token_hex(16) + ".enc"
    path = os.path.join(STORE, filename)
    with open(path, "wb") as f: f.write(ciphertext)
    return {"path":path, "nonce":cipher.nonce, "tag":tag, "encrypted_key":str(encrypted_key),
            "hash":digest, "r":str(r), "s":str(s)}

def get_users(role=None):
    con = db()
    if role:
        rows = con.execute("SELECT * FROM users WHERE role=? ORDER BY name", (role,)).fetchall()
    else:
        rows = con.execute("SELECT * FROM users ORDER BY name").fetchall()
    con.close()
    return [dict(r) for r in rows]

def get_papers(controller_id=None):
    con = db()
    if controller_id is None:
        rows = con.execute("SELECT * FROM papers ORDER BY id DESC").fetchall()
    else:
        rows = con.execute("SELECT * FROM papers WHERE controller_id=? ORDER BY id DESC", (controller_id,)).fetchall()
    con.close()
    return [dict(r) for r in rows]

def open_paper(paper, controller, teacher):
    private = controller["private"]
    rsa_key = {"p":int(private["rsa_p"]), "q":int(private["rsa_q"]), "d":int(private["rsa_d"])}
    aes_int = rsa_decrypt_crt(int(paper["encrypted_aes_key"]), rsa_key)
    aes_key = aes_int.to_bytes(32, "big")
    with open(paper["encrypted_path"], "rb") as f: ciphertext = f.read()
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=paper["nonce"])
    plain = cipher.decrypt_and_verify(ciphertext, paper["tag"])
    digest = hashlib.sha256(plain).hexdigest()
    hash_ok = secrets.compare_digest(digest, paper["original_hash"])
    sig_ok = elgamal_verify(digest, int(paper["signature_r"]), int(paper["signature_s"]),
                            int(teacher["eg_p"]), int(teacher["eg_g"]), int(teacher["eg_y"]))
    return plain, hash_ok, sig_ok

# -------------------- UI --------------------
init_db()
st.markdown("""
<style>
:root {--navy:#101d35;--green:#159477;}
.stApp {background:linear-gradient(135deg,#f7f9fc 0%,#eef3f7 100%);}
.block-container {padding-top:1.7rem;max-width:1250px;}
.hero {background:#14233f;color:white;padding:28px 32px;border-radius:18px;margin-bottom:20px;border:1px solid #263b5f;}
.hero h1 {font-size:2.5rem;margin:0;color:white;}
.hero p {color:#c7d5e8;margin:.4rem 0 0;}
.smallcaps {color:#159477;font-weight:700;letter-spacing:2px;font-size:.75rem;}
div[data-testid="stMetric"] {background:white;padding:16px;border-radius:12px;border:1px solid #e4e9ef;}
div.stButton>button {border-radius:9px;font-weight:650;}
</style>
""", unsafe_allow_html=True)

def hero(title, subtitle):
    st.markdown(f'<div class="hero"><div class="smallcaps">CRYPTOGRAPHY LAB PROJECT</div><h1>{title}</h1><p>{subtitle}</p></div>', unsafe_allow_html=True)

if "user" not in st.session_state: st.session_state.user = None
if "notice" in st.session_state and st.session_state.notice:
    st.toast(st.session_state.notice)
    st.session_state.notice = ""

with st.sidebar:
    st.markdown("## 🔐 SecureExam")
    st.caption("Confidential exam-paper transfer")
    if st.session_state.user:
        u = st.session_state.user
        st.success(f"Signed in as **{u['name']}**")
        st.write(f"Role: `{u['role']}`")
        page_options = {
            "Teacher":["Teacher Dashboard","My Profile"],
            "Exam Controller":["Controller Dashboard","My Profile"],
            "Attacker":["Attacker Dashboard","My Profile"]
        }
        page = st.radio("Navigation", page_options[u["role"]])
        if st.button("Logout", use_container_width=True):
            st.session_state.user = None
            st.rerun()
    else:
        page = st.radio("Navigation", ["Login","Register","About"])

if not st.session_state.user:
    if page == "Login":
        hero("SecureExam", "Securely transfer examination papers using modern cryptography.")
        a,b = st.columns([1.1,1])
        with a:
            st.subheader("Welcome back")
            with st.form("login_form"):
                name = st.text_input("Username")
                password = st.text_input("Password", type="password")
                submit = st.form_submit_button("Login", type="primary", use_container_width=True)
            if submit:
                user,msg = login_user(name.strip(), password)
                if user:
                    st.session_state.user = user
                    st.success(msg)
                    st.rerun()
                else:
                    st.error(msg)
        with b:
            st.info("**Available roles**\\n\\n- Teacher: upload and sign question papers\\n- Exam Controller: decrypt and verify received papers\\n- Attacker: inspect intercepted ciphertext and run the educational RSA attack")
    elif page == "Register":
        hero("Create your account", "RSA keys are generated using your own Miller–Rabin implementation.")
        with st.form("register_form"):
            name = st.text_input("Full name / Username")
            role = st.selectbox("Role", ["Teacher","Exam Controller","Attacker"])
            password = st.text_input("Password", type="password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create account", type="primary")
        if submitted:
            if not name.strip() or len(password) < 6:
                st.error("Enter a username and a password of at least 6 characters.")
            elif password != confirm:
                st.error("Passwords do not match.")
            else:
                ok,msg = register_user(name.strip(), password, role)
                (st.success if ok else st.error)(msg)
                if ok: st.info("Now go to Login and sign in with your new account.")
    else:
        hero("SecureExam", "A cryptographic system for confidential examination-paper delivery.")
        st.markdown("""
        **Project workflow**
        1. Teacher hashes and signs the original paper.
        2. AES-256 encrypts the paper with a fresh key.
        3. RSA encrypts the AES key for the selected controller.
        4. Controller decrypts with RSA-CRT, decrypts with AES, and verifies SHA-256 and ElGamal.

        **Algorithms:** AES-256-GCM · RSA · Miller–Rabin · CRT · ElGamal Signature · SHA-256
        """)
    st.stop()

user = st.session_state.user
if page == "My Profile":
    hero("My Profile", "Account and public cryptographic information.")
    c1,c2,c3 = st.columns(3)
    c1.metric("Role", user["role"])
    c2.metric("RSA exponent", user["rsa_e"])
    c3.metric("RSA modulus", f"{int(user['rsa_n']).bit_length()}-bit")
    st.write("**RSA public key (n)**")
    st.code(user["rsa_n"])
    if user["role"] == "Teacher":
        st.write("**ElGamal public key (p, g, y)**")
        st.code(f"p = {user['eg_p']}\\ng = {user['eg_g']}\\ny = {user['eg_y']}")
    st.info("Private keys are encrypted using a password-derived key and are unlocked only after successful login.")

elif page == "Teacher Dashboard":
    hero("Teacher Dashboard", "Upload a question paper and send it securely to an Exam Controller.")
    controllers = get_users("Exam Controller")
    if not controllers:
        st.warning("No Exam Controller account exists yet. Ask the controller to register first.")
    else:
        with st.form("upload_form"):
            uploaded = st.file_uploader("Select question paper (PDF, DOCX, TXT, or any file)", type=None)
            receiver = st.selectbox("Send to Exam Controller", controllers, format_func=lambda x: x["name"])
            submit = st.form_submit_button("🔒 Upload securely", type="primary")
        if submit:
            if not uploaded: st.error("Please select a file.")
            else:
                raw = uploaded.getvalue()
                result = encrypt_paper(raw, receiver, user)
                con = db()
                con.execute("""INSERT INTO papers(title,teacher_id,controller_id,created_at,encrypted_path,nonce,tag,
                    encrypted_aes_key,original_hash,signature_r,signature_s,sender_name,status)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (uploaded.name, user["id"], receiver["id"], datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                     result["path"], result["nonce"], result["tag"], result["encrypted_key"], result["hash"],
                     result["r"], result["s"], user["name"], "Pending"))
                con.commit()
                con.close()
                st.success("Uploaded successfully. Only encrypted paper data is stored.")
                st.subheader("Cryptography execution log")
                st.success(f"SHA-256 hash computed: `{result['hash']}`")
                st.success(f"Hash signed with ElGamal: r = `{result['r'][:35]}...`, s = `{result['s'][:35]}...`")
                st.success("Paper encrypted with AES-256-GCM.")
                st.success("AES key encrypted with receiver's RSA public key.")
                st.code(f"Encrypted AES key (integer):\\n{result['encrypted_key']}")
    st.divider()
    st.subheader("My sent papers")
    con = db()
    rows = con.execute("SELECT title,sender_name,created_at,status FROM papers WHERE teacher_id=? ORDER BY id DESC",(user["id"],)).fetchall()
    con.close()
    if rows: st.dataframe([dict(r) for r in rows], use_container_width=True, hide_index=True)
    else: st.caption("No papers uploaded yet.")

elif page == "Controller Dashboard":
    hero("Exam Controller", "Decrypt received papers and verify their integrity and sender signature.")
    papers = get_papers(user["id"])
    if not papers: st.info("No question papers have been sent to you yet.")
    else:
        st.dataframe([{"ID":p["id"],"Paper":p["title"],"From":p["sender_name"],"Date":p["created_at"],"Status":p["status"]} for p in papers],
                     use_container_width=True, hide_index=True)
        options = {f"#{p['id']} · {p['title']} · from {p['sender_name']}":p for p in papers}
        selected_label = st.selectbox("Select a paper to open", list(options.keys()))
        selected = options[selected_label]
        if st.button("🔓 Decrypt and verify", type="primary"):
            teachers = get_users("Teacher")
            teacher = next((t for t in teachers if t["id"] == selected["teacher_id"]), None)
            if not teacher: st.error("Sender's public key could not be found.")
            else:
                try:
                    plain, hash_ok, sig_ok = open_paper(selected, user, teacher)
                    verified = hash_ok and sig_ok
                    con = db()
                    con.execute("UPDATE papers SET status=? WHERE id=?",("Verified" if verified else "Tampered",selected["id"]))
                    con.commit()
                    con.close()
                    st.success("AES key decrypted using RSA with CRT.")
                    st.success("Paper decrypted using AES-256-GCM.")
                    st.write("SHA-256 hash:", "✅ MATCH" if hash_ok else "❌ MISMATCH")
                    st.write("ElGamal signature:", "✅ VALID" if sig_ok else "❌ INVALID")
                    if verified:
                        st.success("VERIFIED — hash and signature are valid.")
                        st.download_button("Download verified paper", plain, file_name=selected["title"])
                        if selected["title"].lower().endswith((".txt",".csv")):
                            try: st.text_area("Paper preview", plain.decode("utf-8"), height=220)
                            except: pass
                    else:
                        st.error("TAMPERED — do not trust or open this paper.")
                except Exception as e:
                    st.error(f"Decryption or authentication failed. Paper may be corrupted or modified. Details: {e}")

elif page == "Attacker Dashboard":
    hero("Attacker Lab", "Inspect intercepted values and demonstrate why small RSA keys are insecure.")
    papers = get_papers()
    if papers:
        labels = {f"Paper #{p['id']} · {p['title']} · {p['sender_name']}":p for p in papers}
        chosen = st.selectbox("Intercepted transmission", list(labels.keys()))
        p = labels[chosen]
        st.subheader("Intercepted values (public / encrypted only)")
        c1,c2 = st.columns(2)
        c1.metric("Encrypted paper", "Ciphertext")
        c2.metric("Encrypted AES key", "RSA ciphertext")
        with open(p["encrypted_path"],"rb") as f: cipherdata=f.read()
        st.write("**Encrypted paper (hex preview)**")
        st.code(cipherdata[:96].hex() + ("..." if len(cipherdata)>96 else ""))
        st.write("**Encrypted AES key**")
        st.code(p["encrypted_aes_key"])
        controller = next((x for x in get_users("Exam Controller") if x["id"]==p["controller_id"]),None)
        if controller:
            st.write("**Controller public key**")
            st.code(f"n = {controller['rsa_n']}\\ne = {controller['rsa_e']}")
    else:
        st.info("No intercepted papers are available yet. Upload a paper as Teacher first.")

    st.divider()
    st.subheader("RSA weak-key attack demonstration")
    st.caption("This isolated lab uses a small 48-bit modulus and a sample AES key. It does not attack another user's account.")
    if st.button("⚔️ Generate weak key and run factorization", type="primary"):
        with st.spinner("Generating two 24-bit primes and factoring the weak modulus..."):
            psmall=generate_prime(24)
            qsmall=generate_prime(24)
            while psmall==qsmall: qsmall=generate_prime(24)
            n=psmall*qsmall
            e=65537
            phi=(psmall-1)*(qsmall-1)
            d=mod_inverse(e,phi)
            sample_key=get_random_bytes(16)
            blocks=[int.from_bytes(sample_key[i:i+4],"big") for i in range(0,16,4)]
            encrypted=[pow(b,e,n) for b in blocks]
            start=time.perf_counter()
            factor=None
            if n%2==0: factor=2
            else:
                i=3
                while i*i<=n:
                    if n%i==0: factor=i; break
                    i+=2
            elapsed=time.perf_counter()-start
            if factor:
                fp=factor
                fq=n//factor
                fd=mod_inverse(e,(fp-1)*(fq-1))
                recovered=b"".join(pow(c,fd,n).to_bytes(4,"big") for c in encrypted)
                st.success("WEAK KEY BROKEN — modulus factored successfully.")
                st.write(f"**n:** `{n}`")
                st.write(f"**p:** `{fp}`")
                st.write(f"**q:** `{fq}`")
                st.write(f"**Recovered private exponent d:** `{fd}`")
                st.write(f"**Time taken:** `{elapsed:.6f} seconds`")
                st.write("**Original AES key:**")
                st.code(sample_key.hex())
                st.write("**Recovered AES key:**")
                st.code(recovered.hex())
                st.write("Key recovery successful:", recovered==sample_key)
            else:
                st.error("Factorization did not complete.")

    # -------------------- NEW: REAL RSA-2048 TEST --------------------
    st.divider()
    st.subheader("🔐 Real RSA-2048 Security Test")
    st.caption("Tests the selected Exam Controller's actual public modulus using trial division. The run stops after 60 seconds.")

    real_controllers = get_users("Exam Controller")
    if not real_controllers:
        st.warning("No Exam Controller account found.")
    else:
        selected_controller = st.selectbox(
            "Select real Exam Controller",
            real_controllers,
            format_func=lambda x: x["name"],
            key="real_rsa2048_controller"
        )
        real_n = int(selected_controller["rsa_n"])
        real_e = int(selected_controller["rsa_e"])
        bits = real_n.bit_length()

        col1, col2 = st.columns(2)
        col1.metric("RSA modulus size", f"{bits} bits")
        col2.metric("Public exponent", str(real_e))

        with st.expander("View controller public modulus"):
            st.code(str(real_n))

        if bits < 2000:
            st.warning(f"This account has a {bits}-bit modulus, not a 2048-bit modulus.")
        elif st.button("⚔️ Run 60-second RSA-2048 attack test", type="primary", key="rsa2048_attack"):
            started = time.perf_counter()
            deadline = started + 60.0
            divisor = 3
            factor = None
            attempts = 0
            progress = st.progress(0.0)
            status = st.empty()
            status.info("Trial division running. It will stop after 60 seconds.")

            if real_n % 2 == 0:
                factor = 2

            while factor is None and divisor * divisor <= real_n:
                if time.perf_counter() >= deadline:
                    break
                if real_n % divisor == 0:
                    factor = divisor
                    break
                divisor += 2
                attempts += 1
                if attempts % 50000 == 0:
                    elapsed_now = time.perf_counter() - started
                    progress.progress(min(elapsed_now / 60.0, 1.0))
                    status.write(f"Elapsed: {elapsed_now:.1f}s · Divisors tested: {attempts:,}")

            elapsed = time.perf_counter() - started
            progress.progress(1.0)

            if factor is not None:
                st.error("MODULUS FACTORED — a divisor was found.")
                st.write(f"p = `{factor}`")
                st.write(f"q = `{real_n // factor}`")
                st.write(f"Time taken: `{elapsed:.4f} seconds`")
            else:
                st.success("RSA-2048 NOT FACTORED within the 60-second limit.")
                st.metric("Time taken", f"{elapsed:.2f} seconds")
                st.metric("Odd divisors tested", f"{attempts:,}")
                if elapsed > 0 and attempts > 0:
                    rate = attempts / elapsed
                    log10_divisions = 0.5 * math.log10(real_n)
                    log10_seconds = log10_divisions - math.log10(rate)
                    log10_years = log10_seconds - math.log10(365.25 * 24 * 60 * 60)
                    st.write("**Estimated full trial-division search**")
                    st.code(f"Approximately 10^{log10_divisions:.2f} candidate divisions")
                    st.code(f"At the observed rate: approximately 10^{log10_years:.2f} years")
                st.info("This demonstrates that simple trial division did not factor this modulus within 60 seconds. The extrapolation is not a proof of mathematical impossibility and does not measure every factoring algorithm.")

st.sidebar.markdown("---")
st.sidebar.caption("SecureExam · Educational cryptography project")
