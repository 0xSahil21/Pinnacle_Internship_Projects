import tkinter as tk
from tkinter import messagebox, scrolledtext
from Crypto.Cipher import AES, DES, PKCS1_OAEP   # Provided by pycryptodome
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64

# ----------------- Padding Helpers -----------------
def pad(text, block_size=16):
    padding_len = block_size - len(text) % block_size
    return text + chr(padding_len) * padding_len

def unpad(text):
    return text[:-ord(text[-1])]

# ----------------- AES (CBC) -----------------
def aes_encrypt(plain_text, key):
    iv = get_random_bytes(16)  # AES block size = 16
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(plain_text).encode())
    return base64.b64encode(encrypted).decode(), iv

def aes_decrypt(cipher_text, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(base64.b64decode(cipher_text))
    return unpad(decrypted.decode())

# ----------------- DES (CBC) -----------------
def des_encrypt(plain_text, key):
    iv = get_random_bytes(8)  # DES block size = 8
    cipher = DES.new(key, DES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(plain_text, 8).encode())
    return base64.b64encode(encrypted).decode(), iv

def des_decrypt(cipher_text, key, iv):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    decrypted = cipher.decrypt(base64.b64decode(cipher_text))
    return unpad(decrypted.decode())

# ----------------- RSA -----------------
def rsa_generate_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def rsa_encrypt(plain_text, public_key):
    key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(key)
    encrypted = cipher.encrypt(plain_text.encode())
    return base64.b64encode(encrypted).decode()

def rsa_decrypt(cipher_text, private_key):
    key = RSA.import_key(private_key)
    cipher = PKCS1_OAEP.new(key)
    decrypted = cipher.decrypt(base64.b64decode(cipher_text))
    return decrypted.decode()

# ----------------- UI Logic -----------------
def encrypt_text():
    text = entry.get("1.0", tk.END).strip()
    algo = algo_var.get()

    if not text:
        messagebox.showerror("Error", "Enter some text!")
        return

    try:
        if algo == "AES":
            key = get_random_bytes(16)  # 128-bit AES key
            encrypted, iv = aes_encrypt(text, key)
            result_box.delete("1.0", tk.END)
            result_box.insert(tk.END,
                f"🔒 Encrypted (AES-CBC):\n{encrypted}\n\n"
                f"🔑 Key (Base64): {base64.b64encode(key).decode()}\n"
                f"🔑 Key (Hex): {key.hex()}\n"
                f"🔑 IV (Base64): {base64.b64encode(iv).decode()}\n"
                f"🔑 IV (Hex): {iv.hex()}"
            )

        elif algo == "DES":
            key = get_random_bytes(8)  # 64-bit DES key
            encrypted, iv = des_encrypt(text, key)
            result_box.delete("1.0", tk.END)
            result_box.insert(tk.END,
                f"🔒 Encrypted (DES-CBC):\n{encrypted}\n\n"
                f"🔑 Key (Base64): {base64.b64encode(key).decode()}\n"
                f"🔑 Key (Hex): {key.hex()}\n"
                f"🔑 IV (Base64): {base64.b64encode(iv).decode()}\n"
                f"🔑 IV (Hex): {iv.hex()}"
            )

        elif algo == "RSA":
            priv, pub = rsa_generate_keys()
            encrypted = rsa_encrypt(text, pub)
            result_box.delete("1.0", tk.END)
            result_box.insert(tk.END,
                f"🔒 Encrypted (RSA):\n{encrypted}\n\n"
                f"🔑 Public Key:\n{pub.decode()}\n\n"
                f"🔑 Private Key:\n{priv.decode()}"
            )
    except Exception as e:
        messagebox.showerror("Error", str(e))

# ----------------- Tkinter Setup -----------------
root = tk.Tk()
root.title("Text Encryption Tool")
root.geometry("700x600")
root.config(bg="#2C3E50")  # Dark theme background

# Title
title = tk.Label(root, text="🔐 Text Encryption Tool", font=("Arial", 18, "bold"),
                 fg="white", bg="#2C3E50")
title.pack(pady=15)

# Frame for input
frame = tk.Frame(root, bg="#34495E", bd=5, relief="ridge")
frame.pack(pady=10, padx=20, fill="both")

label = tk.Label(frame, text="Enter Text to Encrypt:", font=("Arial", 12),
                 fg="white", bg="#34495E")
label.pack(pady=5)

entry = tk.Text(frame, height=5, width=60, font=("Arial", 12),
                bg="#ECF0F1", fg="black", wrap="word")
entry.pack(pady=5)

# Dropdown for Algorithm selection
algo_var = tk.StringVar(value="AES")
algo_menu = tk.OptionMenu(root, algo_var, "AES", "DES", "RSA")
algo_menu.config(font=("Arial", 12), bg="#1ABC9C", fg="white", width=10)
algo_menu.pack(pady=10)

# Encrypt button
btn = tk.Button(root, text="Encrypt", command=encrypt_text,
                font=("Arial", 12, "bold"), bg="#27AE60", fg="white",
                width=15, relief="raised", bd=3)
btn.pack(pady=10)

# Result Box
result_box = scrolledtext.ScrolledText(root, height=15, width=80,
                                       font=("Consolas", 11),
                                       bg="#ECF0F1", fg="black", wrap="word")
result_box.pack(pady=15)

root.mainloop()
