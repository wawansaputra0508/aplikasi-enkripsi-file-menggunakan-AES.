import customtkinter as ctk
from tkinter import filedialog, messagebox
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib
import os

# --- TEMA & WARNA ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

def generate_key(password):
    # Menggunakan fungsi hash SHA-256 agar password apa pun
    # diubah menjadi kunci sepanjang 32 byte (Syarat AES-256)
    return hashlib.sha256(password.encode()).digest()

def enkripsi_file():
    filepath = entry_file.get()
    password = entry_password.get()

    if not filepath or not password:
        messagebox.showwarning("Peringatan", "Harap pilih file dan masukkan password!")
        return

    try:
        kunci = generate_key(password)
        with open(filepath, 'rb') as f:
            plaintext = f.read()

        # Menggunakan Mode CBC dengan Initialization Vector (IV) acak 16 byte
        cipher = AES.new(kunci, AES.MODE_CBC)
        iv = cipher.iv
        ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

        # Simpan file hasil enkripsi dengan tambahan ekstensi .enc
        out_filepath = filepath + ".enc"
        with open(out_filepath, 'wb') as f:
            f.write(iv + ciphertext) # IV digabungkan di awal file agar bisa didekripsi nanti

        cetak_log(f"🔒 BERHASIL ENKRIPSI!\nFile tersimpan di:\n{out_filepath}")
    except Exception as e:
        cetak_log(f"❌ Error Enkripsi: {str(e)}")

def dekripsi_file():
    filepath = entry_file.get()
    password = entry_password.get()

    if not filepath or not password:
        messagebox.showwarning("Peringatan", "Harap pilih file dan masukkan password!")
        return

    try:
        kunci = generate_key(password)
        with open(filepath, 'rb') as f:
            file_data = f.read()

        # Pisahkan IV (16 byte pertama) dan sisanya adalah ciphertext
        iv = file_data[:16]
        ciphertext = file_data[16:]

        cipher = AES.new(kunci, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

        # Simpan file hasil dekripsi
        out_filepath = filepath.replace(".enc", "") + "_DECRYPTED.txt"
        with open(out_filepath, 'wb') as f:
            f.write(plaintext)

        cetak_log(f"🔓 BERHASIL DEKRIPSI!\nFile tersimpan di:\n{out_filepath}")
    except ValueError:
        cetak_log("❌ Error Dekripsi: Password Anda salah atau file telah rusak!")
    except Exception as e:
        cetak_log(f"❌ Error Dekripsi: {str(e)}")

def pilih_file():
    # Menambahkan filter .enc agar file hasil enkripsi otomatis langsung terlihat
    filepath = filedialog.askopenfilename(filetypes=[("Text & Encrypted", "*.txt *.enc"), ("Semua File", "*.*")])
    if filepath:
        entry_file.configure(state='normal')
        entry_file.delete(0, ctk.END)
        entry_file.insert(0, filepath)
        entry_file.configure(state='readonly')

def cetak_log(pesan):
    teks_hasil.configure(state='normal')
    teks_hasil.delete(1.0, ctk.END)
    teks_hasil.insert(ctk.END, pesan)
    teks_hasil.configure(state='disabled')

# --- SETUP TAMPILAN GUI ---
app = ctk.CTk()
app.title("🛡️ AES File Encryptor")
app.geometry("600x480")

main_frame = ctk.CTkFrame(app, corner_radius=15)
main_frame.pack(pady=20, padx=20, fill="both", expand=True)

ctk.CTkLabel(main_frame, text="Aplikasi Kriptografi AES-256", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=(15, 20))

# 1. Input File
frame_file = ctk.CTkFrame(main_frame, fg_color="transparent")
frame_file.pack(fill="x", padx=20, pady=5)
ctk.CTkLabel(frame_file, text="1. Pilih File (TXT):", font=ctk.CTkFont(weight="bold")).pack(anchor="w")
entry_file = ctk.CTkEntry(frame_file, placeholder_text="Pilih file...", height=35, state='readonly')
entry_file.pack(side="left", expand=True, fill="x", padx=(0, 10))
ctk.CTkButton(frame_file, text="Cari File", height=35, command=pilih_file).pack(side="right")

# 2. Input Password
frame_pass = ctk.CTkFrame(main_frame, fg_color="transparent")
frame_pass.pack(fill="x", padx=20, pady=(10, 15))
ctk.CTkLabel(frame_pass, text="2. Password / Kunci Rahasia:", font=ctk.CTkFont(weight="bold")).pack(anchor="w")
entry_password = ctk.CTkEntry(frame_pass, placeholder_text="Masukkan password...", height=35, show="*")
entry_password.pack(fill="x")

# 3. Tombol Aksi
frame_btn = ctk.CTkFrame(main_frame, fg_color="transparent")
frame_btn.pack(fill="x", padx=20, pady=10)
ctk.CTkButton(frame_btn, text="ENCRYPT FILE", height=45, fg_color="#d9534f", hover_color="#c9302c", font=ctk.CTkFont(weight="bold"), command=enkripsi_file).pack(side="left", expand=True, padx=(0, 5))
ctk.CTkButton(frame_btn, text="DECRYPT FILE", height=45, fg_color="#5cb85c", hover_color="#449d44", font=ctk.CTkFont(weight="bold"), command=dekripsi_file).pack(side="right", expand=True, padx=(5, 0))

# 4. Kotak Log/Status
ctk.CTkLabel(main_frame, text="Status Terminal:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20)
teks_hasil = ctk.CTkTextbox(main_frame, height=90, corner_radius=10, font=ctk.CTkFont(family="Consolas", size=13), state='disabled')
teks_hasil.pack(fill="both", expand=True, padx=20, pady=(0, 20))

app.mainloop()
