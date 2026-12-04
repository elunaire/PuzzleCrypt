"""
PuzzleCrypt v1

Objectif : qu'aucun élément du contexte de la première compression (début du
flux LZMA, propriétés, taille, ordre des fragments) ne soit observable sans
les DEUX mots de passe.

Corrections par rapport à la v0 (voir claude_logs.txt) :
  - plus de conteneur 7z : aucun en-tête, nom, taille, CRC ni date en clair ;
  - tout se fait en mémoire : aucune métadonnée de système de fichiers ;
  - clés dérivées par scrypt avec sel aléatoire (plus de SHA256(P1) direct) ;
  - la permutation dépend de P1 ET de P2 et n'offre plus de test rapide de P1 ;
  - flux LZMA2 brut (aucun magic, aucune propriété stockée), rembourré ;
  - fragments de tailles variables + fragments leurres indiscernables.

Format du fichier .pzc (tout est aléatoire/chiffré, aucun champ fixe) :

  salt2(16) | nonce2(12) | AES-256-GCM_k2( couche2 )

  couche2 = salt1(16) | nonce1(12) | n_total(4) | n_real(4)
            | n_total x longueur(4) | fragments permutés concaténés

  fragments réels, une fois remis en ordre = AES-256-GCM_k1( couche1 )
  couche1 = longueur_lzma(8) | LZMA2 brut | nom(2+n) | rembourrage aléatoire
"""

import hashlib
import hmac
import lzma
import os
import secrets
import struct
import gettext

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

gettext.bindtextdomain("puzzle_crypt", "./i18n/")
gettext.textdomain("puzzle_crypt")
_ = gettext.gettext


VERSION = b"PZC-v1"          # utilisé seulement comme donnée associée (AAD)
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1    # ~128 Mio, ~0,5 s
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME}]
PAD_UNIT = 4096
MIN_PIECES, MAX_PIECES = 96, 160
DECOY_RATIO = (0.15, 0.35)


class PuzzleError(Exception):
    pass


# =====================================================
# DÉRIVATION DE CLÉS / KEY DERIVATION
# =====================================================

def _scrypt(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        maxmem=256 * 1024 * 1024, dklen=32,
    )


def _subkey(master, label):
    return hmac.new(master, VERSION + b"|" + label, hashlib.sha256).digest()


def _permutation(k_perm, n):
    """Permutation à clé : tri des indices par HMAC(k_perm, i)."""
    return sorted(
        range(n),
        key=lambda i: hmac.new(k_perm, struct.pack(">I", i), hashlib.sha256).digest(),
    )


# =====================================================
# CŒUR / CORE (sans GUI, testable)
# =====================================================

def _pad_len(n):
    """Rembourrage : multiple de PAD_UNIT + 0..6 % aléatoires."""
    extra = secrets.randbelow(max(1, n * 6 // 100) + 1)
    total = n + extra
    return -(-total // PAD_UNIT) * PAD_UNIT - n


def _split_sizes(total):
    """Découpe `total` en morceaux de tailles variables (0,5x à 1,5x)."""
    n = MIN_PIECES + secrets.randbelow(MAX_PIECES - MIN_PIECES + 1)
    avg = max(64, total // n)
    sizes, left = [], total
    while left > 0:
        s = min(left, avg // 2 + secrets.randbelow(avg + 1))
        sizes.append(s)
        left -= s
    return sizes


def encrypt_bytes(data, name, p1, p2):
    if not p1 or not p2:
        raise PuzzleError(_("The two passwords are mandatory."))
    if p1 == p2:
        raise PuzzleError(_("The two passwords must differ."))

    salt1, salt2 = os.urandom(16), os.urandom(16)
    m1, m2 = _scrypt(p1, salt1), _scrypt(p2, salt2)
    k1 = _subkey(m1, b"layer1")
    k2 = _subkey(m2, b"layer2")
    # La permutation exige les deux secrets.
    k_perm = _subkey(m1 + m2, b"permutation")

    # ---- Couche 1 : LZMA2 brut + rembourrage + AES-GCM (P1)
    comp = lzma.compress(data, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    name_b = name.encode("utf-8")[:1024]
    body = struct.pack(">Q", len(comp)) + comp + struct.pack(">H", len(name_b)) + name_b
    body += os.urandom(_pad_len(len(body)))
    nonce1 = os.urandom(12)
    c1 = AESGCM(k1).encrypt(nonce1, body, VERSION + b"|1")

    # ---- Fragmentation variable + leurres
    sizes = _split_sizes(len(c1))
    real, pos = [], 0
    for s in sizes:
        real.append(c1[pos:pos + s])
        pos += s
    lo, hi = DECOY_RATIO
    n_decoy = int(len(real) * (lo + (hi - lo) * secrets.randbelow(1001) / 1000))
    avg = len(c1) // len(real)
    decoys = [os.urandom(avg // 2 + secrets.randbelow(avg + 1)) for _ in range(n_decoy)]

    pieces = real + decoys               # indices 0..n_real-1 = réels, en ordre
    n_total = len(pieces)
    perm = _permutation(k_perm, n_total)  # position k contient pieces[perm[k]]
    ordered = [pieces[i] for i in perm]

    # ---- Couche 2 : AES-GCM (P2) sur l'ensemble
    head = salt1 + nonce1 + struct.pack(">II", n_total, len(real))
    head += b"".join(struct.pack(">I", len(p)) for p in ordered)
    nonce2 = os.urandom(12)
    c2 = AESGCM(k2).encrypt(nonce2, head + b"".join(ordered), VERSION + b"|2")
    return salt2 + nonce2 + c2


def decrypt_bytes(blob, p1, p2):
    if len(blob) < 28 + 16:
        raise PuzzleError(_("Invalid or corrupted archive."))
    salt2, nonce2, c2 = blob[:16], blob[16:28], blob[28:]
    m2 = _scrypt(p2, salt2)
    try:
        layer2 = AESGCM(_subkey(m2, b"layer2")).decrypt(nonce2, c2, VERSION + b"|2")
    except Exception:
        raise PuzzleError(_("Wrong password 2 or corrupted archive."))

    salt1, nonce1 = layer2[:16], layer2[16:28]
    n_total, n_real = struct.unpack(">II", layer2[28:36])
    off = 36 + 4 * n_total
    lens = struct.unpack(f">{n_total}I", layer2[36:off])
    ordered = []
    for ln in lens:
        ordered.append(layer2[off:off + ln])
        off += ln

    m1 = _scrypt(p1, salt1)
    perm = _permutation(_subkey(m1 + m2, b"permutation"), n_total)
    pieces = [None] * n_total
    for k, i in enumerate(perm):
        pieces[i] = ordered[k]
    c1 = b"".join(pieces[:n_real])

    try:
        body = AESGCM(_subkey(m1, b"layer1")).decrypt(nonce1, c1, VERSION + b"|1")
    except Exception:
        raise PuzzleError(_("Wrong password 1 or corrupted archive."))

    (clen,) = struct.unpack(">Q", body[:8])
    comp = body[8:8 + clen]
    (nlen,) = struct.unpack(">H", body[8 + clen:10 + clen])
    name = body[10 + clen:10 + clen + nlen].decode("utf-8")
    data = lzma.decompress(comp, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    return os.path.basename(name) or "restored.bin", data


def _unique_path(path):
    base, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(path):
        path = f"{base}({i}){ext}"
        i += 1
    return path


def encrypt_file(path, p1, p2):
    with open(path, "rb") as f:
        data = f.read()
    out = os.path.join(os.path.dirname(os.path.abspath(path)),
                       secrets.token_hex(8) + ".pzc")   # nom neutre : ne trahit rien
    with open(out, "wb") as f:
        f.write(encrypt_bytes(data, os.path.basename(path), p1, p2))
    return out


def decrypt_file(path, p1, p2):
    with open(path, "rb") as f:
        name, data = decrypt_bytes(f.read(), p1, p2)
    out = _unique_path(os.path.join(os.path.dirname(os.path.abspath(path)), "dec_" + name))
    with open(out, "wb") as f:
        f.write(data)
    return out


# =====================================================
# GUI
# =====================================================

def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox

    def run(action, ok_msg):
        if not file_var.get():
            messagebox.showerror(_("Error"), _("Select a file."))
            return
        root.config(cursor="watch")
        root.update()
        try:
            dest = action(file_var.get(), pass1_var.get(), pass2_var.get())
            messagebox.showinfo(_("Success"), ok_msg.format(destination=dest))
        except Exception as e:
            messagebox.showerror(_("Error"), str(e))
        finally:
            root.config(cursor="")

    root = tk.Tk()
    root.title("PuzzleCrypt v1")
    root.geometry("600x230")
    file_var, pass1_var, pass2_var = tk.StringVar(), tk.StringVar(), tk.StringVar()

    tk.Label(root, text=_("File")).pack(pady=5)
    tk.Entry(root, textvariable=file_var, width=80).pack()
    tk.Button(root, text=_("Choosing a file"),
              command=lambda: file_var.set(filedialog.askopenfilename())).pack(pady=5)
    tk.Label(root, text=_("Password 1 (internal layer)")).pack()
    tk.Entry(root, textvariable=pass1_var, show="*").pack()
    tk.Label(root, text=_("Password 2 (external layer)")).pack()
    tk.Entry(root, textvariable=pass2_var, show="*").pack()
    tk.Button(root, text=_("Encrypt"), bg="#90EE90",
              command=lambda: run(encrypt_file, _("File created:\n\n{destination}"))
              ).pack(fill="x", padx=10, pady=5)
    tk.Button(root, text=_("Unencrypt"), bg="#ADD8E6",
              command=lambda: run(decrypt_file, _("File restored:\n\n{destination}"))
              ).pack(fill="x", padx=10)
    root.mainloop()


if __name__ == "__main__":
    main()
