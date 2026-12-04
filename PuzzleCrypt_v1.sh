#!/bin/bash
# =====================================================================
# PuzzleCrypt v1 (Bash) - même logique que python/PuzzleCryptGUI_v1.py
#
#   ./PuzzleCrypt_v1.sh            -> menu interactif
#   ./PuzzleCrypt_v1.sh enc FICHIER
#   ./PuzzleCrypt_v1.sh dec FICHIER.pzc
#   (mots de passe demandés, ou variables PZC_P1 / PZC_P2)
#
# Dépendances : bash, openssl >= 3, xz, coreutils (od, dd, sort).
#
# Différences avec la v0 : plus de 7z ni de fichiers-morceaux sur disque
# (aucun nom, taille, CRC ou date en clair), permutation à clé dépendant
# de P1 ET P2, leurres, tailles variables, LZMA2 brut rembourré.
#
# openssl enc ne fait pas d'AES-GCM : chaque couche est AES-256-CTR
# + HMAC-SHA256 (encrypt-then-MAC). Les secrets ne passent jamais en
# argument de commande (visibles dans ps) : uniquement par variables
# d'environnement (env:) ou par l'entrée standard.
#
# Format (non compatible avec la version Python) :
#   s2(8) | CTR_k2(couche2) | HMAC_m2(s2|c2)(32)
#   couche2 = s1(8) | n_total(4) | n_real(4) | n_total x long(4) | morceaux
#   morceaux réels remis en ordre = CTR_k1(couche1) | HMAC_m1(s1|c1)(32)
#   couche1 = long_lzma(8) | LZMA2 brut | long_nom(2) | nom | rembourrage
# =====================================================================

set -euo pipefail
umask 077
export LC_ALL=C

ITER=600000          # PBKDF2-SHA256 (openssl enc -P), ~0,5 s
PAD_UNIT=4096
MIN_PIECES=96
MAX_PIECES=160
XZ_OPTS=(--format=raw --lzma2=preset=9e)

die() { echo "Erreur : $*" >&2; exit 1; }
for c in openssl xz od dd sort; do command -v "$c" >/dev/null || die "$c manquant"; done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/pzc.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# ----------------------------- outils binaires -----------------------
rand_hex()   { openssl rand -hex "$1"; }
rand_below() { local h; h=$(rand_hex 4); echo $(( 16#$h % $1 )); }
be()         { printf "%0$(( $2 * 2 ))x" "$1"; }           # entier -> hex big-endian
hex2bin()    { local h=$1; local i; for ((i=0; i<${#h}; i+=2)); do printf "\\x${h:i:2}"; done; return 0; }
read_hex()   { od -An -v -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'; }  # fichier off n
read_int()   { echo $(( 16#$(read_hex "$1" "$2" "$3") )); }
fsize()      { stat -c %s "$1"; }
slice()      { dd if="$1" bs=65536 iflag=skip_bytes,count_bytes skip="$2" count="$3" status=none; }
sha256_hex() { openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n'; }

# Clé maître : PBKDF2 via "openssl enc -P", mot de passe lu depuis env.
master_key() {   # $1 = mot de passe, $2 = sel hex (8 octets)
    PZ_PASS="$1" openssl enc -aes-256-ctr -pbkdf2 -iter "$ITER" -md sha256 \
        -S "$2" -pass env:PZ_PASS -P | sed -n 's/^key=//p' | tr 'A-F' 'a-f'
}
subkey() { { hex2bin "$1"; printf 'PZC-v1|%s' "$2"; } | sha256_hex; }   # clé(32o) || label

# HMAC-SHA256 écrit à la main : la clé ne passe que par stdin.
hmac_init() {    # prépare IPAD_HEX / OPAD_HEX pour une clé de 32 octets
    local k=$1 i b ip="" op=""
    for ((i=0; i<64; i++)); do
        b=0; (( i < 32 )) && b=$(( 16#${k:i*2:2} ))
        ip+=$(printf '%02x' $(( b ^ 0x36 ))); op+=$(printf '%02x' $(( b ^ 0x5c )))
    done
    IPAD_HEX=$ip; OPAD_HEX=$op
}
hmac() {         # stdin = message ; nécessite hmac_init
    local inner
    inner=$({ hex2bin "$IPAD_HEX"; cat; } | sha256_hex)
    { hex2bin "$OPAD_HEX"; hex2bin "$inner"; } | sha256_hex
}

# AES-256-CTR, clé fournie via env (PBKDF2 1 itération sur une clé déjà forte)
ctr() {          # $1 = sous-clé hex, $2 = sel hex ; stdin -> stdout
    PZ_K="$1" openssl enc -aes-256-ctr -pbkdf2 -iter 1 -md sha256 \
        -S "$2" -nosalt -pass env:PZ_K
}

# Permutation à clé : indices triés par HMAC(k_perm, i). Sortie : perm[k]
permutation() {  # $1 = k_perm, $2 = n
    hmac_init "$1"
    local i
    for ((i=0; i<$2; i++)); do
        echo "$(hex2bin "$(be "$i" 4)" | hmac) $i"
    done | sort | cut -d' ' -f2
}

ask_passwords() {
    P1=${PZC_P1:-}; P2=${PZC_P2:-}
    [ -n "$P1" ] || { read -rs -p "Mot de passe 1 (couche interne) : " P1; echo; }
    [ -n "$P2" ] || { read -rs -p "Mot de passe 2 (couche externe) : " P2; echo; }
    [ -n "$P1" ] && [ -n "$P2" ] || die "les deux mots de passe sont obligatoires"
}

# ============================== CHIFFREMENT ==========================
encrypt() {
    local in=$1; [ -f "$in" ] || die "fichier introuvable : $in"
    ask_passwords; [ "$P1" != "$P2" ] || die "les deux mots de passe doivent différer"

    local s1 s2 m1 m2 k1 k2 a1 a2 kp
    s1=$(rand_hex 8); s2=$(rand_hex 8)
    m1=$(master_key "$P1" "$s1"); m2=$(master_key "$P2" "$s2")
    k1=$(subkey "$m1" layer1);  a1=$(subkey "$m1" mac1)
    k2=$(subkey "$m2" layer2);  a2=$(subkey "$m2" mac2)
    kp=$(subkey "$m1$m2" permutation)        # exige les deux secrets

    # ---- couche 1 : LZMA2 brut + nom + rembourrage, CTR + HMAC (P1)
    xz -c "${XZ_OPTS[@]}" < "$in" > "$WORK/comp"
    local name clen nlen blen extra pad
    name=$(basename "$in"); name=${name:0:255}
    clen=$(fsize "$WORK/comp"); nlen=$(printf %s "$name" | wc -c)
    {
        hex2bin "$(be "$clen" 8)"; cat "$WORK/comp"
        hex2bin "$(be "$nlen" 2)"; printf %s "$name"
    } > "$WORK/body"
    blen=$(fsize "$WORK/body")
    extra=$(rand_below $(( blen * 6 / 100 + 1 )))
    pad=$(( ( (blen + extra + PAD_UNIT - 1) / PAD_UNIT ) * PAD_UNIT - blen ))
    openssl rand "$pad" >> "$WORK/body"
    ctr "$k1" "$s1" < "$WORK/body" > "$WORK/c1"
    hmac_init "$a1"
    local t1
    t1=$({ hex2bin "$s1"; cat "$WORK/c1"; } | hmac)
    hex2bin "$t1" >> "$WORK/c1"

    # ---- découpe variable + leurres
    local total n avg off s i n_real n_decoy n_total
    total=$(fsize "$WORK/c1")
    n=$(( MIN_PIECES + $(rand_below $(( MAX_PIECES - MIN_PIECES + 1 ))) ))
    avg=$(( total / n )); (( avg < 64 )) && avg=64
    mkdir "$WORK/p"; off=0; i=0
    while (( off < total )); do
        s=$(( avg / 2 + $(rand_below $(( avg + 1 ))) )); (( s > total - off )) && s=$(( total - off ))
        slice "$WORK/c1" "$off" "$s" > "$WORK/p/$i"; off=$(( off + s )); i=$(( i + 1 ))
    done
    n_real=$i
    n_decoy=$(( n_real * (15 + $(rand_below 21)) / 100 ))
    for ((; i < n_real + n_decoy; i++)); do
        openssl rand $(( avg / 2 + $(rand_below $(( avg + 1 ))) )) > "$WORK/p/$i"
    done
    n_total=$i

    # ---- permutation + couche 2 (P2)
    mapfile -t PERM < <(permutation "$kp" "$n_total")
    {
        hex2bin "$s1"; hex2bin "$(be "$n_total" 4)"; hex2bin "$(be "$n_real" 4)"
        for i in "${PERM[@]}"; do hex2bin "$(be "$(fsize "$WORK/p/$i")" 4)"; done
        for i in "${PERM[@]}"; do cat "$WORK/p/$i"; done
    } | ctr "$k2" "$s2" > "$WORK/c2"
    hmac_init "$a2"
    local out tag
    tag=$({ hex2bin "$s2"; cat "$WORK/c2"; } | hmac)
    out="$(dirname "$(readlink -f "$in")")/$(rand_hex 8).pzc"    # nom neutre
    { hex2bin "$s2"; cat "$WORK/c2"; hex2bin "$tag"; } > "$out"
    echo "Fichier créé : $out"
}

# ============================= DÉCHIFFREMENT =========================
decrypt() {
    local in=$1; [ -f "$in" ] || die "fichier introuvable : $in"
    ask_passwords

    local size s2 m2 k2 a2 tag calc
    size=$(fsize "$in"); (( size > 8 + 32 + 16 )) || die "archive invalide"
    s2=$(read_hex "$in" 0 8)
    m2=$(master_key "$P2" "$s2"); k2=$(subkey "$m2" layer2); a2=$(subkey "$m2" mac2)
    slice "$in" 8 $(( size - 40 )) > "$WORK/c2"
    tag=$(read_hex "$in" $(( size - 32 )) 32)
    hmac_init "$a2"; calc=$({ hex2bin "$s2"; cat "$WORK/c2"; } | hmac)
    [ "$calc" = "$tag" ] || die "mot de passe 2 incorrect ou archive corrompue"
    ctr "$k2" "$s2" < "$WORK/c2" > "$WORK/l2"

    local s1 n_total n_real m1 k1 a1 kp off k i
    s1=$(read_hex "$WORK/l2" 0 8)
    n_total=$(read_int "$WORK/l2" 8 4); n_real=$(read_int "$WORK/l2" 12 4)
    (( n_real <= n_total && n_total < 100000 )) || die "archive invalide"
    mapfile -t LENS < <(od -An -v -tx1 -j 16 -N $(( 4 * n_total )) "$WORK/l2" \
        | tr -d ' \n' | fold -w 8 | { cat; echo; } | while read -r h; do [ -n "$h" ] && echo $(( 16#$h )); done)
    (( ${#LENS[@]} == n_total )) || die "archive invalide"
    m1=$(master_key "$P1" "$s1"); k1=$(subkey "$m1" layer1); a1=$(subkey "$m1" mac1)
    kp=$(subkey "$m1$m2" permutation)
    mapfile -t PERM < <(permutation "$kp" "$n_total")

    mkdir "$WORK/p"; off=$(( 16 + 4 * n_total ))
    for ((k=0; k<n_total; k++)); do       # position k contient le morceau PERM[k]
        slice "$WORK/l2" "$off" "${LENS[k]}" > "$WORK/p/${PERM[k]}"; off=$(( off + LENS[k] ))
    done
    for ((i=0; i<n_real; i++)); do cat "$WORK/p/$i"; done > "$WORK/c1t"

    size=$(fsize "$WORK/c1t"); (( size > 32 )) || die "mot de passe 1 incorrect ou archive corrompue"
    slice "$WORK/c1t" 0 $(( size - 32 )) > "$WORK/c1"
    tag=$(read_hex "$WORK/c1t" $(( size - 32 )) 32)
    hmac_init "$a1"; calc=$({ hex2bin "$s1"; cat "$WORK/c1"; } | hmac)
    [ "$calc" = "$tag" ] || die "mot de passe 1 incorrect ou archive corrompue"
    ctr "$k1" "$s1" < "$WORK/c1" > "$WORK/body"

    local clen nlen name out j
    clen=$(read_int "$WORK/body" 0 8)
    nlen=$(read_int "$WORK/body" $(( 8 + clen )) 2)
    name=$(slice "$WORK/body" $(( 10 + clen )) "$nlen"); name=$(basename -- "$name")
    [ -n "$name" ] && [ "$name" != "." ] && [ "$name" != ".." ] || name="restored.bin"
    out="$(dirname "$(readlink -f "$in")")/dec_$name"; j=1
    while [ -e "$out" ]; do out="$(dirname "$(readlink -f "$in")")/dec_${j}_$name"; j=$(( j + 1 )); done
    slice "$WORK/body" 8 "$clen" | xz -dc "${XZ_OPTS[@]}" > "$out"
    echo "Fichier restauré : $out"
}

# ================================ MENU ================================
case "${1:-}" in
    enc) [ $# -eq 2 ] || die "usage : $0 enc FICHIER"; encrypt "$2" ;;
    dec) [ $# -eq 2 ] || die "usage : $0 dec FICHIER.pzc"; decrypt "$2" ;;
    "")
        echo "PuzzleCrypt v1 (Bash)"
        echo "1. Chiffrer un fichier"
        echo "2. Déchiffrer un fichier"
        read -rp "Choisissez une option (1 ou 2) : " opt
        read -rp "Fichier : " f
        case "$opt" in 1) encrypt "$f" ;; 2) decrypt "$f" ;; *) die "option invalide" ;; esac ;;
    *) die "usage : $0 [enc|dec FICHIER]" ;;
esac
