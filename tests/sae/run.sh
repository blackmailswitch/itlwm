#!/bin/sh
# Host-side check of the SAE math (needs gcc, libssl-dev, python3-cryptography).
# Extracts the crypto section of ieee80211_sae.c and compares it with an
# independent Python implementation.
set -e
cd "$(dirname "$0")"
F=../../itl80211/openbsd/net80211/ieee80211_sae.c
s=$(grep -n '^typedef struct { uint32_t v\[8\]; } u256_t;' $F | cut -d: -f1)
e=$(grep -n '^static int sae_send_commit' $F | cut -d: -f1)
sed -n "${s},$((e-1))p" $F > crypto_new.inc
gcc -O2 -w -o /tmp/sae_loop loop.c -lcrypto && /tmp/sae_loop > /tmp/sae_c.out
python3 loop.py > /tmp/sae_py.out
diff /tmp/sae_c.out /tmp/sae_py.out && echo "SAE math OK"
