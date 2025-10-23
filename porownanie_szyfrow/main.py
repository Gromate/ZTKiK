import os
import time
import argparse
import csv
import math
import statistics
from typing import List, Tuple, Dict

from cryptography.hazmat.primitives import hashes, serialization, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


# ------------------------ Konfiguracja pomiaru ------------------------
KEY_COUNTS = [1, 10, 100, 1000]
RSA_KEY_SIZES = [2048, 3072]  # opcjonalnie dodać 4096
AES_KEY_SIZES = [128, 256]  # w bitach
TRIPLEDES_KEY_SIZE = 168  # w bitach (keying option 1 -> 24 bajty)

# Rozmiary danych do testów szyfr./deszyfr.
DATA_SIZES = [128, 512, 2 * 1024, 8 * 1024, 32 * 1024, 1 * 1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024]
# Dla RSA ograniczymy rozmiary wiadomości (OAEP + SHA-256): bezpiecznie do ~ key_size_bytes - 2*hLen - 2
RSA_MAX_TEST_SIZE = 300

# Liczba powtórzeń dla każdego pomiaru szyfrowania; pomiar >=30 wymagane w zadaniu
REPETITIONS = 32
WARMUP = 2  # pominąć pierwsze 1-2 pomiary

# ------------------------ Narzędzia pomocnicze ------------------------

def stats_from_list(ts: List[float]) -> Dict[str, float]:
    """Zwraca średnią, medianę, 95. percentyl oraz sumę z listy czasów.
    Oczekuje, że ts jest listą (już po usunięciu warm-up).
    """
    if not ts:
        return {"mean": float('nan'), "median": float('nan'), "p95": float('nan'), "total": 0.0}
    mean = statistics.mean(ts)
    median = statistics.median(ts)
    sorted_ts = sorted(ts)
    idx95 = min(len(sorted_ts) - 1, math.ceil(0.95 * len(sorted_ts)) - 1)
    p95 = sorted_ts[idx95]
    total = sum(ts)
    return {"mean": mean, "median": median, "p95": p95, "total": total}


# ------------------------ Generowanie kluczy ------------------------

def measure_rsa_keygen(key_size: int, count: int) -> Dict[str, float]:
    times = []
    for i in range(count):
        t0 = time.perf_counter()
        # generowanie prywatnego klucza RSA
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size, backend=default_backend())
        t1 = time.perf_counter()
        times.append(t1 - t0)
        # usuń referencję (GC)
        del private_key
    return stats_from_list(times)


def measure_aes_keygen(key_bits: int, count: int) -> Dict[str, float]:
    # dla AES generujemy losowy klucz (os.urandom) - bardzo szybkie, więc pomiary dadzą krótkie czasy
    times = []
    nbytes = key_bits // 8
    for i in range(count):
        t0 = time.perf_counter()
        k = os.urandom(nbytes)
        t1 = time.perf_counter()
        times.append(t1 - t0)
        del k
    return stats_from_list(times)


def measure_3des_keygen(key_bits: int, count: int) -> Dict[str, float]:
    # 3DES keying option 1: 24 bajty (192 bitów fizycznie, efektywnie 168)
    times = []
    nbytes = 24
    for i in range(count):
        t0 = time.perf_counter()
        k = os.urandom(nbytes)
        t1 = time.perf_counter()
        times.append(t1 - t0)
        del k
    return stats_from_list(times)


# ------------------------ Szyfrowanie / Deszyfrowanie ------------------------

def aes_gcm_encrypt_decrypt_test(key_bits: int, data: bytes, repetitions: int = REPETITIONS) -> Dict[str, Dict[str, float]]:
    key = AESGCM.generate_key(bit_length=key_bits)
    aesgcm = AESGCM(key)
    nonce_len = 12
    encrypt_times = []
    decrypt_times = []
    for i in range(repetitions):
        nonce = os.urandom(nonce_len)
        t0 = time.perf_counter()
        ct = aesgcm.encrypt(nonce, data, associated_data=None)
        t1 = time.perf_counter()
        encrypt_times.append(t1 - t0)

        t0 = time.perf_counter()
        pt = aesgcm.decrypt(nonce, ct, associated_data=None)
        t1 = time.perf_counter()
        decrypt_times.append(t1 - t0)
        # sanity check
        if pt != data:
            raise ValueError("AES-GCM: odszyfrowany tekst nie zgadza się z oryginałem")
    # usuń warmup
    encrypt_times = encrypt_times[WARMUP:]
    decrypt_times = decrypt_times[WARMUP:]
    return {"encrypt": stats_from_list(encrypt_times), "decrypt": stats_from_list(decrypt_times)}


def tripledes_cbc_encrypt_decrypt_test(key_bytes: bytes, data: bytes, repetitions: int = REPETITIONS) -> Dict[str, Dict[str, float]]:
    # key_bytes: 24 bajty
    assert len(key_bytes) == 24
    iv_len = 8  # 3DES block size = 8
    encrypt_times = []
    decrypt_times = []
    for i in range(repetitions):
        iv = os.urandom(iv_len)
        cipher = Cipher(algorithms.TripleDES(key_bytes), modes.CBC(iv), backend=default_backend())
        padder = sym_padding.PKCS7(algorithms.TripleDES.block_size).padder()
        unpadder = sym_padding.PKCS7(algorithms.TripleDES.block_size).unpadder()

        t0 = time.perf_counter()
        padded = padder.update(data) + padder.finalize()
        encryptor = cipher.encryptor()
        ct = encryptor.update(padded) + encryptor.finalize()
        t1 = time.perf_counter()
        encrypt_times.append(t1 - t0)

        t0 = time.perf_counter()
        # tworzymy nowy cipher/IV w realnym użyciu IV byłoby znane
        cipher2 = Cipher(algorithms.TripleDES(key_bytes), modes.CBC(iv), backend=default_backend())
        decryptor = cipher2.decryptor()
        padded_pt = decryptor.update(ct) + decryptor.finalize()
        pt = unpadder.update(padded_pt) + unpadder.finalize()
        t1 = time.perf_counter()
        decrypt_times.append(t1 - t0)

        if pt != data:
            raise ValueError("3DES-CBC: odszyfrowany tekst nie zgadza się z oryginałem")
    encrypt_times = encrypt_times[WARMUP:]
    decrypt_times = decrypt_times[WARMUP:]
    return {"encrypt": stats_from_list(encrypt_times), "decrypt": stats_from_list(decrypt_times)}


def rsa_oaep_encrypt_decrypt_test(private_key, data: bytes, repetitions: int = REPETITIONS) -> Dict[str, Dict[str, float]]:
    public_key = private_key.public_key()
    encrypt_times = []
    decrypt_times = []
    for i in range(repetitions):
        t0 = time.perf_counter()
        ct = public_key.encrypt(
            data,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        t1 = time.perf_counter()
        encrypt_times.append(t1 - t0)

        t0 = time.perf_counter()
        pt = private_key.decrypt(
            ct,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        t1 = time.perf_counter()
        decrypt_times.append(t1 - t0)
        if pt != data:
            raise ValueError("RSA-OAEP: odszyfrowany tekst nie zgadza się z oryginałem")
    encrypt_times = encrypt_times[WARMUP:]
    decrypt_times = decrypt_times[WARMUP:]
    return {"encrypt": stats_from_list(encrypt_times), "decrypt": stats_from_list(decrypt_times)}


# ------------------------ Funkcja wykonująca wszystkie pomiary ------------------------

def run_all_measurements(out_csv: str = None, key_counts: List[int] = KEY_COUNTS, data_sizes: List[int] = DATA_SIZES):
    rows = []

    print("=== Pomiar czasu generowania kluczy ===")
    # RSA
    for ks in RSA_KEY_SIZES:
        for count in key_counts:
            s = measure_rsa_keygen(ks, count)
            print(f"RSA {ks}b - count={count}: mean={s['mean']:.6f}s median={s['median']:.6f}s p95={s['p95']:.6f}s total={s['total']:.6f}s")
            rows.append(("keygen", "RSA", ks, count, s['mean'], s['median'], s['p95'], s['total']))

    # AES
    for ks in AES_KEY_SIZES:
        for count in key_counts:
            s = measure_aes_keygen(ks, count)
            print(f"AES {ks}b - count={count}: mean={s['mean']:.9f}s median={s['median']:.9f}s p95={s['p95']:.9f}s total={s['total']:.9f}s")
            rows.append(("keygen", "AES", ks, count, s['mean'], s['median'], s['p95'], s['total']))

    # 3DES
    for count in key_counts:
        s = measure_3des_keygen(TRIPLEDES_KEY_SIZE, count)
        print(f"3DES {TRIPLEDES_KEY_SIZE}b - count={count}: mean={s['mean']:.9f}s median={s['median']:.9f}s p95={s['p95']:.9f}s total={s['total']:.9f}s")
        rows.append(("keygen", "3DES", TRIPLEDES_KEY_SIZE, count, s['mean'], s['median'], s['p95'], s['total']))

    print("\n=== Pomiar szyfrowania/deszyfrowania dla rozmiarów danych ===")
    # AES (GCM)
    for ks in AES_KEY_SIZES:
        for sz in data_sizes:
            data = os.urandom(sz)
            res = aes_gcm_encrypt_decrypt_test(ks, data)
            e = res['encrypt']; d = res['decrypt']
            print(f"AES-{ks}b {sz}B ENC mean={e['mean']:.6e}s med={e['median']:.6e}s p95={e['p95']:.6e}s total={e['total']:.6e}s")
            print(f"AES-{ks}b {sz}B DEC mean={d['mean']:.6e}s med={d['median']:.6e}s p95={d['p95']:.6e}s total={d['total']:.6e}s")
            rows.append(("enc", "AES", ks, sz, 'enc_mean', e['mean'], e['median'], e['p95']))
            rows.append(("dec", "AES", ks, sz, 'dec_mean', d['mean'], d['median'], d['p95']))

    # 3DES (CBC)
    for sz in data_sizes:
        key_3des = os.urandom(24)
        data = os.urandom(sz)
        res = tripledes_cbc_encrypt_decrypt_test(key_3des, data)
        e = res['encrypt']; d = res['decrypt']
        print(f"3DES-168b {sz}B ENC mean={e['mean']:.6e}s med={e['median']:.6e}s p95={e['p95']:.6e}s")
        print(f"3DES-168b {sz}B DEC mean={d['mean']:.6e}s med={d['median']:.6e}s p95={d['p95']:.6e}s")
        rows.append(("enc", "3DES", TRIPLEDES_KEY_SIZE, sz, 'enc_mean', e['mean'], e['median'], e['p95']))
        rows.append(("dec", "3DES", TRIPLEDES_KEY_SIZE, sz, 'dec_mean', d['mean'], d['median'], d['p95']))

    # RSA (tylko małe wiadomości)
    for ks in RSA_KEY_SIZES:
        print(f"Generuję klucz RSA {ks}b do testu szyfrowania... (to może chwilę potrwać)")
        priv = rsa.generate_private_key(public_exponent=65537, key_size=ks, backend=default_backend())
        # wybierz kilka małych rozmiarów <= RSA_MAX_TEST_SIZE
        rsa_sizes = [s for s in [16, 64, 128, 192, 256] if s <= RSA_MAX_TEST_SIZE]
        for sz in rsa_sizes:
            data = os.urandom(sz)
            res = rsa_oaep_encrypt_decrypt_test(priv, data)
            e = res['encrypt']; d = res['decrypt']
            print(f"RSA-{ks}b {sz}B ENC mean={e['mean']:.6e}s med={e['median']:.6e}s p95={e['p95']:.6e}s")
            print(f"RSA-{ks}b {sz}B DEC mean={d['mean']:.6e}s med={d['median']:.6e}s p95={d['p95']:.6e}s")
            rows.append(("enc", "RSA", ks, sz, 'enc_mean', e['mean'], e['median'], e['p95']))
            rows.append(("dec", "RSA", ks, sz, 'dec_mean', d['mean'], d['median'], d['p95']))

    # Zapis do CSV jeśli podano
    if out_csv:
        header = ["type", "algo", "key_or_bits", "count_or_size", "label", "val1", "val2", "val3"]
        with open(out_csv, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(header)
            for r in rows:
                writer.writerow(r)
        print(f"Wyniki zapisane do {out_csv}")


# ------------------------ CLI ------------------------

def parse_args():
    p = argparse.ArgumentParser(description="Porównanie szyfrów RSA, AES, 3DES - pomiary czasowe")
    p.add_argument('--out', '-o', help='ścieżka do pliku CSV z wynikami', default=None)
    p.add_argument('--repetitions', '-r', type=int, help='liczba powtórzeń dla pomiarów szyfr./deszyfr.', default=REPETITIONS)
    p.add_argument('--warmup', type=int, help='liczba pominiętych próbek (warm-up)', default=WARMUP)
    p.add_argument('--keycounts', nargs='+', type=int, help='list of key counts to measure', default=KEY_COUNTS)
    p.add_argument('--sizes', nargs='+', type=int, help='list of data sizes (B) for encryption tests', default=DATA_SIZES)
    args = p.parse_args()
    return args


def main():
    args = parse_args()
    global REPETITIONS, WARMUP
    REPETITIONS = args.repetitions
    WARMUP = args.warmup
    print(f"Uruchamiam pomiary: repetitions={REPETITIONS}, warmup={WARMUP}")
    run_all_measurements(out_csv=args.out, key_counts=args.keycounts, data_sizes=args.sizes)


if __name__ == '__main__':
    main()
