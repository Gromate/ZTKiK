import math

# Tabela częstości dla alfabetu angielskiego podana w zadaniu (indeks 0=A, 25=Z)
base_table = [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
    6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074
]

# Generowanie kolejności liter w języku angielskim na podstawie base_table
def get_english_freq_order(base_table):
    """Generuje listę liter od najczęstszej do najrzadszej."""
    # Tworzenie par (częstość, litera)
    freq_data = []
    for i, freq in enumerate(base_table):
        letter = chr(ord('A') + i)
        freq_data.append((freq, letter))
    
    # Sortowanie malejąco według częstości
    freq_data.sort(key=lambda item: item[0], reverse=True)
    
    # Zwracanie listy liter
    return [item[1] for item in freq_data]

ENGLISH_FREQ_ORDER = get_english_freq_order(base_table)
# Sprawdzenie: ['E', 'T', 'A', 'O', 'I', 'N', 'S', 'H', 'R', 'D', 'L', 'U', 'C', ...]

# Wartości klucza 'a', które mają odwrotność modulo 26
VALID_A_KEYS = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]

# --------------------------------------------------------------------------------
# FUNKCJE POMOCNICZE (bez zmian)
# --------------------------------------------------------------------------------

def get_mod_inverse(a, m):
    """Oblicza odwrotność modularną a^-1 mod m."""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"Odwrotność modularna dla {a} mod {m} nie istnieje.")

def decrypt(ciphertext, a, b):
    decoded_string = ""
    for letter in ciphertext:
        letter_number = ord(letter.lower())-97
        decoded_string += chr(pow(a, -1, 26)*(letter_number - b) % 26 + 97)
    return decoded_string

def get_char_freq(ciphertext):
    """Oblicza i zwraca listę liter szyfrogramu posortowaną wg częstotliwości."""
    freq = {}
    for char in ciphertext.upper():
        if 'A' <= char <= 'Z':
            freq[char] = freq.get(char, 0) + 1
    
    sorted_freq = sorted(freq.items(), key=lambda item: item[1], reverse=True)
    return [item[0] for item in sorted_freq]

def solve_affine_key(y1, y2, x1, x2):
    """Rozwiązuje układ kongruencji, zwraca (a, b) lub None."""
    delta_x = (x1 - x2) % 26
    delta_y = (y1 - y2) % 26
    
    g = math.gcd(delta_x, 26)
    
    if delta_y % g != 0:
        return None 
    
    m_prime = 26 // g
    delta_x_prime = delta_x // g
    delta_y_prime = delta_y // g
    
    try:
        delta_x_inv_prime = get_mod_inverse(delta_x_prime, m_prime)
    except ValueError:
        return None 
        
    a_0 = (delta_y_prime * delta_x_inv_prime) % m_prime
    
    for k in range(g):
        a = (a_0 + k * m_prime) % 26
        
        if a in VALID_A_KEYS:
            b = (y1 - a * x1) % 26
            return a, b
            
    return None 

# --------------------------------------------------------------------------------
# GŁÓWNA FUNKCJA ATAKU
# --------------------------------------------------------------------------------

def affine_cipher_attack_improved(ciphertext, max_hypotheses=4):
    """Atak iteracyjny z testowaniem hipotez oparty na częstościach."""
    ciphertext = ciphertext.upper().replace(' ', '')
    print(f"Szyfrogram do analizy: {ciphertext}")
    
    cipher_freq_order = get_char_freq(ciphertext)
    
    if len(cipher_freq_order) < 2:
        print("\n[BŁĄD] Szyfrogram za krótki.")
        return

    Y_list = cipher_freq_order[:max_hypotheses]
    X_list = ENGLISH_FREQ_ORDER[:max_hypotheses]

    hypothesis_count = 0
    
    # Testowanie wszystkich par (X1, X2) z X_list oraz wszystkich par (Y1, Y2) z Y_list
    for i in range(len(X_list)):
        X1 = X_list[i]
        x1 = ord(X1) - ord('A')
        for j in range(len(X_list)):
            X2 = X_list[j]
            x2 = ord(X2) - ord('A')
            
            if i == j: continue # Litery tekstu jawnego muszą być różne
            
            # Unikamy testowania par w odwrotnej kolejności, np. (E,T) i (T,E)
            # Wystarczy i < j, ponieważ permutacja w Y zostanie obsłużona później.
            if i > j: continue 

            for k in range(len(Y_list)):
                Y1 = Y_list[k]
                y1 = ord(Y1) - ord('A')
                for l in range(len(Y_list)):
                    Y2 = Y_list[l]
                    y2 = ord(Y2) - ord('A')
                    
                    if k == l: continue # Litery szyfrogramu muszą być różne
                    
                    hypothesis_count += 1
                    
                    print(f"\n[{hypothesis_count}] Hipoteza: ({X1} -> {Y1}) i ({X2} -> {Y2})")
                    key = solve_affine_key(y1, y2, x1, x2)
                    
                    if key:
                        a, b = key
                        print(f"   => ZNALEZIONY KLUCZ: a={a}, b={b}")
                        plaintext = decrypt(ciphertext, a, b)
                        print(f"   => ODSZYFROWANY TEKST: {plaintext}")
                        
                        # Prosta heurystyka sensowności
                        if any(word in plaintext.lower() for word in ['the', 'and', 'ing', 'is', 'to']):
                             print("\n🎉 Sukces! Odszyfrowany tekst jest sensowny.")
                             return
                        
                        print("   ⚠️ Odszyfrowany tekst nie wydaje się sensowny.")
                    else:
                        print("   => NIE ZNALEZIONO WAŻNEGO KLUCZA.")
                        
    print("\n--- Atak Zakończony: Żaden klucz nie dał sensownego tekstu. ---")

CIPHERTEXT = "vctuqhbofzcmwhqtjhuqjchqxvjngttahoxuzmcthunftumrxjjbjmxutjfotumzcxjmjxwrtrxgftjvttamcgxpzcchoojxwzxoqhuqkxut" 

affine_cipher_attack_improved(CIPHERTEXT, max_hypotheses=5)