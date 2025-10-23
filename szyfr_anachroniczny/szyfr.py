import math
import collections
import itertools

ALPHABET_SIZE = 26
A = [3, 5, 7, 11, 15, 17, 19, 21, 23, 25]
B = list(range(ALPHABET_SIZE))

BASE_VALUES = [
    0.082, # a
    0.015, # b
    0.028, # c
    0.043, # d
    0.127, # e
    0.022, # f
    0.020, # g
    0.061, # h
    0.070, # i
    0.002, # j
    0.008, # k
    0.040, # l
    0.024, # m
    0.067, # n
    0.075, # o
    0.019, # p
    0.001, # q
    0.060, # r
    0.063, # s
    0.091, # t
    0.028, # u
    0.001, # v
    0.024, # w
    0.001, # x
    0.020, # y
    0.001, # z
]

def encode(input: str, a: int, b: int):
    out = []
    for l in input:
        val = ord(l.lower()) - ord('a')
        encoded = (a * val + b) % ALPHABET_SIZE
        out.append(chr(encoded + ord('a')))

    return "".join(out)

def decode(input: str, a: int, b: int):
    out = []
    for l in input:
        val = ord(l.lower()) - ord('a')
        decoded = a * (val - b) % ALPHABET_SIZE
        out.append(chr(decoded + ord('a')))

    return "".join(out)

def get_combinations(input: str):
    for a in A:
        for b in B:
            print(decode(input, pow(a, -1, ALPHABET_SIZE), b))


def get_stats(input: str):
    occurences = [0 for _ in range(ALPHABET_SIZE)]

    for char in input:
        occurences[ord(char) - ord('a')] += 1

    return [o / len(input) for o in occurences]

def get_distance_score(input: str):
    input_stats = get_stats(input)
    return sum([abs(input_stats[i] - BASE_VALUES[i]) for i in range(ALPHABET_SIZE)])

def get_chi_squared_score(input: str):
    observed = [0 for _ in range(ALPHABET_SIZE)]
    for char in input:
        observed[ord(char) - ord('a')] += 1

    expected = [freq * len(input) for freq in BASE_VALUES]

    chi_squared = 0
    for i in range(ALPHABET_SIZE):
        if expected[i] > 0:
            chi_squared += ((observed[i] - expected[i]) ** 2) / expected[i]

    return chi_squared


def brute_force(input: str, fn):
    out = ""
    min_val = 1000

    for a in A:
        for b in B:
            decoded = decode(input, pow(a, -1, ALPHABET_SIZE), b)
            score = fn(decoded)
            if score < min_val:
                out = decoded
                min_val = score

    return out

# --- Helper Functions ---
def gcd(a, b):
    """Computes the greatest common divisor of a and b."""
    return math.gcd(a, b)

def modInverse(n: int, m: int) -> int | None:
    if gcd(n, m) != 1:
        return None
    try:
        return pow(n, -1, m)
    except ValueError:
        return None

def is_plausible_english(text: str) -> bool:
    # Checks for the presence of very common short words.
    common_words = ["the", "and", "be", "to", "of", "have", "in"]
    text_padded = f" {text.lower()} "
    
    score = 0
    for word in common_words:
        if word in text_padded:
            score += 1
    
    return score >= 2

def decode_from_equations(ciphertext: str, c_char1: str, p_char1: str, c_char2: str, p_char2: str):
    """
    Rozwiązuje układ:
      c1 = a*p1 + b  (mod 26)
      c2 = a*p2 + b  (mod 26)
    """
    # konwersja liter -> indeksy 0..25
    c1 = ord(c_char1.lower()) - ord('a')
    c2 = ord(c_char2.lower()) - ord('a')
    p1 = ord(p_char1.lower()) - ord('a')
    p2 = ord(p_char2.lower()) - ord('a')

    delta_p = (p2 - p1) % ALPHABET_SIZE
    inv_delta_p = modInverse(delta_p, ALPHABET_SIZE)
    if inv_delta_p is None:
        # nieodwracalny delta -> brak rozwiązania
        return None

    a = ( (c2 - c1) % ALPHABET_SIZE ) * inv_delta_p % ALPHABET_SIZE

    # sprawdź że a jest dopuszczalne (należy do listy A)
    if a not in A:
        return None

    b = (c1 - a * p1) % ALPHABET_SIZE

    decoded = decode(ciphertext, a, b)
    return (a, b, decoded)


def n_hypotheses(ciphertext: str, num_common_letters: int = 6):
    print(f"Decoding with N-Hypotheses Method (Top {num_common_letters} Letters)")
    
    ENGLISH_FREQUENCIES = "etaoinshrdlu"
    
    # Most common letters in the ciphertext
    ciphertext_counts = collections.Counter(c for c in ciphertext if 'a' <= c <= 'z')
    if len(ciphertext_counts) < 2:
        print("Ciphertext is too short for this attack.")
        return

    top_cipher_chars = [item[0] for item in ciphertext_counts.most_common(num_common_letters)]
    top_english_chars = ENGLISH_FREQUENCIES[:num_common_letters]
    
    print(f"Top ciphertext letters: {top_cipher_chars}")
    print(f"Assuming they map to a permutation of: {list(top_english_chars)}\n")

    # Generate all combinations of pairs to form equation systems
    ciphertext_pairs = list(itertools.combinations(top_cipher_chars, 2))
    english_pairs = list(itertools.combinations(top_english_chars, 2))

    found_keys = set()
    solutions = []

    for c_pair in ciphertext_pairs:
        for p_pair in english_pairs:
            c1_char, c2_char = c_pair
            p1_char, p2_char = p_pair
            
            c1, c2 = ord(c1_char) - ord('a'), ord(c2_char) - ord('a')
            p1, p2 = ord(p1_char) - ord('a'), ord(p2_char) - ord('a')

            # Test both mappings: (c1->p1, c2->p2) and (c1->p2, c2->p1)
            for p_val1, p_val2 in [(p1, p2), (p2, p1)]:
                delta_p = (p_val2 - p_val1) % ALPHABET_SIZE
                delta_p_inv = modInverse(delta_p, ALPHABET_SIZE)

                if delta_p_inv is not None:
                    delta_c = (c2 - c1) % ALPHABET_SIZE
                    
                    a = (delta_c * delta_p_inv) % ALPHABET_SIZE
                    if a not in A:
                        continue
                        
                    b = (c1 - a * p_val1) % ALPHABET_SIZE
                    key = (a, b)
                    
                    if key not in found_keys:
                        found_keys.add(key)
                        decrypted_text = decode(ciphertext, a, b)
                        
                        if is_plausible_english(decrypted_text):
                            print(f"Plausible key found: a={a}, b={b}")
                            solution_snippet = decrypted_text[:100]
                            print(f"Decryption: '{solution_snippet}...'\n")
                            solutions.append((key, decrypted_text))

    if not solutions:
        print("Attack failed. No plausible keys were found.")
    
    return solutions

input = "whendaylightfadesandshadowscreepalongtheancientmossystonesilentghostsofmemoriesweepthroughhallsofgoldandbone"
encoded = encode(input, 5, 3)


print(encoded)
print("====================================================")
print("Brute force decoding (Distance Score):")
print(brute_force(encoded, get_distance_score))
print("Brute force decoding (Chi squared Score):")
print(brute_force(encoded, get_chi_squared_score))

print("====================================================")
c = collections.Counter(input)
print("Most common letters in input:")
print(c.most_common(2))
print(n_hypotheses(encoded))
print("====================================================")
print("Decoded text (Known a, b):")
print(decode(encoded, 21, 3))