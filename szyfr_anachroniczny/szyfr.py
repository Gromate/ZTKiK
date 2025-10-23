import math
import collections
import itertools
from collections import Counter
import matplotlib.pyplot as plt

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
        decoded = mod_inverse(a, ALPHABET_SIZE) * (val - b) % ALPHABET_SIZE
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

def gcd(a, b):
    """Computes the greatest common divisor of a and b."""
    return math.gcd(a, b)

def mod_inverse(n: int, m: int) -> int | None:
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

def solve_equations(p1_char, c1_char, p2_char, c2_char):
    m = 26
    p1 = ord(p1_char) - ord('a')
    c1 = ord(c1_char) - ord('a')
    p2 = ord(p2_char) - ord('a')
    c2 = ord(c2_char) - ord('a')

    p_diff = (p1 - p2) % m
    c_diff = (c1 - c2) % m

    # Oblicz a = (c1 - c2) * (p1 - p2)^-1
    p_diff_inv = mod_inverse(p_diff, m)
    if p_diff_inv is None:
        return None

    a = (c_diff * p_diff_inv) % m
    if gcd(a, m) != 1:
        return None
    b = (c1 - p1 * a) % m

    return (a, b)


def frequency_decode(ciphertext: str, num_common_letters: int = 6):
    print(f"Decoding with N-Hypotheses Method (Top {num_common_letters} Letters)")
    
    ENGLISH_FREQUENCIES = "etaoinshrdlu"
    
    # Most common letters in the ciphertext
    ciphertext_counts = collections.Counter(c for c in ciphertext if 'a' <= c <= 'z')
    if len(ciphertext_counts) < 2:
        print("Ciphertext is too short for this attack.")
        return

    # Top 'num_common_letters' chars in ciphertext and English
    top_cipher_chars = [item[0] for item in ciphertext_counts.most_common(num_common_letters)]
    top_english_chars = ENGLISH_FREQUENCIES[:num_common_letters]
    
    print(f"Top ciphertext letters: {top_cipher_chars}")
    print(f"Assuming they map to a permutation of: {list(top_english_chars)}\n")

    # Generate all combinations of pairs to form equation systems
    ciphertext_pairs = list(itertools.combinations(top_cipher_chars, 2))
    english_pairs = list(itertools.combinations(top_english_chars, 2))

    found_keys = set()
    found_solutions = 0
    solutions = []

    # Pętle do tworzenia par do hipotez (np. ('b', 'y') z ('e', 't'))
    # c - litery z szyfrogramu
    # p - litery z języka angielskiego
    for i in range(len(top_cipher_chars)):
        for j in range(i + 1, len(top_cipher_chars)):
            c1 = top_cipher_chars[i]
            c2 = top_cipher_chars[j]

            for k in range(len(top_english_chars)):
                for l in range(k + 1, len(top_english_chars)):
                    p1 = top_english_chars[k]
                    p2 = top_english_chars[l]

                    # Hipoteza A: c1 -> p1, c2 -> p2
                    key = solve_equations(p1, c1, p2, c2)
                    if key:
                        plaintext = decode(ciphertext, key[0], key[1])
                        if is_plausible_english(plaintext):
                            found_solutions += 1
                            solutions.append((key[0], key[1]))
                            print(f"Found plausible key: a={key[0]}, b={key[1]}")
                            print(f"Decoded text snippet: {plaintext[:100]}...\n")

                    # Hipoteza B: c1 -> p2, c2 -> p1
                    key = solve_equations(p2, c1, p1, c2)
                    if key:
                        plaintext = decode(ciphertext, key[0], key[1])
                        if is_plausible_english(plaintext):
                            found_solutions += 1
                            solutions.append((key[0], key[1]))
                            print(f"Found plausible key: a={key[0]}, b={key[1]}")
                            print(f"Decoded text snippet: {plaintext[:100]}...\n")
    if not solutions:
        print("Attack failed. No plausible keys were found.")
    
    return solutions

input = "whendaylightfadesandshadowscreepalongtheancientmossystonesilentghostsofmemoriesweepthroughhallsofgoldandbone"
encoded = encode(input, 19, 4)

frequency = Counter(encoded)

sorted_frequency = dict(sorted(frequency.items(), key=lambda item: item[1], reverse=True))

plt.bar(sorted_frequency.keys(), sorted_frequency.values())
for i, (letter, count) in enumerate(sorted_frequency.items()):
    plt.text(i, count, str(count), ha='center', va='bottom')
plt.xlabel("Letters")
plt.ylabel("Frequency")
plt.title("Letter Frequency in Cyphertext")
plt.show()


print(encoded)
print("====================================================")
print("Brute force decoding (Distance Score):")
print(brute_force(encoded, get_distance_score))

print("====================================================")
c = collections.Counter(input)
print("Most common letters in input:")
print(c.most_common(2))
print(frequency_decode(encoded))
print("====================================================")
print("Decoded text (Known a, b):")
print(decode(encoded, 19, 4))