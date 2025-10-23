import math

base_table = [
        8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
        6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074
]

def encode(string, a, b):
    encoded_string = ""
    for letter in  string:
        letter_number = ord(letter.lower())-97
        encoded_string += chr((a*letter_number + b) % 26 + 97)

    return encoded_string

def decode(string, a, b):
    decoded_string = ""
    for letter in string:
        letter_number = ord(letter.lower())-97
        decoded_string += chr(pow(a, -1, 26)*(letter_number - b) % 26 + 97)
    return decoded_string

def histogram(string):
    d = dict()
    for c in string:
        if c not in d:
            d[c] = 1
        else:
            d[c] += 1
    return d

def sort_dict(dictionary):
    return dict(sorted(dictionary.items(), key=lambda item: item[1], reverse=True))

def print_hist(h):
    for c in h:
        print (c, h[c])

def calculate_delta(base_table, encoded_text):
    histogram_dict = histogram(encoded_text)
    length = len(encoded_text)

    frequency_texts_fraction = [x / 100 for x in base_table]
    for letter in histogram_dict:
        #frequency_texts_fraction[ord(letter)-97] -= histogram_dict[letter] / length
        histogram_dict[letter] = frequency_texts_fraction[ord(letter)-97] - histogram_dict[letter] / length

    return histogram_dict

def abs_table(table: dict):
    for index, key in enumerate(table):
        table[key] = abs(table[key])

    return table

text = "whendaylightfadesandshadowscreepalongtheancientmossystonesilentghostsofmemoriesweepthroughhallsofgoldandbone"

print(encode(text, 3, 7))
print(histogram(encode(text, 3, 7)))
calculate_delta(base_table, text)
cipher_delta = calculate_delta(base_table, text)
cipher_delta = abs_table(cipher_delta)
print(cipher_delta)
print(min(cipher_delta, key=cipher_delta.get))

print(ord('p') - ord('e'))
print(chr(11 + 97))

