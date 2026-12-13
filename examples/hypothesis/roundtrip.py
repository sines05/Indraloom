def property(data):
    number, base = data["number"], data["base"]
    encode = {2: bin, 8: oct, 16: hex}[base]
    return int(encode(number), base) == number
