"""A small QR code encoder, so two-factor setup works with a phone's camera.

Byte mode, error correction level M, versions 1 to 10 (up to 213 bytes), which
comfortably fits an otpauth:// link. It follows ISO/IEC 18004 and the structure
of Project Nayuki's reference implementation. The result is an SVG with no
styles of its own, so it works under the UI's content security policy.
"""

# Per version (1-10) at level M: total codewords, error correction codewords per
# block, and number of blocks.
TOTAL_CODEWORDS = (26, 44, 70, 100, 134, 172, 196, 242, 292, 346)
ECC_PER_BLOCK = (10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
BLOCKS = (1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
ALIGNMENT = ((), (6, 18), (6, 22), (6, 26), (6, 30), (6, 34), (6, 22, 38), (6, 24, 42), (6, 26, 46), (6, 28, 50))
LEVEL_M = 0  # Format bits for error correction level M.


class TooLong(ValueError):
    pass


def bit(value, index):
    return (value >> index) & 1 == 1


def gf_multiply(x, y):
    """Multiply in GF(2^8) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1."""
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = gf_multiply(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = gf_multiply(root, 0x02)
    return result


def rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coefficient in enumerate(divisor):
            result[i] ^= gf_multiply(coefficient, factor)
    return result


def data_capacity(version):
    return TOTAL_CODEWORDS[version - 1] - ECC_PER_BLOCK[version - 1] * BLOCKS[version - 1]


def encode_data(payload, version):
    """Mode, length, payload, terminator, and padding, as data codewords."""
    capacity = data_capacity(version) * 8
    bits = [0, 1, 0, 0]  # Byte mode.
    length_bits = 8 if version < 10 else 16
    bits += [bit(len(payload), i) for i in range(length_bits - 1, -1, -1)]
    for byte in payload:
        bits += [bit(byte, i) for i in range(7, -1, -1)]
    bits += [0] * min(4, capacity - len(bits))
    bits += [0] * (-len(bits) % 8)
    codewords = [int("".join("1" if b else "0" for b in bits[i:i + 8]), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(codewords) < capacity // 8:
        codewords.append(pad)
        pad ^= 0xEC ^ 0x11
    return codewords


def add_ecc_and_interleave(data, version):
    blocks_count, ecc_length = BLOCKS[version - 1], ECC_PER_BLOCK[version - 1]
    raw = TOTAL_CODEWORDS[version - 1]
    short_blocks = blocks_count - raw % blocks_count
    short_length = raw // blocks_count
    divisor = rs_divisor(ecc_length)
    blocks, position = [], 0
    for index in range(blocks_count):
        length = short_length - ecc_length + (0 if index < short_blocks else 1)
        chunk = data[position:position + length]
        position += length
        ecc = rs_remainder(chunk, divisor)
        if index < short_blocks:
            chunk = chunk + [0]  # Placeholder so every block has the same length.
        blocks.append(chunk + ecc)
    result = []
    for i in range(len(blocks[0])):
        for j, block in enumerate(blocks):
            if i != short_length - ecc_length or j >= short_blocks:
                result.append(block[i])
    return result


class Matrix:
    def __init__(self, version):
        self.version = version
        self.size = version * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.function = [[False] * self.size for _ in range(self.size)]

    def set_function(self, x, y, dark):
        self.modules[y][x] = dark
        self.function[y][x] = True

    def draw_function_patterns(self):
        size = self.size
        for i in range(size):
            self.set_function(6, i, i % 2 == 0)
            self.set_function(i, 6, i % 2 == 0)
        for x, y in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    if 0 <= x + dx < size and 0 <= y + dy < size:
                        self.set_function(x + dx, y + dy, max(abs(dx), abs(dy)) not in (2, 4))
        positions = ALIGNMENT[self.version - 1]
        last = len(positions) - 1
        for i, x in enumerate(positions):
            for j, y in enumerate(positions):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue  # Those corners hold finder patterns.
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_function(x + dx, y + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format(0)
        if self.version >= 7:
            remainder = self.version
            for _ in range(12):
                remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
            bits = self.version << 12 | remainder
            for i in range(18):
                a, b = size - 11 + i % 3, i // 3
                self.set_function(a, b, bit(bits, i))
                self.set_function(b, a, bit(bits, i))

    def draw_format(self, mask):
        data = LEVEL_M << 3 | mask
        remainder = data
        for _ in range(10):
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
        bits = (data << 10 | remainder) ^ 0x5412
        size = self.size
        for i in range(6):
            self.set_function(8, i, bit(bits, i))
        self.set_function(8, 7, bit(bits, 6))
        self.set_function(8, 8, bit(bits, 7))
        self.set_function(7, 8, bit(bits, 8))
        for i in range(9, 15):
            self.set_function(14 - i, 8, bit(bits, i))
        for i in range(8):
            self.set_function(size - 1 - i, 8, bit(bits, i))
        for i in range(8, 15):
            self.set_function(8, size - 15 + i, bit(bits, i))
        self.set_function(8, size - 8, True)  # Always dark.

    def draw_codewords(self, codewords):
        size, index, total = self.size, 0, len(codewords) * 8
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5  # Skip the vertical timing pattern.
            upward = (right + 1) & 2 == 0
            for vertical in range(size):
                y = size - 1 - vertical if upward else vertical
                for x in (right, right - 1):
                    if not self.function[y][x] and index < total:
                        self.modules[y][x] = bit(codewords[index >> 3], 7 - (index & 7))
                        index += 1
            right -= 2

    def apply_mask(self, mask):
        conditions = (
            lambda x, y: (x + y) % 2 == 0,
            lambda x, y: y % 2 == 0,
            lambda x, y: x % 3 == 0,
            lambda x, y: (x + y) % 3 == 0,
            lambda x, y: (x // 3 + y // 2) % 2 == 0,
            lambda x, y: x * y % 2 + x * y % 3 == 0,
            lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
            lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
        )
        condition = conditions[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.function[y][x] and condition(x, y):
                    self.modules[y][x] = not self.modules[y][x]

    def penalty(self):
        """The standard's score for how hard a mask makes the code to read."""
        size, modules, score = self.size, self.modules, 0

        def add_run(length, history):
            if history[0] == 0:
                length += size  # The light border before the first run.
            history.pop()
            history.insert(0, length)

        def finder_like(history):
            n = history[1]
            core = n > 0 and history[2] == history[4] == history[5] == n and history[3] == n * 3
            return (int(core and history[0] >= n * 4 and history[6] >= n)
                    + int(core and history[6] >= n * 4 and history[0] >= n))

        lines = modules + [[modules[y][x] for y in range(size)] for x in range(size)]
        for line in lines:
            color, run, history = False, 0, [0] * 7
            for value in line:
                if value == color:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    add_run(run, history)
                    if not color:
                        score += finder_like(history) * 40
                    color, run = value, 1
            if color:
                add_run(run, history)
                run = 0
            add_run(run + size, history)  # The light border after the last run.
            score += finder_like(history) * 40
        for y in range(size - 1):
            for x in range(size - 1):
                if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(row) for row in modules)
        total = size * size
        # 10 points for each full 5% the dark share is away from half. (Exactly half
        # can't happen: every QR code has an odd number of modules.)
        score += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
        return score


def encode(text, mask=None):
    """Return the QR code for text as rows of booleans (True is dark)."""
    payload = text.encode("utf-8")
    version = next((v for v in range(1, 11)
                    if 4 + (8 if v < 10 else 16) + 8 * len(payload) <= data_capacity(v) * 8), None)
    if version is None:
        raise TooLong(f"Too long for a QR code here ({len(payload)} bytes).")
    codewords = add_ecc_and_interleave(encode_data(payload, version), version)

    def build(choice):
        matrix = Matrix(version)
        matrix.draw_function_patterns()
        matrix.draw_codewords(codewords)
        matrix.apply_mask(choice)
        matrix.draw_format(choice)
        return matrix

    if mask is None:
        mask = min(range(8), key=lambda choice: build(choice).penalty())
    return build(mask).modules


def svg(text, border=4):
    """The QR code as an SVG drawing; dark modules use currentColor."""
    modules = encode(text)
    size = len(modules) + border * 2
    path = "".join(f"M{x + border},{y + border}h1v1h-1z"
                   for y, row in enumerate(modules) for x, dark in enumerate(row) if dark)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" class="qr" role="img" '
            f'aria-label="QR code" shape-rendering="crispEdges"><rect width="{size}" height="{size}" '
            f'fill="#fff"/><path d="{path}" fill="#000"/></svg>')
