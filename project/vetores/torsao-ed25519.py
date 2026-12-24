# Gera os 8 pontos de ordem pequena (subgrupo de torção, ordem 8) da curva Ed25519, na forma
# comprimida de 32 bytes que vai no campo `data` da chave pública do libp2p (P31 (c)).
#
# Comando: python3 -I project/vetores/torsao-ed25519.py
# Saída: os 8 hex, ordenados. O CI não roda este script; os valores fixados em
# `crates/identity/tests/weak_keys.rs` saem dele.

p = 2**255 - 19
d = (-121665 * pow(121666, p - 2, p)) % p
L = 2**252 + 27742317777372353535851937790883648493


def inv(x):
    return pow(x % p, p - 2, p)


def add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    k = d * x1 * x2 * y1 * y2 % p
    x3 = (x1 * y2 + x2 * y1) * inv(1 + k) % p
    y3 = (y1 * y2 + x1 * x2) * inv(1 - k) % p
    return (x3, y3)


def mul(P, n):
    R = (0, 1)
    Q = P
    while n:
        if n & 1:
            R = add(R, Q)
        Q = add(Q, Q)
        n >>= 1
    return R


def sqrt_mod(a):
    a %= p
    if a == 0:
        return 0
    x = pow(a, (p + 3) // 8, p)
    if x * x % p != a:
        x = x * pow(2, (p - 1) // 4, p) % p
    assert x * x % p == a
    return x


def decompress(enc):
    y = int.from_bytes(enc, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    assert y < p
    u = (y * y - 1) % p
    v = (d * y * y + 1) % p
    x = sqrt_mod(u * inv(v) % p)
    if (x & 1) != sign:
        x = (-x) % p
    return (x, y)


def compress(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


# [L]P de um ponto qualquer cai no subgrupo de torção; achamos um de ordem 8 e listamos os múltiplos.
pts = set()
for cand in range(2, 5000):
    try:
        P = decompress(cand.to_bytes(32, "little"))
    except AssertionError:
        continue
    T = mul(P, L)
    cur = (0, 1)
    for _ in range(8):
        pts.add(compress(cur))
        cur = add(cur, T)
    if len(pts) == 8:
        break

assert len(pts) == 8, len(pts)
for enc in sorted(pts):
    print(enc.hex())
