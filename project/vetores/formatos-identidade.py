# Segunda implementação de formatos do `kin-identity`, para fixar vetores (P31 (i) e (ag)):
# o código de comparação do pareamento (`PairRequest::sas_code`), o `cert_hash` do tombstone, os
# bytes que o emissor do tombstone assina (emissor mestra e emissor autoridade) e a serialização dos
# certificados (v3, v4 e `KAUT`), da prova de frescor (`KFR`) e do tombstone (`KRV`), e o resumo
# dos tombstones que a prova carrega, e os bytes assinados dos certificados (v3, v4 e de
# autoridade) e da prova de frescor, e os do pedido de pareamento (`KPR`): a serialização e os
# bytes que as três chaves assinam como prova de posse.
#
# Comando: python3 -I project/vetores/formatos-identidade.py
# Saída: as constantes de `crates/identity/tests/format_vectors.rs`, já na sintaxe Rust. Só usa a
# biblioteca padrão. O CI não roda este script.
#
# Se um domínio, a ordem dos campos ou o enquadramento mudar de propósito (formato novo), mude aqui
# e no teste juntos.

import hashlib

# --- Ed25519 (RFC 8032): chave pública a partir da semente ---

P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P


def ed_add(a, b):
    x1, y1 = a
    x2, y2 = b
    k = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + k, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - k, P - 2, P) % P
    return (x3, y3)


def ed_base():
    y = 4 * pow(5, P - 2, P) % P
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * pow(2, (P - 1) // 4, P) % P
    assert x * x % P == x2
    if x % 2 != 0:
        x = P - x
    return (x, y)


def ed_public(seed):
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    result, point = (0, 1), ed_base()
    while scalar:
        if scalar & 1:
            result = ed_add(result, point)
        point = ed_add(point, point)
        scalar >>= 1
    x, y = result
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


# --- secp256k1: chave pública x-only (BIP-340) a partir do segredo ---

Q = 2**256 - 2**32 - 977
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def sec_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % Q == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], Q - 2, Q) % Q
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], Q - 2, Q) % Q
    x = (slope * slope - a[0] - b[0]) % Q
    return (x, (slope * (a[0] - x) - a[1]) % Q)


def nostr_public(secret):
    scalar = int.from_bytes(secret, "big")
    result, point = None, G
    while scalar:
        if scalar & 1:
            result = sec_add(result, point)
        point = sec_add(point, point)
        scalar >>= 1
    return result[0].to_bytes(32, "big")


# --- Enquadramentos ---


def protobuf_public(key):
    # libp2p: Type = Ed25519 (1), Data = 32 bytes.
    return bytes([0x08, 0x01, 0x12, 0x20]) + key


def len16(field):
    return len(field).to_bytes(2, "big") + field


def len32(field):
    return len(field).to_bytes(4, "big") + field


# --- Entradas fixas (as mesmas do teste) ---

MASTER_SEED = bytes([0x11]) * 32
SIGNING_SEED = bytes([0x22]) * 32
NETWORK_SEED = bytes([0x33]) * 32
AUTHORITY_SEED = bytes([0x44]) * 32
NOSTR_SECRET = bytes([0x55]) * 32
# Os 8 bytes de cada instante são distintos: um corte para 32 bits mudaria o vetor.
CERT_CREATED_AT = 0x0102030405060708
AUTHORITY_CREATED_AT = 0x1112131415161718
REVOKED_AT = 0x2122232425262728
CERT_SIGNATURE = bytes([0x5A]) * 64

master = protobuf_public(ed_public(MASTER_SEED))
signing = protobuf_public(ed_public(SIGNING_SEED))
network = protobuf_public(ed_public(NETWORK_SEED))
authority = protobuf_public(ed_public(AUTHORITY_SEED))
nostr = nostr_public(NOSTR_SECRET)


def sas(nonce):
    framed = b"kin/pair-sas/v1" + b"".join(
        len32(f) for f in (master, signing, network, nostr, nonce)
    )
    digits = int.from_bytes(hashlib.sha256(framed).digest()[:16], "big") % 10**24
    text = f"{digits:024}"
    return "-".join(text[i : i + 6] for i in range(0, 24, 6))


# Os 16 bytes do nonce são distintos: usar só um pedaço dele mudaria o código.
NONCE_BASE = 0x0102030405060708090A0B0C0D0E0F10


def find_nonce(wanted):
    for n in range(10_000):
        nonce = (NONCE_BASE + n).to_bytes(16, "big")
        if wanted(sas(nonce)):
            return nonce
    raise SystemExit("nenhum nonce serve")


# O vetor comum começa com dígito diferente de zero: só assim ele vê um módulo 10 vezes menor.
plain_nonce = find_nonce(lambda code: code[0] != "0")
zero_nonce = find_nonce(lambda code: code[0] == "0")

certificate = (
    len16(master)
    + len16(signing)
    + len16(network)
    + len16(nostr)
    + CERT_CREATED_AT.to_bytes(8, "big")
    + len16(CERT_SIGNATURE)
)
cert_hash = hashlib.sha256(
    b"kin/device-revocation-cert-hash/v1" + len32(certificate)
).digest()


# Certificado v4 (o que o pareamento emite): o emissor é o certificado de autoridade (`KAUT`)
# inteiro, atrás de `"KDC" | 4`. A assinatura dele também é de enchimento (revogar não a confere),
# diferente da do device para uma troca entre as duas mudar o hash. Passa de 255 bytes.
AUTHORITY_SIGNATURE = bytes([0x6B]) * 64
authority_certificate = (
    b"KAUT"
    + bytes([1])
    + len16(master)
    + len16(authority)
    + AUTHORITY_CREATED_AT.to_bytes(8, "big")
    + len16(AUTHORITY_SIGNATURE)
)
certificate_v4 = (
    b"KDC"
    + bytes([4])
    + len16(authority_certificate)
    + len16(signing)
    + len16(network)
    + len16(nostr)
    + CERT_CREATED_AT.to_bytes(8, "big")
    + len16(CERT_SIGNATURE)
)
assert len(certificate_v4) > 255
cert_hash_v4 = hashlib.sha256(
    b"kin/device-revocation-cert-hash/v1" + len32(certificate_v4)
).digest()


def revocation_payload(issuer_fields):
    fields = issuer_fields + [
        cert_hash,
        signing,
        network,
        nostr,
        REVOKED_AT.to_bytes(8, "big"),
    ]
    return b"kin/device-revocation/v1" + b"".join(len32(f) for f in fields)


master_payload = revocation_payload([bytes([0]), master])
authority_payload = revocation_payload(
    [bytes([1]), master, authority, AUTHORITY_CREATED_AT.to_bytes(8, "big")]
)


# --- Formatos serializados (P31 (ag3)): o que `to_bytes` grava e `from_bytes` lê ---
#
# Certificados v3 (`certificate`), v4 (`certificate_v4`) e de autoridade (`authority_certificate`,
# `KAUT`) são os de cima. A prova de frescor (`KFR`) e o tombstone no fio (`KRV`) vêm aqui, também
# com assinatura de enchimento (ler não a confere), de valor diferente em cada formato.

ISSUED_AT = 0x3132333435363738
NOT_AFTER = 0x4142434445464748
REVOCATION_COUNT = 0x51525354
SUMMARY_DIGEST = bytes(range(0x80, 0xA0))
FRESHNESS_SIGNATURE = bytes([0x7C]) * 64
REVOCATION_SIGNATURE = bytes([0x3D]) * 64

freshness = (
    b"KFR"
    + bytes([1])
    + len16(authority_certificate)
    + ISSUED_AT.to_bytes(8, "big")
    + NOT_AFTER.to_bytes(8, "big")
    + REVOCATION_COUNT.to_bytes(4, "big")
    + len16(SUMMARY_DIGEST)
    + len16(FRESHNESS_SIGNATURE)
)


def revocation_wire(kind, issuer):
    return (
        b"KRV"
        + bytes([1, kind])
        + len16(issuer)
        + len16(cert_hash)
        + len16(signing)
        + len16(network)
        + len16(nostr)
        + REVOKED_AT.to_bytes(8, "big")
        + len16(REVOCATION_SIGNATURE)
    )


# --- Resumo dos tombstones da prova de frescor (P31 (ag4)) ---
#
# SHA-256 do domínio seguido das triplas (MLS, rede, Nostr) revogadas, ordenadas e sem repetição.
# A segunda tripla usa outras duas chaves (e não as mesmas trocadas): senão trocar MLS e rede no
# código daria o mesmo conjunto.


OTHER_NOSTR_SECRET = bytes([0x66]) * 32
other_nostr = nostr_public(OTHER_NOSTR_SECRET)


def revoked_triple(signing_key, network_key, nostr_key):
    return len32(signing_key) + len32(network_key) + len32(nostr_key)


def summary_digest(triples):
    framed = b"".join(len32(t) for t in sorted(set(triples)))
    return hashlib.sha256(b"kin/freshness-revocations/v1" + framed).digest()


first_triple = revoked_triple(signing, network, nostr)
second_triple = revoked_triple(authority, master, nostr)
# A terceira só difere da primeira na chave Nostr: ordenar ou deduplicar por parte da tripla aparece.
third_triple = revoked_triple(signing, network, other_nostr)
# O teste passa o inverso da ordem do resumo.
assert sorted([second_triple, first_triple, third_triple]) == [
    third_triple,
    first_triple,
    second_triple,
]


# --- Bytes assinados dos certificados e da prova de frescor (P31 (ag6)) ---
#
# O que a mestra ou a autoridade assinam, e não o que se grava: domínio próprio de cada formato,
# `len32` em cada campo e, nos certificados, o `created_at` no fim, sem prefixo.

# Validade em segundos, dentro do teto de 7 dias que a emissão pública exige (por isso o `NOT_AFTER`
# do vetor serializado não serve aqui). Os três bytes usados são distintos.
TTL = 0x00010203


def framed32(domain, fields):
    return domain + b"".join(len32(f) for f in fields)


certificate_v3_payload = framed32(
    b"kin/device-cert/v3", [signing, network, nostr]
) + CERT_CREATED_AT.to_bytes(8, "big")
certificate_v4_payload = framed32(
    b"kin/device-cert/v4",
    [master, authority, AUTHORITY_CREATED_AT.to_bytes(8, "big"), signing, network, nostr],
) + CERT_CREATED_AT.to_bytes(8, "big")
authority_certificate_payload = framed32(
    b"kin/authority-cert/v1", [authority]
) + AUTHORITY_CREATED_AT.to_bytes(8, "big")
# Os tombstones da prova são os três do resumo (ag4).
freshness_payload = framed32(
    b"kin/freshness/v1",
    [
        master,
        authority,
        AUTHORITY_CREATED_AT.to_bytes(8, "big"),
        ISSUED_AT.to_bytes(8, "big"),
        (ISSUED_AT + TTL).to_bytes(8, "big"),
        (3).to_bytes(4, "big"),
        summary_digest([first_triple, second_triple, third_triple]),
    ],
)


# --- Pedido de pareamento (`KPR`, P31 (ag5)) ---
#
# Os bytes assinados não levam a identidade nem as provas: domínio e `len32` nas três chaves e no
# nonce. As provas do vetor serializado são de enchimento (ler não as confere) e diferentes entre si,
# para uma troca de lugar aparecer. O nonce é o do vetor comum do SAS.

pair_request_payload = framed32(
    b"kin/pair-request/v1", [signing, network, nostr, plain_nonce]
)
pair_request = (
    b"KPR"
    + bytes([1])
    + len16(signing)
    + len16(network)
    + len16(nostr)
    + plain_nonce
    + len16(bytes([0xA1]) * 64)
    + len16(bytes([0xB2]) * 64)
    + len16(bytes([0xC3]) * 64)
)


def rust_hex(name, data):
    text = data.hex()
    lines = [text[i : i + 80] for i in range(0, len(text), 80)]
    print(f'const {name}: &str = "\\')
    for line in lines[:-1]:
        print(f"    {line}\\")
    print(f'    {lines[-1]}";')


def rust_nonce(name, nonce):
    print(f"const {name}: u128 = 0x{nonce.hex()};")


rust_hex("MASTER_PUBLIC", master[4:])
rust_hex("SIGNING_PUBLIC", signing[4:])
rust_hex("NETWORK_PUBLIC", network[4:])
rust_hex("AUTHORITY_PUBLIC", authority[4:])
rust_hex("NOSTR_PUBLIC", nostr)
rust_nonce("PLAIN_NONCE", plain_nonce)
print(f'const PLAIN_SAS: &str = "{sas(plain_nonce)}";')
rust_nonce("LEADING_ZERO_NONCE", zero_nonce)
print(f'const LEADING_ZERO_SAS: &str = "{sas(zero_nonce)}";')
rust_hex("CERT_HASH", cert_hash)
rust_hex("CERT_HASH_V4", cert_hash_v4)
rust_hex("MASTER_PAYLOAD", master_payload)
rust_hex("AUTHORITY_PAYLOAD", authority_payload)
rust_hex("CERTIFICATE_V3_BYTES", certificate)
rust_hex("CERTIFICATE_V4_BYTES", certificate_v4)
rust_hex("AUTHORITY_CERTIFICATE_BYTES", authority_certificate)
rust_hex("FRESHNESS_BYTES", freshness)
rust_hex("MASTER_TOMBSTONE_BYTES", revocation_wire(0, master))
rust_hex("AUTHORITY_TOMBSTONE_BYTES", revocation_wire(1, authority_certificate))
rust_hex("OTHER_NOSTR_PUBLIC", other_nostr)
rust_hex(
    "SUMMARY_DIGEST_OF_THREE", summary_digest([second_triple, first_triple, third_triple])
)
rust_hex("SUMMARY_DIGEST_OF_NONE", summary_digest([]))
rust_hex("CERTIFICATE_V3_PAYLOAD", certificate_v3_payload)
rust_hex("CERTIFICATE_V4_PAYLOAD", certificate_v4_payload)
rust_hex("AUTHORITY_CERTIFICATE_PAYLOAD", authority_certificate_payload)
rust_hex("FRESHNESS_PAYLOAD", freshness_payload)
rust_hex("PAIR_REQUEST_PAYLOAD", pair_request_payload)
rust_hex("PAIR_REQUEST_BYTES", pair_request)
