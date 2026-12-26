//! Vetores fixos de formato (P31 (i) e (ag)): o código de comparação do pareamento, o `cert_hash`
//! do tombstone e os bytes que o emissor assina. Antes deles, mudar o domínio do SAS ou o do
//! `cert_hash`, a ordem dos campos ou usar um módulo menor passava pela suíte.
//!
//! Os valores esperados saem de `project/vetores/formatos-identidade.py`, uma segunda implementação
//! dos formatos (o comando está no cabeçalho; o CI não a roda). Uma queda por mudança de formato
//! significa, em cada caso: no SAS, as telas de duas versões mostram códigos diferentes; no payload,
//! a assinatura de uma versão não confere na outra; no `cert_hash`, depende da causa. Se mudou só o
//! domínio ou o enquadramento do hash, muda só o registro de qual certificado foi revogado (quem
//! recebe não o recalcula). Se mudaram os bytes do certificado (inclusive o de autoridade, no v4),
//! versões diferentes deixam de ler o certificado uma da outra, e o já gravado também. Mudança
//! intencional pede domínio ou versão nova.
//!
//! Limites: o `cert_hash` é fixado para os certificados v3 e v4; o v4 passa de 255 bytes, e é o
//! único campo daqui que exercita mais que o byte baixo de um prefixo de tamanho (o `len32` do
//! hash). Nenhum vetor cobre os bytes que a mestra ou a autoridade assinam num certificado.

use kin_identity::{
    AuthorityCertificate, AuthorityIdentity, AuthorityKey, DeviceCertificate, IdentityId,
    IdentityProvider, Issuer, NostrPublicKey, PairRequest, PublicKey, StandaloneIdentity,
    public_key_from_ed25519,
};

// Sementes e instantes: os mesmos do script.
const MASTER_SEED: [u8; 32] = [0x11; 32];
const AUTHORITY_SEED: [u8; 32] = [0x44; 32];
const CERT_CREATED_AT: u64 = 0x0102_0304_0506_0708;
const AUTHORITY_CREATED_AT: u64 = 0x1112_1314_1516_1718;
const REVOKED_AT: u64 = 0x2122_2324_2526_2728;

// Saída do script.
const MASTER_PUBLIC: &str = "\
    d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const SIGNING_PUBLIC: &str = "\
    a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
const NETWORK_PUBLIC: &str = "\
    17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
const AUTHORITY_PUBLIC: &str = "\
    d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const NOSTR_PUBLIC: &str = "\
    9ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b";
const PLAIN_NONCE: u128 = 0x0102030405060708090a0b0c0d0e0f10;
const PLAIN_SAS: &str = "167225-248173-382887-160854";
const LEADING_ZERO_NONCE: u128 = 0x0102030405060708090a0b0c0d0e0f14;
const LEADING_ZERO_SAS: &str = "053680-807971-667017-855357";
const CERT_HASH: &str = "\
    e7e9c4252d59c044ade56fbdc19cb0283c9dc961fb5d3645a712e5c982fb20ce";
const CERT_HASH_V4: &str = "\
    a6ebb43ed9855c45b2e579a4aaeb813b7316fa9d6c238c48b09bd41ab7d0a9bd";
const MASTER_PAYLOAD: &str = "\
    6b696e2f6465766963652d7265766f636174696f6e2f763100000001000000002408011220d04ab2\
    32742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c977873700000020e7e9c4252d59c0\
    44ade56fbdc19cb0283c9dc961fb5d3645a712e5c982fb20ce0000002408011220a09aa5f47a6759\
    802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0000000240801122017cb79fb2b4120\
    f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000209ac20335eb38768d2052be\
    1dbbc3c8f6178407458e51e6b4ad22f1d91758895b000000082122232425262728";
const AUTHORITY_PAYLOAD: &str = "\
    6b696e2f6465766963652d7265766f636174696f6e2f763100000001010000002408011220d04ab2\
    32742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c97787370000002408011220d75979\
    3bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c480000000811121314151617\
    1800000020e7e9c4252d59c044ade56fbdc19cb0283c9dc961fb5d3645a712e5c982fb20ce000000\
    2408011220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0000000\
    240801122017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000\
    209ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b00000008212223\
    2425262728";

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex de tamanho ímpar");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex válido"))
        .collect()
}

fn ed25519_public(hex: &str) -> PublicKey {
    public_key_from_ed25519(&unhex(hex)).expect("chave válida")
}

/// Protobuf de um keypair Ed25519 do libp2p (`Type = 1`, `Data = semente || pública`). A leitura
/// confere que a pública é a da semente, então confere a derivação do script para a mestra e a
/// autoridade (as demais chaves são só entradas dos vetores).
fn keypair_bytes(seed: [u8; 32], public: &str) -> Vec<u8> {
    let mut out = vec![0x08, 0x01, 0x12, 0x40];
    out.extend_from_slice(&seed);
    out.extend_from_slice(&unhex(public));
    out
}

fn master() -> StandaloneIdentity {
    StandaloneIdentity::from_bytes(&keypair_bytes(MASTER_SEED, MASTER_PUBLIC))
        .expect("par mestra do script")
}

fn nostr_key() -> NostrPublicKey {
    NostrPublicKey::from_bytes(&unhex(NOSTR_PUBLIC)).expect("x-only válida")
}

/// Certificado emitido pela mestra, com assinatura de enchimento: revogar não a confere.
fn certificate() -> DeviceCertificate {
    DeviceCertificate {
        issuer: Issuer::Master(master().id()),
        signing_key: ed25519_public(SIGNING_PUBLIC),
        network_key: ed25519_public(NETWORK_PUBLIC),
        nostr_key: nostr_key(),
        created_at: CERT_CREATED_AT,
        signature: vec![0x5a; 64],
    }
}

/// Certificado v4, o que o pareamento emite, com o certificado de autoridade dentro. As duas
/// assinaturas são de enchimento, e diferentes entre si.
fn certificate_v4() -> DeviceCertificate {
    let chain = AuthorityCertificate {
        identity: master().id(),
        authority_key: ed25519_public(AUTHORITY_PUBLIC),
        created_at: AUTHORITY_CREATED_AT,
        signature: vec![0x6b; 64],
    };
    DeviceCertificate {
        issuer: Issuer::Authority(Box::new(chain)),
        ..certificate()
    }
}

fn pair_request(nonce: u128) -> PairRequest {
    PairRequest {
        signing_key: ed25519_public(SIGNING_PUBLIC),
        network_key: ed25519_public(NETWORK_PUBLIC),
        nostr_key: nostr_key(),
        nonce: nonce.to_be_bytes(),
        // O código não cobre as provas.
        signing_proof: Vec::new(),
        network_proof: Vec::new(),
        nostr_proof: Vec::new(),
    }
}

fn pairing_identity() -> IdentityId {
    IdentityId::new(ed25519_public(MASTER_PUBLIC)).expect("identidade válida")
}

#[test]
fn the_sas_code_of_a_known_request_is_fixed() {
    let code = pair_request(PLAIN_NONCE).sas_code(&pairing_identity());
    assert_eq!(code, PLAIN_SAS);
}

#[test]
fn a_sas_code_that_starts_with_zero_keeps_all_twenty_four_digits() {
    let code = pair_request(LEADING_ZERO_NONCE).sas_code(&pairing_identity());
    assert_eq!(code, LEADING_ZERO_SAS);
}

#[test]
fn the_tombstone_records_the_fixed_certificate_hash() {
    let tombstone = master()
        .revoke_device(&certificate(), REVOKED_AT)
        .expect("a própria identidade revoga");
    assert_eq!(tombstone.cert_hash.to_vec(), unhex(CERT_HASH));
}

#[test]
fn the_tombstone_records_the_fixed_v4_certificate_hash() {
    let tombstone = master()
        .revoke_device(&certificate_v4(), REVOKED_AT)
        .expect("a própria identidade revoga");
    assert_eq!(tombstone.cert_hash.to_vec(), unhex(CERT_HASH_V4));
}

/// A assinatura Ed25519 só confere para a mensagem exata: se o código assinou outros bytes (outro
/// domínio, ordem ou enquadramento), a verificação contra o vetor falha.
#[test]
fn a_master_tombstone_signs_the_fixed_payload() {
    let tombstone = master()
        .revoke_device(&certificate(), REVOKED_AT)
        .expect("a própria identidade revoga");
    assert!(
        ed25519_public(MASTER_PUBLIC).verify(&unhex(MASTER_PAYLOAD), &tombstone.signature),
        "a mestra não assinou os bytes do vetor"
    );
}

#[test]
fn an_authority_tombstone_signs_the_fixed_payload() {
    let key = AuthorityKey::from_bytes(&keypair_bytes(AUTHORITY_SEED, AUTHORITY_PUBLIC))
        .expect("par de autoridade do script");
    let chain = master()
        .certify_authority(&key.public_key(), AUTHORITY_CREATED_AT)
        .expect("certificado de autoridade");
    let authority = AuthorityIdentity::new(key, chain).expect("autoridade coerente");
    let tombstone = authority
        .revoke_device(&certificate(), REVOKED_AT)
        .expect("a autoridade revoga a própria identidade");
    assert!(
        ed25519_public(AUTHORITY_PUBLIC).verify(&unhex(AUTHORITY_PAYLOAD), &tombstone.signature),
        "a autoridade não assinou os bytes do vetor"
    );
}
