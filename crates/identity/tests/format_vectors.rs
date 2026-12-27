//! Vetores fixos de formato (P31 (i) e (ag)): o código de comparação do pareamento, o `cert_hash`
//! do tombstone, os bytes assinados (tombstone, certificados v3, v4 e `KAUT`, prova de frescor) e a
//! serialização dos certificados, da prova (`KFR`) e do tombstone (`KRV`), e o resumo dos
//! tombstones que a prova carrega, e a serialização e os bytes assinados do pedido de pareamento
//! (`KPR`). Antes deles, mudar o domínio da prova de posse do pedido, o domínio
//! do SAS ou o do `cert_hash`, o domínio ou a ordem do que se assina num certificado ou numa prova,
//! a ordem dos campos do certificado de device (na escrita e na leitura juntas) ou usar um módulo
//! menor passava pela suíte. No `KAUT`, no `KFR` e no `KRV` a ordem serializada já era presa pelos
//! testes de forma canônica; os vetores acrescentam os valores que eles não exercem, como instantes
//! acima de 32 bits e a contagem.
//!
//! Os valores esperados saem de `project/vetores/formatos-identidade.py`, uma segunda implementação
//! dos formatos (o comando está no cabeçalho; o CI não a roda). Uma queda por mudança de formato
//! significa, em cada caso: no SAS, as telas de duas versões mostram códigos diferentes; no payload,
//! a assinatura de uma versão não confere na outra; no `cert_hash`, depende da causa. Se mudou só o
//! domínio ou o enquadramento do hash, muda só o registro de qual certificado foi revogado (quem
//! recebe não o recalcula). Se mudaram os bytes do certificado (inclusive o de autoridade, no v4),
//! versões diferentes deixam de ler o certificado uma da outra, e o já gravado também. Mudança
//! intencional pede domínio ou versão nova. Na prova de frescor e no tombstone serializados, a
//! queda quer dizer que outra versão recusa o que esta emite, e que o já gravado deixa de ser lido.
//!
//! Limites: o `cert_hash` é fixado para os certificados v3 e v4; o v4 passa de 255 bytes, e é o
//! único campo daqui que exercita mais que o byte baixo de um prefixo de tamanho (o `len32` do
//! hash). Os vetores serializados usam assinaturas de enchimento (ler não as confere); os bytes
//! assinados têm vetores próprios, conferidos com a assinatura que a API pública emite. Uma queda
//! ali por mudança de formato quer dizer que a assinatura de uma versão não confere na outra,
//! inclusive em certificado ou prova já gravados. Em todos os bytes assinados só o byte baixo dos
//! prefixos de tamanho é exercido, e na prova a contagem é 3.
//! O `digest` do vetor serializado da prova também é de enchimento; o cálculo do resumo
//! (`RevocationSummary::of`) tem vetores próprios. Uma queda ali quer dizer que duas versões dão
//! resumos diferentes para os mesmos tombstones: a prova segue com assinatura válida, mas quem a
//! recebe pode concluir que falta um tombstone seu quando não falta. Mudança intencional no resumo
//! pede versão nova do `KFR`, não só domínio novo. No pedido de pareamento, uma queda no payload
//! quer dizer que o primário de uma versão recusa o pedido do device de outra; na serialização, que
//! não o lê ou o recusa. Nos dois casos, o mesmo vale para o pedido pendente que o device novo
//! gravou antes de atualizar, até o prazo dele vencer.

use kin_identity::{
    AuthorityCertificate, AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceKey,
    DeviceRevocation, Freshness, IdentityId, IdentityProvider, Issuer, NostrPublicKey, PairRequest,
    PublicKey, RevocationSummary, StandaloneIdentity, public_key_from_ed25519,
};

// Sementes e instantes: os mesmos do script.
const MASTER_SEED: [u8; 32] = [0x11; 32];
const SIGNING_SEED: [u8; 32] = [0x22; 32];
const NETWORK_SEED: [u8; 32] = [0x33; 32];
const AUTHORITY_SEED: [u8; 32] = [0x44; 32];
const NOSTR_SECRET: [u8; 32] = [0x55; 32];
const CERT_CREATED_AT: u64 = 0x0102_0304_0506_0708;
const AUTHORITY_CREATED_AT: u64 = 0x1112_1314_1516_1718;
const REVOKED_AT: u64 = 0x2122_2324_2526_2728;
const ISSUED_AT: u64 = 0x3132_3334_3536_3738;
const NOT_AFTER: u64 = 0x4142_4344_4546_4748;
const REVOCATION_COUNT: u32 = 0x5152_5354;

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
const CERTIFICATE_V3_BYTES: &str = "\
    002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c97787370024\
    08011220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f000240801\
    122017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce00209ac20335\
    eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b010203040506070800405a5a\
    5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
    5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const CERTIFICATE_V4_BYTES: &str = "\
    4b444304009b4b41555401002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016b\
    af8520a332c9778737002408011220d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d099\
    2d99b825ad2c48111213141516171800406b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b002408011220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f000\
    240801122017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce00209a\
    c20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b010203040506070800\
    405a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
    5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const AUTHORITY_CERTIFICATE_BYTES: &str = "\
    4b41555401002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9\
    778737002408011220d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c\
    48111213141516171800406b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const FRESHNESS_BYTES: &str = "\
    4b465201009b4b41555401002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016b\
    af8520a332c9778737002408011220d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d099\
    2d99b825ad2c48111213141516171800406b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b31323334353637384142434445464748515253540020808182838485868788898a8b8c8d8e8f90\
    9192939495969798999a9b9c9d9e9f00407c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c\
    7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c\
    7c";
const MASTER_TOMBSTONE_BYTES: &str = "\
    4b52560100002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9\
    7787370020e7e9c4252d59c044ade56fbdc19cb0283c9dc961fb5d3645a712e5c982fb20ce002408\
    011220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f00024080112\
    2017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce00209ac20335eb\
    38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b212223242526272800403d3d3d\
    3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d\
    3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d";
const AUTHORITY_TOMBSTONE_BYTES: &str = "\
    4b52560101009b4b41555401002408011220d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a01\
    6baf8520a332c9778737002408011220d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0\
    992d99b825ad2c48111213141516171800406b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\
    6b6b0020e7e9c4252d59c044ade56fbdc19cb0283c9dc961fb5d3645a712e5c982fb20ce00240801\
    1220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0002408011220\
    17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce00209ac20335eb38\
    768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b212223242526272800403d3d3d3d\
    3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d\
    3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d";
const OTHER_NOSTR_PUBLIC: &str = "\
    5ab4689e400a4a160cf01cd44730845a54768df8547dcdf073d964f109f18c30";
const SUMMARY_DIGEST_OF_THREE: &str = "\
    c132369d541fd3f2008b03de2fc89164d031e4134685bf259b88d1026bf32274";
const SUMMARY_DIGEST_OF_NONE: &str = "\
    727d2adb5ff7249b3614cdc0b17339ebabd9b02ecb86f544e7c5e6392a4b7c80";
const CERTIFICATE_V3_PAYLOAD: &str = "\
    6b696e2f6465766963652d636572742f76330000002408011220a09aa5f47a6759802ff955f8dc2d\
    2a14a5c99d23be97f864127ff9383455a4f0000000240801122017cb79fb2b4120f2b1ec65e4198d\
    6e08b28e813feb01e4a400839b85e18080ce000000209ac20335eb38768d2052be1dbbc3c8f61784\
    07458e51e6b4ad22f1d91758895b0102030405060708";
const CERTIFICATE_V4_PAYLOAD: &str = "\
    6b696e2f6465766963652d636572742f76340000002408011220d04ab232742bb4ab3a1368bd4615\
    e4e6d0224ab71a016baf8520a332c97787370000002408011220d759793bbc13a2819a827c76adb6\
    fba8a49aee007f49f2d0992d99b825ad2c480000000811121314151617180000002408011220a09a\
    a5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0000000240801122017cb\
    79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce000000209ac20335eb38\
    768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b0102030405060708";
const AUTHORITY_CERTIFICATE_PAYLOAD: &str = "\
    6b696e2f617574686f726974792d636572742f76310000002408011220d759793bbc13a2819a827c\
    76adb6fba8a49aee007f49f2d0992d99b825ad2c481112131415161718";
const FRESHNESS_PAYLOAD: &str = "\
    6b696e2f66726573686e6573732f76310000002408011220d04ab232742bb4ab3a1368bd4615e4e6\
    d0224ab71a016baf8520a332c97787370000002408011220d759793bbc13a2819a827c76adb6fba8\
    a49aee007f49f2d0992d99b825ad2c48000000081112131415161718000000083132333435363738\
    00000008313233343537393b000000040000000300000020c132369d541fd3f2008b03de2fc89164\
    d031e4134685bf259b88d1026bf32274";
const PAIR_REQUEST_PAYLOAD: &str = "\
    6b696e2f706169722d726571756573742f76310000002408011220a09aa5f47a6759802ff955f8dc\
    2d2a14a5c99d23be97f864127ff9383455a4f0000000240801122017cb79fb2b4120f2b1ec65e419\
    8d6e08b28e813feb01e4a400839b85e18080ce000000209ac20335eb38768d2052be1dbbc3c8f617\
    8407458e51e6b4ad22f1d91758895b000000100102030405060708090a0b0c0d0e0f10";
const PAIR_REQUEST_BYTES: &str = "\
    4b505201002408011220a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455\
    a4f000240801122017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce\
    00209ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b010203040506\
    0708090a0b0c0d0e0f100040a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
    a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10040b2b2\
    b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2\
    b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b20040c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3\
    c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3\
    c3c3c3c3c3c3c3c3";

/// Validade da prova assinada: dentro do teto de 7 dias de `issue_freshness` (o mesmo do script).
const TTL: u64 = 0x0001_0203;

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
/// confere que a pública é a da semente, então confere a derivação do script para as chaves Ed25519
/// que passam por aqui. A Nostr é conferida no teste do pedido; `OTHER_NOSTR_PUBLIC` é só entrada.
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

fn authority() -> AuthorityIdentity {
    let key = AuthorityKey::from_bytes(&keypair_bytes(AUTHORITY_SEED, AUTHORITY_PUBLIC))
        .expect("par de autoridade do script");
    let chain = master()
        .certify_authority(&key.public_key(), AUTHORITY_CREATED_AT)
        .expect("certificado de autoridade");
    AuthorityIdentity::new(key, chain).expect("autoridade coerente")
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

/// Certificado de autoridade (`KAUT`), também com assinatura de enchimento.
fn authority_certificate() -> AuthorityCertificate {
    AuthorityCertificate {
        identity: master().id(),
        authority_key: ed25519_public(AUTHORITY_PUBLIC),
        created_at: AUTHORITY_CREATED_AT,
        signature: vec![0x6b; 64],
    }
}

/// Certificado v4, o que o pareamento emite, com o certificado de autoridade dentro. As duas
/// assinaturas são de enchimento, e diferentes entre si.
fn certificate_v4() -> DeviceCertificate {
    DeviceCertificate {
        issuer: Issuer::Authority(Box::new(authority_certificate())),
        ..certificate()
    }
}

fn freshness() -> Freshness {
    let mut digest = [0u8; 32];
    for (byte, value) in digest.iter_mut().zip(0x80..) {
        *byte = value;
    }
    Freshness {
        issuer: authority_certificate(),
        issued_at: ISSUED_AT,
        not_after: NOT_AFTER,
        revocations: RevocationSummary {
            count: REVOCATION_COUNT,
            digest,
        },
        signature: vec![0x7c; 64],
    }
}

/// Tombstone do certificado v3, montado à mão para a assinatura ser a de enchimento.
fn tombstone(issuer: Issuer) -> DeviceRevocation {
    DeviceRevocation {
        issuer,
        cert_hash: unhex(CERT_HASH).try_into().expect("32 bytes"),
        signing_key: ed25519_public(SIGNING_PUBLIC),
        network_key: ed25519_public(NETWORK_PUBLIC),
        nostr_key: nostr_key(),
        revoked_at: REVOKED_AT,
        signature: vec![0x3d; 64],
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
    let authority = authority();
    let tombstone = authority
        .revoke_device(&certificate(), REVOKED_AT)
        .expect("a autoridade revoga a própria identidade");
    assert!(
        ed25519_public(AUTHORITY_PUBLIC).verify(&unhex(AUTHORITY_PAYLOAD), &tombstone.signature),
        "a autoridade não assinou os bytes do vetor"
    );
}

#[test]
fn a_v3_device_certificate_signs_the_fixed_payload() {
    let certificate = master()
        .authorize_device(
            &ed25519_public(SIGNING_PUBLIC),
            &ed25519_public(NETWORK_PUBLIC),
            &nostr_key(),
            CERT_CREATED_AT,
        )
        .expect("a mestra certifica o device");
    assert!(
        ed25519_public(MASTER_PUBLIC)
            .verify(&unhex(CERTIFICATE_V3_PAYLOAD), &certificate.signature),
        "a mestra não assinou os bytes do vetor"
    );
    certificate
        .verify()
        .expect("o próprio código confere o que emitiu");
}

#[test]
fn a_v4_device_certificate_signs_the_fixed_payload() {
    let certificate = authority()
        .authorize_device(
            &ed25519_public(SIGNING_PUBLIC),
            &ed25519_public(NETWORK_PUBLIC),
            &nostr_key(),
            CERT_CREATED_AT,
        )
        .expect("a autoridade certifica o device");
    assert!(
        ed25519_public(AUTHORITY_PUBLIC)
            .verify(&unhex(CERTIFICATE_V4_PAYLOAD), &certificate.signature),
        "a autoridade não assinou os bytes do vetor"
    );
    certificate
        .verify()
        .expect("o próprio código confere o que emitiu");
}

#[test]
fn an_authority_certificate_signs_the_fixed_payload() {
    let certificate = master()
        .certify_authority(&ed25519_public(AUTHORITY_PUBLIC), AUTHORITY_CREATED_AT)
        .expect("certificado de autoridade");
    assert!(
        ed25519_public(MASTER_PUBLIC).verify(
            &unhex(AUTHORITY_CERTIFICATE_PAYLOAD),
            &certificate.signature
        ),
        "a mestra não assinou os bytes do vetor"
    );
}

/// Os três tombstones são os do vetor do resumo.
#[test]
fn a_freshness_proof_signs_the_fixed_payload() {
    let proof = authority()
        .issue_freshness(ISSUED_AT, TTL, &three_tombstones())
        .expect("validade e tombstones aceitos");
    assert!(
        ed25519_public(AUTHORITY_PUBLIC).verify(&unhex(FRESHNESS_PAYLOAD), &proof.signature),
        "a autoridade não assinou os bytes do vetor"
    );
    proof
        .verify()
        .expect("o próprio código confere o que emitiu");
}

/// `DeviceKey` montado à mão (`versão 1 | len16 | keypair de rede | secreta Nostr`), para o pedido
/// sair com chaves fixas. A secreta Nostr é a do script.
fn device_key(seed: [u8; 32], public: &str) -> DeviceKey {
    let network = keypair_bytes(seed, public);
    let mut bytes = vec![1];
    bytes.extend_from_slice(&(network.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&network);
    bytes.extend_from_slice(&NOSTR_SECRET);
    DeviceKey::from_bytes(&bytes).expect("chave de device do script")
}

/// As três chaves assinam os mesmos bytes: a MLS os recebe no callback, e as provas de rede e Nostr
/// são conferidas aqui contra o vetor.
#[test]
fn a_pair_request_signs_the_fixed_payload() {
    let mls = device_key(SIGNING_SEED, SIGNING_PUBLIC);
    let device = device_key(NETWORK_SEED, NETWORK_PUBLIC);
    let mut signed = Vec::new();
    let request = PairRequest::new(
        &device,
        &mls.public_key(),
        PLAIN_NONCE.to_be_bytes(),
        |payload| {
            signed = payload.to_vec();
            Ok(mls.keypair().sign(payload)?)
        },
    )
    .expect("pedido com as chaves do script");
    assert_eq!(
        request.nostr_key,
        nostr_key(),
        "premissa: a Nostr do script"
    );
    assert_eq!(signed, unhex(PAIR_REQUEST_PAYLOAD));
    assert!(
        request
            .network_key
            .verify(&unhex(PAIR_REQUEST_PAYLOAD), &request.network_proof),
        "a chave de rede não assinou os bytes do vetor"
    );
    // Direto pela biblioteca: o `verify` do pedido mudaria junto com a assinatura.
    let nostr_public = unhex(NOSTR_PUBLIC).try_into().expect("32 bytes");
    let nostr_public = secp256k1::XOnlyPublicKey::from_byte_array(&nostr_public).expect("x-only");
    let proof = request.nostr_proof.as_slice().try_into().expect("64 bytes");
    let proof = secp256k1::schnorr::Signature::from_byte_array(proof);
    assert!(
        secp256k1::Secp256k1::verification_only()
            .verify_schnorr(&proof, &unhex(PAIR_REQUEST_PAYLOAD), &nostr_public)
            .is_ok(),
        "a chave Nostr não assinou os bytes do vetor"
    );
    request
        .verify()
        .expect("o próprio código confere o que emitiu");
}

// Serialização: cada teste confere os dois sentidos contra o vetor, porque escrita e leitura mudando
// juntas passam num teste de ida e volta.

#[test]
fn a_v3_device_certificate_keeps_its_fixed_bytes() {
    let bytes = unhex(CERTIFICATE_V3_BYTES);
    assert_eq!(certificate().to_bytes(), bytes);
    let read = DeviceCertificate::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, certificate());
}

#[test]
fn a_v4_device_certificate_keeps_its_fixed_bytes() {
    let bytes = unhex(CERTIFICATE_V4_BYTES);
    assert_eq!(certificate_v4().to_bytes(), bytes);
    let read = DeviceCertificate::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, certificate_v4());
}

#[test]
fn an_authority_certificate_keeps_its_fixed_bytes() {
    let bytes = unhex(AUTHORITY_CERTIFICATE_BYTES);
    assert_eq!(authority_certificate().to_bytes(), bytes);
    let read = AuthorityCertificate::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, authority_certificate());
}

#[test]
fn a_freshness_proof_keeps_its_fixed_bytes() {
    let bytes = unhex(FRESHNESS_BYTES);
    assert_eq!(freshness().to_bytes(), bytes);
    let read = Freshness::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, freshness());
}

#[test]
fn a_master_tombstone_keeps_its_fixed_bytes() {
    let expected = tombstone(Issuer::Master(master().id()));
    let bytes = unhex(MASTER_TOMBSTONE_BYTES);
    assert_eq!(expected.to_bytes(), bytes);
    let read = DeviceRevocation::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, expected);
}

#[test]
fn an_authority_tombstone_keeps_its_fixed_bytes() {
    let expected = tombstone(Issuer::Authority(Box::new(authority_certificate())));
    let bytes = unhex(AUTHORITY_TOMBSTONE_BYTES);
    assert_eq!(expected.to_bytes(), bytes);
    let read = DeviceRevocation::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, expected);
}

/// Cada prova tem um enchimento próprio, para uma troca de lugar entre elas aparecer.
#[test]
fn a_pair_request_keeps_its_fixed_bytes() {
    let expected = PairRequest {
        signing_proof: vec![0xa1; 64],
        network_proof: vec![0xb2; 64],
        nostr_proof: vec![0xc3; 64],
        ..pair_request(PLAIN_NONCE)
    };
    let bytes = unhex(PAIR_REQUEST_BYTES);
    assert_eq!(expected.to_bytes(), bytes);
    let read = PairRequest::from_bytes(&bytes).expect("o vetor é legível");
    assert_eq!(read, expected);
}

/// Três triplas distintas, fora da ordem do resumo. A terceira só difere da primeira na chave
/// Nostr. A ordem devolvida (segunda, primeira, terceira) é o inverso da do resumo, e o teste do
/// resumo depende dela.
fn three_tombstones() -> [DeviceRevocation; 3] {
    let first = tombstone(Issuer::Master(master().id()));
    let second = DeviceRevocation {
        signing_key: ed25519_public(AUTHORITY_PUBLIC),
        network_key: ed25519_public(MASTER_PUBLIC),
        ..first.clone()
    };
    let third = DeviceRevocation {
        nostr_key: NostrPublicKey::from_bytes(&unhex(OTHER_NOSTR_PUBLIC)).expect("x-only válida"),
        ..first.clone()
    };
    [second, first, third]
}

/// As três triplas passadas no inverso da ordem do resumo, e a segunda volta com outro
/// `revoked_at` e outro `cert_hash`, que não entram no resumo.
#[test]
fn the_revocation_summary_of_three_key_triples_is_fixed() {
    let [second, first, third] = three_tombstones();
    let second_reissued = DeviceRevocation {
        cert_hash: [0; 32],
        revoked_at: ISSUED_AT,
        ..second.clone()
    };

    let summary = RevocationSummary::of(&[second, first, third, second_reissued]);

    assert_eq!(summary.count, 3);
    assert_eq!(summary.digest.to_vec(), unhex(SUMMARY_DIGEST_OF_THREE));
}

#[test]
fn the_revocation_summary_of_no_tombstone_is_fixed() {
    let summary = RevocationSummary::of(&[]);

    assert_eq!(summary.count, 0);
    assert_eq!(summary.digest.to_vec(), unhex(SUMMARY_DIGEST_OF_NONE));
}
