//! Chaves públicas Ed25519 de ordem pequena (P31 (c)): os 8 pontos do subgrupo de torção, que o
//! `verify` não estrito do `libp2p-identity`/`ed25519-dalek` aceita. A leitura tem de recusá-los.
//!
//! Vetores: `project/vetores/torsao-ed25519.py` (o comando está no cabeçalho do script; o CI não o
//! roda). O teste de premissa confere, pelo próprio `ed25519-dalek`, que os 8 são fracos.

use std::collections::BTreeSet;

use kin_identity::{
    AuthorityCertificate, AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceKey,
    DeviceRevocation, Error, Freshness, IdentityId, IdentityProvider, NostrPublicKey, PairRequest,
    PublicKey, StandaloneIdentity, public_key_from_ed25519,
};
use libp2p_identity::ed25519;

/// Os 8 pontos de torção, em forma comprimida (gerados por `project/vetores/torsao-ed25519.py`).
const WEAK: [[u8; 32]; 8] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").expect("String não falha");
    }
    out
}

/// Constrói uma `PublicKey` crua pelo decodificador do libp2p (que aceita o ponto fraco): o
/// equivalente de `public_key_from_ed25519`, sem a guarda sob teste.
fn weak_key(raw: &[u8; 32]) -> PublicKey {
    PublicKey::from(ed25519::PublicKey::try_from_bytes(raw).expect("ponto comprimido válido"))
}

fn valid_key() -> PublicKey {
    DeviceKey::generate().public_key()
}

fn put16(out: &mut Vec<u8>, field: &[u8]) {
    let len = u16::try_from(field.len()).expect("campo de teste cabe em u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// Roda `run` sobre as 8 chaves fracas e coleta o que NÃO foi recusado com o erro esperado.
fn failures_of<T: std::fmt::Debug>(
    mut run: impl FnMut(&PublicKey) -> Result<T, Error>,
    expected: impl Fn(&Error) -> bool,
) -> Vec<String> {
    let mut bad = Vec::new();
    for raw in &WEAK {
        let key = weak_key(raw);
        match run(&key) {
            Err(e) if expected(&e) => {}
            other => bad.push(format!("{}: {other:?}", hex(raw))),
        }
    }
    bad
}

fn authority_cert_bytes(identity: &PublicKey, authority_key: &PublicKey) -> Vec<u8> {
    let mut out = b"KAUT".to_vec();
    out.push(1);
    put16(&mut out, &identity.encode_protobuf());
    put16(&mut out, &authority_key.encode_protobuf());
    out.extend_from_slice(&1_000u64.to_be_bytes());
    put16(&mut out, b"assinatura");
    out
}

fn device_cert_v3_bytes(
    identity: &PublicKey,
    signing_key: &PublicKey,
    network_key: &PublicKey,
    nostr_key: &NostrPublicKey,
) -> Vec<u8> {
    let mut out = Vec::new();
    put16(&mut out, &identity.encode_protobuf());
    put16(&mut out, &signing_key.encode_protobuf());
    put16(&mut out, &network_key.encode_protobuf());
    put16(&mut out, &nostr_key.to_bytes());
    out.extend_from_slice(&1_000u64.to_be_bytes());
    put16(&mut out, b"assinatura");
    out
}

fn pair_request_bytes(
    signing_key: &PublicKey,
    network_key: &PublicKey,
    nostr_key: &NostrPublicKey,
) -> Vec<u8> {
    let mut out = b"KPR".to_vec();
    out.push(1);
    put16(&mut out, &signing_key.encode_protobuf());
    put16(&mut out, &network_key.encode_protobuf());
    put16(&mut out, &nostr_key.to_bytes());
    out.extend_from_slice(&[7u8; 16]);
    put16(&mut out, b"prova-mls");
    put16(&mut out, b"prova-rede");
    put16(&mut out, b"prova-nostr");
    out
}

fn revocation_master_bytes(
    master: &PublicKey,
    signing_key: &PublicKey,
    network_key: &PublicKey,
    nostr_key: &NostrPublicKey,
) -> Vec<u8> {
    let mut out = b"KRV".to_vec();
    out.push(1);
    out.push(0);
    put16(&mut out, &master.encode_protobuf());
    put16(&mut out, &[3u8; 32]);
    put16(&mut out, &signing_key.encode_protobuf());
    put16(&mut out, &network_key.encode_protobuf());
    put16(&mut out, &nostr_key.to_bytes());
    out.extend_from_slice(&2_000u64.to_be_bytes());
    put16(&mut out, b"assinatura");
    out
}

fn freshness_bytes(authority_cert: &[u8]) -> Vec<u8> {
    let mut out = b"KFR".to_vec();
    out.push(1);
    put16(&mut out, authority_cert);
    out.extend_from_slice(&1_000u64.to_be_bytes());
    out.extend_from_slice(&2_000u64.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    put16(&mut out, &[9u8; 32]);
    put16(&mut out, b"assinatura");
    out
}

#[test]
fn the_eight_torsion_vectors_are_weak_and_decode() {
    let mut seen = BTreeSet::new();
    for raw in WEAK {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&raw).expect("ponto comprimido válido");
        assert!(key.is_weak(), "não é de ordem pequena: {}", hex(&raw));
        assert!(seen.insert(raw), "vetor repetido: {}", hex(&raw));
        assert_eq!(
            weak_key(&raw)
                .try_into_ed25519()
                .expect("é Ed25519")
                .to_bytes(),
            raw
        );
    }
    assert_eq!(seen.len(), 8);
}

#[test]
fn from_base58_rejects_every_weak_identity_key() {
    let bad = failures_of(
        |weak| IdentityId::from_base58(&weak.to_peer_id().to_base58()).map(|_| ()),
        |e| matches!(e, Error::InvalidIdentityId),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    let valid = StandaloneIdentity::generate().id();
    assert_eq!(
        IdentityId::from_base58(&valid.to_base58()).unwrap(),
        valid,
        "controle válido"
    );
}

#[test]
fn identity_id_new_rejects_every_weak_public_key() {
    let bad = failures_of(
        |weak| IdentityId::new(weak.clone()).map(|_| ()),
        |e| matches!(e, Error::WeakPublicKey),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(IdentityId::new(valid_key()).is_ok(), "controle válido");
}

#[test]
fn public_key_from_ed25519_rejects_every_weak_public_key() {
    let bad = failures_of(
        |weak| {
            let raw = weak
                .clone()
                .try_into_ed25519()
                .expect("é Ed25519")
                .to_bytes();
            public_key_from_ed25519(&raw).map(|_| ())
        },
        |e| matches!(e, Error::WeakPublicKey),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    let valid = valid_key();
    let raw = valid
        .clone()
        .try_into_ed25519()
        .expect("é Ed25519")
        .to_bytes();
    assert_eq!(
        public_key_from_ed25519(&raw).unwrap(),
        valid,
        "controle válido"
    );
}

#[test]
fn an_authority_certificate_with_a_weak_identity_is_rejected_on_read() {
    let authority = valid_key();
    let bad = failures_of(
        |weak| {
            AuthorityCertificate::from_bytes(&authority_cert_bytes(weak, &authority)).map(|_| ())
        },
        |e| matches!(e, Error::InvalidAuthorityCertificate),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        AuthorityCertificate::from_bytes(&authority_cert_bytes(&valid_key(), &authority)).is_ok(),
        "controle válido"
    );
}

#[test]
fn an_authority_certificate_with_a_weak_authority_key_is_rejected_on_read() {
    let identity = valid_key();
    let bad = failures_of(
        |weak| AuthorityCertificate::from_bytes(&authority_cert_bytes(&identity, weak)).map(|_| ()),
        |e| matches!(e, Error::InvalidAuthorityCertificate),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        AuthorityCertificate::from_bytes(&authority_cert_bytes(&identity, &valid_key())).is_ok(),
        "controle válido"
    );
}

#[test]
fn a_device_certificate_with_a_weak_signing_key_is_rejected_on_read() {
    let (identity, network) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceCertificate::from_bytes(&device_cert_v3_bytes(&identity, weak, &network, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidCertificate),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceCertificate::from_bytes(&device_cert_v3_bytes(
            &identity,
            &valid_key(),
            &network,
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_device_certificate_with_a_weak_network_key_is_rejected_on_read() {
    let (identity, signing) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceCertificate::from_bytes(&device_cert_v3_bytes(&identity, &signing, weak, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidCertificate),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceCertificate::from_bytes(&device_cert_v3_bytes(
            &identity,
            &signing,
            &valid_key(),
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_device_certificate_with_a_weak_v3_identity_is_rejected_on_read() {
    let (signing, network) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceCertificate::from_bytes(&device_cert_v3_bytes(weak, &signing, &network, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidCertificate),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceCertificate::from_bytes(&device_cert_v3_bytes(
            &valid_key(),
            &signing,
            &network,
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_pair_request_with_a_weak_signing_key_is_rejected_on_read() {
    let network = valid_key();
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| PairRequest::from_bytes(&pair_request_bytes(weak, &network, &nostr)).map(|_| ()),
        |e| matches!(e, Error::InvalidPairRequest),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        PairRequest::from_bytes(&pair_request_bytes(&valid_key(), &network, &nostr)).is_ok(),
        "controle válido"
    );
}

#[test]
fn a_pair_request_with_a_weak_network_key_is_rejected_on_read() {
    let signing = valid_key();
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| PairRequest::from_bytes(&pair_request_bytes(&signing, weak, &nostr)).map(|_| ()),
        |e| matches!(e, Error::InvalidPairRequest),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        PairRequest::from_bytes(&pair_request_bytes(&signing, &valid_key(), &nostr)).is_ok(),
        "controle válido"
    );
}

#[test]
fn a_revocation_with_a_weak_master_identity_is_rejected_on_read() {
    let (signing, network) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceRevocation::from_bytes(&revocation_master_bytes(weak, &signing, &network, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidRevocation),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceRevocation::from_bytes(&revocation_master_bytes(
            &valid_key(),
            &signing,
            &network,
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_revocation_with_a_weak_signing_key_is_rejected_on_read() {
    let (master, network) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceRevocation::from_bytes(&revocation_master_bytes(&master, weak, &network, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidRevocation),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceRevocation::from_bytes(&revocation_master_bytes(
            &master,
            &valid_key(),
            &network,
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_revocation_with_a_weak_network_key_is_rejected_on_read() {
    let (master, signing) = (valid_key(), valid_key());
    let nostr = DeviceKey::generate().nostr_public_key();
    let bad = failures_of(
        |weak| {
            DeviceRevocation::from_bytes(&revocation_master_bytes(&master, &signing, weak, &nostr))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidRevocation),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        DeviceRevocation::from_bytes(&revocation_master_bytes(
            &master,
            &signing,
            &valid_key(),
            &nostr
        ))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_freshness_proof_with_a_weak_authority_identity_is_rejected_on_read() {
    let authority = valid_key();
    let bad = failures_of(
        |weak| {
            Freshness::from_bytes(&freshness_bytes(&authority_cert_bytes(weak, &authority)))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidFreshness),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        Freshness::from_bytes(&freshness_bytes(&authority_cert_bytes(
            &valid_key(),
            &authority
        )))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn a_freshness_proof_with_a_weak_authority_key_is_rejected_on_read() {
    let identity = valid_key();
    let bad = failures_of(
        |weak| {
            Freshness::from_bytes(&freshness_bytes(&authority_cert_bytes(&identity, weak)))
                .map(|_| ())
        },
        |e| matches!(e, Error::InvalidFreshness),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        Freshness::from_bytes(&freshness_bytes(&authority_cert_bytes(
            &identity,
            &valid_key()
        )))
        .is_ok(),
        "controle válido"
    );
}

#[test]
fn certify_authority_rejects_every_weak_public_key() {
    let master = StandaloneIdentity::generate();
    let bad = failures_of(
        |weak| master.certify_authority(weak, 1_000).map(|_| ()),
        |e| matches!(e, Error::WeakPublicKey),
    );
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        master.certify_authority(&valid_key(), 1_000).is_ok(),
        "controle válido"
    );
}

#[test]
fn standalone_authorize_device_rejects_every_weak_signing_or_network_key() {
    let master = StandaloneIdentity::generate();
    let nostr = DeviceKey::generate().nostr_public_key();
    let network = valid_key();
    let mut bad = failures_of(
        |weak| {
            master
                .authorize_device(weak, &network, &nostr, 1_000)
                .map(|_| ())
        },
        |e| matches!(e, Error::WeakPublicKey),
    );
    let signing = valid_key();
    bad.extend(failures_of(
        |weak| {
            master
                .authorize_device(&signing, weak, &nostr, 1_000)
                .map(|_| ())
        },
        |e| matches!(e, Error::WeakPublicKey),
    ));
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        master
            .authorize_device(&signing, &network, &nostr, 1_000)
            .is_ok(),
        "controle válido"
    );
}

#[test]
fn authority_identity_authorize_device_rejects_every_weak_signing_or_network_key() {
    let master = StandaloneIdentity::generate();
    let key = AuthorityKey::generate();
    let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
    let authority = AuthorityIdentity::new(key, cert).unwrap();
    let nostr = DeviceKey::generate().nostr_public_key();
    let network = valid_key();
    let mut bad = failures_of(
        |weak| {
            authority
                .authorize_device(weak, &network, &nostr, 1_000)
                .map(|_| ())
        },
        |e| matches!(e, Error::WeakPublicKey),
    );
    let signing = valid_key();
    bad.extend(failures_of(
        |weak| {
            authority
                .authorize_device(&signing, weak, &nostr, 1_000)
                .map(|_| ())
        },
        |e| matches!(e, Error::WeakPublicKey),
    ));
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        authority
            .authorize_device(&signing, &network, &nostr, 1_000)
            .is_ok(),
        "controle válido"
    );
}
