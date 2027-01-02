//! P31 (d): nos formatos assinados do `kin-identity`, trocar **um bit de qualquer byte** tem de fazer
//! a leitura ou a verificação recusar. Um byte que o parser lê e que nem a assinatura nem outra
//! checagem cobre aparece aqui.
//!
//! **Não prova que cada campo está nos bytes assinados.** A chave que verifica e os campos do `KAUT`
//! embutido são recusados pela própria assinatura ou pela cadeia, assinados de novo ou não; isso é dos
//! vetores de `format_vectors.rs` e dos testes `rewrapping_*`. Na prova de frescor, boa parte dos bits
//! das datas cai na janela de validade antes da assinatura.
//!
//! Fora: inserir ou remover bytes (codificação não canônica), trocar vários bits de uma vez, o link de
//! convite (assinado, testado no `kin-chat`) e os arquivos de chave, que não são formatos assinados.
//!
//! As posições são todas; as chaves são sorteadas a cada execução, e a falha imprime a amostra.

use kin_identity::{
    AuthorityCertificate, AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceKey,
    DeviceRevocation, Freshness, IdentityProvider, PairRequest, StandaloneIdentity,
};

/// Troca cada bit de cada byte, um por vez, e falha com todas as posições `(byte, bit)` aceitas.
fn assert_every_bit_flip_is_refused(bytes: &[u8], accepts: impl Fn(&[u8]) -> bool) {
    assert!(accepts(bytes), "a amostra intacta tem de ser aceita");

    let mut accepted = Vec::new();
    for index in 0..bytes.len() {
        for bit in 0..8 {
            let mut altered = bytes.to_vec();
            altered[index] ^= 1 << bit;
            if accepts(&altered) {
                accepted.push((index, bit));
            }
        }
    }

    assert!(
        accepted.is_empty(),
        "bits aceitos (byte, bit) em {} bytes: {accepted:?}\namostra: {}",
        bytes.len(),
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
}

fn primary_of(master: &StandaloneIdentity) -> AuthorityIdentity {
    let key = AuthorityKey::generate();
    let certificate = master.certify_authority(&key.public_key(), 1_000).unwrap();
    AuthorityIdentity::new(key, certificate).unwrap()
}

fn certificate_by(issuer: &dyn IdentityProvider) -> DeviceCertificate {
    let mls = DeviceKey::generate();
    let net = DeviceKey::generate();
    issuer
        .authorize_device(
            &mls.public_key(),
            &net.public_key(),
            &net.nostr_public_key(),
            2_000,
        )
        .unwrap()
}

fn accepts_certificate(bytes: &[u8]) -> bool {
    DeviceCertificate::from_bytes(bytes)
        .and_then(|certificate| certificate.verify())
        .is_ok()
}

fn accepts_revocation(bytes: &[u8]) -> bool {
    DeviceRevocation::from_bytes(bytes)
        .and_then(|revocation| revocation.verify())
        .is_ok()
}

#[test]
fn no_bit_flip_of_a_master_signed_device_certificate_is_accepted() {
    let certificate = certificate_by(&StandaloneIdentity::generate());

    assert_every_bit_flip_is_refused(&certificate.to_bytes(), accepts_certificate);
}

#[test]
fn no_bit_flip_of_an_authority_signed_device_certificate_is_accepted() {
    let certificate = certificate_by(&primary_of(&StandaloneIdentity::generate()));

    assert_every_bit_flip_is_refused(&certificate.to_bytes(), accepts_certificate);
}

#[test]
fn no_bit_flip_of_an_authority_certificate_is_accepted() {
    let primary = primary_of(&StandaloneIdentity::generate());

    assert_every_bit_flip_is_refused(&primary.certificate().to_bytes(), |bytes| {
        AuthorityCertificate::from_bytes(bytes)
            .and_then(|certificate| certificate.verify())
            .is_ok()
    });
}

#[test]
fn no_bit_flip_of_a_master_signed_revocation_is_accepted() {
    let master = StandaloneIdentity::generate();
    let revocation = master
        .revoke_device(&certificate_by(&master), 3_000)
        .unwrap();

    assert_every_bit_flip_is_refused(&revocation.to_bytes(), accepts_revocation);
}

#[test]
fn no_bit_flip_of_an_authority_signed_revocation_is_accepted() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let revocation = primary
        .revoke_device(&certificate_by(&primary), 3_000)
        .unwrap();

    assert_every_bit_flip_is_refused(&revocation.to_bytes(), accepts_revocation);
}

#[test]
fn no_bit_flip_of_a_freshness_proof_is_accepted() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let revocation = primary
        .revoke_device(&certificate_by(&primary), 3_000)
        .unwrap();
    let proof = primary.issue_freshness(4_000, 60, &[revocation]).unwrap();

    assert_every_bit_flip_is_refused(&proof.to_bytes(), |bytes| {
        Freshness::from_bytes(bytes)
            .and_then(|proof| proof.verify())
            .is_ok()
    });
}

#[test]
fn no_bit_flip_of_a_pair_request_is_accepted() {
    let mls = DeviceKey::generate();
    let request = PairRequest::generate(&DeviceKey::generate(), &mls.public_key(), |payload| {
        Ok(mls.keypair().sign(payload)?)
    })
    .unwrap();

    assert_every_bit_flip_is_refused(&request.to_bytes(), |bytes| {
        PairRequest::from_bytes(bytes)
            .and_then(|request| request.verify())
            .is_ok()
    });
}
