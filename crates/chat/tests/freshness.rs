//! P30 4d (ADR 0048): a prova de frescor que um device emite chega ao contato por dois caminhos, com dois
//! `Chat` reais: pelo envio na hora (contato já conectado) e pelo reenvio ao conectar (contato que chegou
//! depois). O receptor a lê por `freshness_of`.
//!
//! Regra de destino (como no tombstone): B aceita A (`trust`), e A aceita B, por isso B está entre os
//! destinos da emissão de A.

mod common;

use std::time::Duration;

use common::{Person, WAIT, connect};
use kin_chat::{Chat, FreshnessReport};
use kin_identity::{
    AuthorityIdentity, AuthorityKey, DeviceKey, DeviceRevocation, Freshness, IdentityId,
    IdentityProvider, StandaloneIdentity,
};
use tokio::time::timeout;

const TTL: u64 = 3600;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Uma autoridade nova de `owner`, certificada pela mestra dele.
fn authority_of(owner: &StandaloneIdentity) -> AuthorityIdentity {
    let key = AuthorityKey::generate();
    let certificate = owner.certify_authority(&key.public_key(), 1).unwrap();
    AuthorityIdentity::new(key, certificate).unwrap()
}

/// `count` tombstones da autoridade, cada um de um device diferente.
fn revocations(authority: &AuthorityIdentity, count: usize) -> Vec<DeviceRevocation> {
    (0..count)
        .map(|_| {
            let device = DeviceKey::generate();
            let certificate = authority
                .authorize_device(
                    &DeviceKey::generate().public_key(),
                    &device.public_key(),
                    &device.nostr_public_key(),
                    1,
                )
                .unwrap();
            authority.revoke_device(&certificate, 2).unwrap()
        })
        .collect()
}

/// Dirige os dois chats até `receiver` ter uma prova de `identity`; o receptor não emite evento ao gravar,
/// por isso o tique.
async fn wait_for_proof(
    sender: &mut Chat,
    receiver: &mut Chat,
    identity: &IdentityId,
) -> Option<FreshnessReport> {
    let result = timeout(WAIT, async {
        loop {
            tokio::select! {
                _ = sender.next_event() => {}
                _ = receiver.next_event() => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            if let Some(report) = receiver.freshness_of(identity).unwrap() {
                return report;
            }
        }
    })
    .await;
    result.ok()
}

/// Uma prova com `issued_at` e resumo que nenhum outro valor do cenário repete: o receptor tem 0 tombstones
/// e a prova cita `count`.
fn proof_of(authority: &AuthorityIdentity, count: usize, offset: u64) -> Freshness {
    authority
        .issue_freshness(now() + offset, TTL, &revocations(authority, count))
        .unwrap()
}

/// Com o contato já conectado, a emissão chega a ele e o `freshness_of` dele devolve a MESMA prova.
#[tokio::test]
async fn a_proof_emitted_with_the_contact_connected_reaches_it_and_is_the_same_proof() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, pb) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    let (mut a, mut b) = (pa.open(), pb.open());
    b.trust(pa.identity.id()).unwrap();
    a.trust(pb.identity.id()).unwrap();
    connect(&mut a, &mut b).await;
    let proof = proof_of(&authority_of(&pa.identity), 3, 17);

    a.broadcast_freshness(&proof).unwrap();

    let report = wait_for_proof(&mut a, &mut b, &pa.identity.id())
        .await
        .expect("a prova não chegou ao contato conectado");
    assert_eq!(
        report,
        FreshnessReport {
            issued_at: proof.issued_at,
            not_after: proof.issued_at + TTL,
            expired: false,
            proof_count: 3,
            local_count: 0,
            matches: false,
        }
    );
}

/// Quem conecta DEPOIS da emissão recebe a prova ao conectar, sem ninguém emitir de novo.
#[tokio::test]
async fn a_contact_that_connects_after_the_emission_gets_the_proof() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, pb) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    let (mut a, mut b) = (pa.open(), pb.open());
    b.trust(pa.identity.id()).unwrap();
    a.trust(pb.identity.id()).unwrap();
    let proof = proof_of(&authority_of(&pa.identity), 5, 23);
    a.broadcast_freshness(&proof).unwrap();
    assert!(
        b.freshness_of(&pa.identity.id()).unwrap().is_none(),
        "antes de conectar o contato não tem nada"
    );

    connect(&mut a, &mut b).await;

    let report = wait_for_proof(&mut a, &mut b, &pa.identity.id())
        .await
        .expect("a prova não chegou ao contato que conectou depois");
    assert_eq!(report.issued_at, proof.issued_at);
    assert_eq!(report.proof_count, 5);
}
