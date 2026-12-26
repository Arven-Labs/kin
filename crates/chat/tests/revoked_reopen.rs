//! P30 3d-ii-c (ADR 0029): ao reabrir o `Chat`, os tombstones gravados são reconsultados. Um device revogado
//! enquanto o processo estava fechado, ou cuja derrubada parou no meio (o tombstone já no store, a conversa
//! ainda no banco), não volta vivo. O estado é montado gravando o tombstone direto no banco do B com o
//! `CryptoDevice`, com o `Chat` fechado: é o que uma derrubada interrompida deixa em disco.

mod common;

use common::{Person, WAIT, assert_open_error_names_the_peer, connect, listen, settle, wait_for};
use kin_chat::{Chat, ChatEvent, Error};
use kin_crypto::CryptoDevice;
use kin_identity::{DeviceCertificate, IdentityProvider};
use tokio::time::timeout;

/// Sessão 1: A e B fazem o handshake e fecham. Devolve o certificado do device de A.
async fn talked_once(a: &Person, b: &Person) -> DeviceCertificate {
    let (mut chat_a, mut chat_b) = (a.open(), b.open());
    connect(&mut chat_a, &mut chat_b).await;
    chat_a.certificate().clone()
}

/// Com o `Chat` de B fechado, grava no banco dele o tombstone do device de A (assinado por A).
fn store_tombstone_while_closed(a: &Person, b: &Person, certificate: &DeviceCertificate) {
    let device = CryptoDevice::open(
        &b.identity,
        &b.device.public_key(),
        &b.device.nostr_public_key(),
        &b.db,
        1,
        None,
    )
    .unwrap();
    let revocation = a.identity.revoke_device(certificate, 2).unwrap();
    assert!(device.store_revocation(&revocation).unwrap());
}

/// A conversa com um device revogado enquanto estava fechado não volta ao reabrir, e a aplicação é avisada.
#[tokio::test(flavor = "multi_thread")]
async fn reopening_drops_the_conversation_with_a_device_revoked_while_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    let certificate = talked_once(&a, &b).await;
    store_tombstone_while_closed(&a, &b, &certificate);

    let mut reopened = b.open();

    assert!(!reopened.is_ready(&a.peer_id()));
    assert!(reopened.ready_peers().is_empty());
    let event = timeout(
        WAIT,
        wait_for(&mut reopened, |e| {
            matches!(e, ChatEvent::PeerRevoked { .. }).then_some(e)
        }),
    )
    .await
    .expect("sem PeerRevoked na reabertura");
    assert_eq!(
        event,
        ChatEvent::PeerRevoked {
            peer: a.peer_id(),
            identity: a.identity.id()
        }
    );
}

/// Sem tombstone, a reabertura continua devolvendo a conversa (controle: nada é derrubado à toa).
#[tokio::test(flavor = "multi_thread")]
async fn reopening_without_a_tombstone_keeps_the_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    talked_once(&a, &b).await;

    let reopened = b.open();

    assert!(reopened.is_ready(&a.peer_id()));
}

/// Um tombstone de **outro** device da mesma identidade não derruba o par vivo (controle de seletividade).
#[tokio::test(flavor = "multi_thread")]
async fn reopening_keeps_a_device_whose_sibling_was_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    talked_once(&a, &b).await;
    let other = kin_identity::DeviceKey::generate();
    let other_certificate = a
        .identity
        .authorize_device(
            &kin_identity::DeviceKey::generate().public_key(),
            &other.public_key(),
            &other.nostr_public_key(),
            1,
        )
        .unwrap();
    store_tombstone_while_closed(&a, &b, &other_certificate);

    let reopened = b.open();

    assert!(reopened.is_ready(&a.peer_id()));
}

/// Auditoria 3d-ii-c, I1: se a derrubada falha na reabertura (aqui a fila não pôde ser apagada), a abertura
/// também falha: não existe "próxima varredura" no `open`, e abrir com o revogado vivo contradiz a falha fechada.
#[tokio::test(flavor = "multi_thread")]
async fn reopening_fails_when_the_revoked_device_cannot_be_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    let certificate = talked_once(&a, &b).await;
    store_tombstone_while_closed(&a, &b, &certificate);
    // A fila (outro arquivo SQLite) abre, mas a limpeza por peer falha: a tabela existe sem a coluna `peer`.
    let conn = rusqlite::Connection::open(b.db.with_extension("outbox.db")).unwrap();
    conn.execute_batch(
        "DROP TABLE kin_history_cursor; CREATE TABLE kin_history_cursor (broken INTEGER);",
    )
    .unwrap();
    drop(conn);

    let result = Chat::open(
        &b.identity,
        &b.device,
        kin_transport::NodeConfig {
            mdns: false,
            ..Default::default()
        },
        &b.db,
        None,
    );

    assert!(result.is_err(), "abriu com o revogado ainda vivo");
}

/// Se o store de tombstones não pode ser lido, não dá para saber quem está revogado: a abertura falha
/// (falha fechada), em vez de abrir com um par possivelmente revogado.
#[tokio::test(flavor = "multi_thread")]
async fn reopening_fails_when_the_revocation_store_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    talked_once(&a, &b).await;
    // A tabela existe (o `open` do `crypto` usa `IF NOT EXISTS`) mas sem as colunas: a leitura falha.
    let conn = rusqlite::Connection::open(&b.db).unwrap();
    conn.execute_batch(
        "DROP TABLE kin_revocations; CREATE TABLE kin_revocations (broken INTEGER);",
    )
    .unwrap();
    drop(conn);

    let result = Chat::open(
        &b.identity,
        &b.device,
        kin_transport::NodeConfig {
            mdns: false,
            ..Default::default()
        },
        &b.db,
        None,
    );

    assert!(result.is_err(), "abriu com o store ilegível");
}

/// Abre o `Chat` de `b` e devolve o erro (a abertura tem de falhar).
fn open_error(b: &Person) -> kin_chat::Error {
    let result = Chat::open(
        &b.identity,
        &b.device,
        kin_transport::NodeConfig {
            mdns: false,
            ..Default::default()
        },
        &b.db,
        None,
    );
    match result {
        Err(error) => error,
        Ok(_) => panic!("a abertura tinha de falhar"),
    }
}

/// P31 (ay): a varredura que não consegue ler o store de tombstones diz de qual conversa.
#[tokio::test(flavor = "multi_thread")]
async fn the_reopen_error_names_the_peer_whose_revocation_store_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    talked_once(&a, &b).await;
    let conn = rusqlite::Connection::open(&b.db).unwrap();
    conn.execute_batch(
        "DROP TABLE kin_revocations; CREATE TABLE kin_revocations (broken INTEGER);",
    )
    .unwrap();
    drop(conn);

    assert_open_error_names_the_peer(&open_error(&b), &a.peer_id());
}

/// Eventos de A e de B depois de B aceitar o convite de A e os dois serem dirigidos por 4 s.
/// Devolve o resultado do `accept` e se algum dos lados chegou a conectar ou a abrir conversa.
async fn accept_and_drive(a: &Person, b: &Person, break_store: bool) -> (Result<(), Error>, bool) {
    let (mut chat_a, mut chat_b) = (a.open(), b.open());
    let addr = listen(&mut chat_a).await;
    let invite = chat_a.invite(vec![addr]);
    if break_store {
        // Com o `Chat` de B já aberto: a tabela existe mas sem as colunas, então `is_revoked` falha.
        let conn = rusqlite::Connection::open(&b.db).unwrap();
        conn.execute_batch(
            "DROP TABLE kin_revocations; CREATE TABLE kin_revocations (broken INTEGER);",
        )
        .unwrap();
    }

    let result = chat_b.accept(&invite);
    let (seen_a, seen_b) =
        settle(&mut chat_a, &mut chat_b, std::time::Duration::from_secs(4)).await;
    let connected = seen_a.iter().chain(seen_b.iter()).any(|e| {
        matches!(
            e,
            ChatEvent::PeerConnected(_) | ChatEvent::ConversationReady { .. }
        )
    });
    (result, connected)
}

/// P31 (aceite com o store ilegível): se o store de tombstones não pode ser lido, `accept` não sabe se o
/// device do convite está revogado e recusa (falha fechada) com o erro do store, sem discar. **Caracterização,
/// verde de primeira:** o código já existe; a prova é a mutação que troca o `?` por `unwrap_or(false)`.
#[tokio::test(flavor = "multi_thread")]
async fn accept_refuses_when_the_revocation_store_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));

    let (result, connected) = accept_and_drive(&a, &b, true).await;

    assert!(matches!(result, Err(Error::Crypto(_))), "{result:?}");
    assert!(!connected, "B discou A apesar do erro do store");
}

/// P31 (controle): o mesmo fluxo com o store íntegro aceita e os dois conectam, então a ausência de conexão
/// do teste acima é efeito da recusa e não do cenário.
#[tokio::test(flavor = "multi_thread")]
async fn accept_connects_when_the_revocation_store_is_intact() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));

    let (result, connected) = accept_and_drive(&a, &b, false).await;

    assert!(result.is_ok(), "{result:?}");
    assert!(connected, "o controle não conectou");
}

/// P31 (ay): a derrubada que falha na reabertura diz de qual peer.
#[tokio::test(flavor = "multi_thread")]
async fn the_reopen_error_names_the_peer_that_could_not_be_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Person::new(dir.path(), "a"), Person::new(dir.path(), "b"));
    let certificate = talked_once(&a, &b).await;
    store_tombstone_while_closed(&a, &b, &certificate);
    let conn = rusqlite::Connection::open(b.db.with_extension("outbox.db")).unwrap();
    conn.execute_batch(
        "DROP TABLE kin_history_cursor; CREATE TABLE kin_history_cursor (broken INTEGER);",
    )
    .unwrap();
    drop(conn);

    assert_open_error_names_the_peer(&open_error(&b), &a.peer_id());
}

/// Duas pessoas em que `lower` tem o menor Peer ID: é ela quem cria o grupo e roda `on_key_package`.
fn lower_and_higher(dir: &std::path::Path) -> (Person, Person) {
    loop {
        let (lower, higher) = (Person::new(dir, "lower"), Person::new(dir, "higher"));
        if lower.peer_id() < higher.peer_id() {
            return (lower, higher);
        }
    }
}

/// Linhas de grupo MLS no banco de `person`, lidas por uma 2ª conexão (como o teste do store ilegível).
fn group_rows(person: &Person) -> i64 {
    let conn = rusqlite::Connection::open(&person.db).unwrap();
    conn.query_row("SELECT COUNT(*) FROM openmls_group_data", [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// `higher` aceita o convite de `lower` (que tem o menor Peer ID e cria o grupo). Devolve as linhas de grupo
/// de `lower` depois da conversa e se algum lado conectou. Com `revoked`, `lower` já guarda o tombstone do
/// device de `higher`, então o `KeyPackage` dele é recusado.
async fn key_package_flow(revoked: bool) -> (i64, bool) {
    let dir = tempfile::tempdir().unwrap();
    let (lower, higher) = lower_and_higher(dir.path());
    if revoked {
        let certificate = higher.open().certificate().clone();
        store_tombstone_while_closed(&higher, &lower, &certificate);
    }
    let (mut chat_lower, mut chat_higher) = (lower.open(), higher.open());
    let addr = listen(&mut chat_lower).await;
    let invite = chat_lower.invite(vec![addr]);
    let before = group_rows(&lower);
    chat_higher.accept(&invite).unwrap();
    let (seen_lower, seen_higher) = settle(
        &mut chat_lower,
        &mut chat_higher,
        std::time::Duration::from_secs(4),
    )
    .await;
    // `PeerConnected` é do transporte e dispara mesmo com a conversa recusada: só `ConversationReady` vale.
    let connected = seen_lower
        .iter()
        .chain(seen_higher.iter())
        .any(|e| matches!(e, ChatEvent::ConversationReady { .. }));
    let after = group_rows(&lower);
    assert_eq!(before, 0, "premissa: o banco de `lower` parte sem grupo");
    (after, connected)
}

/// P31 (aw), controle: sem tombstone o `KeyPackage` é aceito e o grupo fica gravado. Prova que a contagem
/// de linhas vê um grupo vivo, para o teste da recusa não passar por não ver nada.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_key_package_leaves_the_group_in_the_database() {
    let (rows, connected) = key_package_flow(false).await;

    assert!(connected, "o controle não conectou");
    assert!(rows > 0, "o controle não gravou grupo: {rows} linhas");
}

/// P31 (aw): o `KeyPackage` de um device revogado não abre conversa nem deixa grupo no banco. Desde o
/// P31 (au5 b) o `Hello` dele, revogado, é lembrado e a recusa costuma vir antes de o grupo ser criado (se o
/// `KeyPackage` chegar primeiro, o grupo é criado e apagado); a prova do `delete` é
/// `a_refused_key_package_without_a_hello_leaves_no_group_behind`, em `chat.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_key_package_leaves_no_group_in_the_database() {
    let (rows, connected) = key_package_flow(true).await;

    assert!(
        !connected,
        "a conversa abriu com o device revogado ({rows} linhas)"
    );
    assert_eq!(rows, 0, "grupo órfão: {rows} linhas de openmls_group_data");
}
