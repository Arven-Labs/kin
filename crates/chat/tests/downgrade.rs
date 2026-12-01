//! P30 3e-ii-b (ADR 0032): o `Chat` derruba as conversas com devices v3 (da mestra) de uma identidade que já
//! foi aceita em regime v4, na hora em que o v4 é aceito e na reabertura (com backfill do trinco).
//!
//! Personagens: `C` é o contato; `M` é um device de X em modo mestra (v3); `P` é um device pareado de X (v4);
//! `Y` é um device v3 de outra identidade.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{
    Person, WAIT, connect, connect_until_ready_within, listen, settle, until_disconnected, wait_for,
};
use kin_chat::{Chat, ChatEvent, MessageId};
use kin_crypto::{Conversation, CryptoDevice, Expected, PendingDevice};
use kin_identity::{
    AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceKey, IdentityId, IdentityProvider,
    StandaloneIdentity,
};
use kin_transport::{NodeConfig, PeerId};
use tokio::time::timeout;

fn config() -> NodeConfig {
    NodeConfig {
        mdns: false,
        ..Default::default()
    }
}

/// `P`: um device de X pareado por autoridade (v4), com o banco `db` já com o certificado instalado.
struct V4 {
    x: IdentityId,
    key: DeviceKey,
    db: PathBuf,
}

impl V4 {
    fn new(dir: &Path, name: &str, master: &StandaloneIdentity) -> Self {
        Self::with_key(dir, name, master, DeviceKey::generate())
    }

    /// Como `new`, com a chave de rede (e então o Peer ID) escolhida: decide quem convida no handshake.
    fn with_key(dir: &Path, name: &str, master: &StandaloneIdentity, key: DeviceKey) -> Self {
        let authority_key = AuthorityKey::generate();
        let cert = master
            .certify_authority(&authority_key.public_key(), 1_000)
            .unwrap();
        let primary = AuthorityIdentity::new(authority_key, cert).unwrap();
        let db = dir.join(format!("{name}.db"));
        let pending = PendingDevice::open(&db, None).unwrap();
        let request = pending.request(&key).unwrap();
        let sas = request.sas_code(&primary.id());
        let cert = primary.answer_pair_request(&request, &sas, 2_000).unwrap();
        drop(
            pending
                .install_certificate(&key, &cert, &primary.id())
                .unwrap(),
        );
        Self {
            x: primary.id(),
            key,
            db,
        }
    }

    fn open(&self) -> Chat {
        Chat::open_paired(&self.x, &self.key, config(), &self.db, None).unwrap()
    }
}

fn downgraded(events: &[ChatEvent]) -> Vec<&ChatEvent> {
    events
        .iter()
        .filter(|e| matches!(e, ChatEvent::PeerDowngraded { .. }))
        .collect()
}

/// `P` disca `C` (que já tem conversas) e devolve os eventos que `C` viu até assentar.
async fn p_joins(chat_c: &mut Chat, chat_p: &mut Chat) -> Vec<ChatEvent> {
    let addr = listen(chat_c).await;
    chat_p.dial(addr).unwrap();
    let (mut seen, _) = connect_until_ready_within(chat_c, chat_p, WAIT).await;
    let (after, _) = settle(chat_c, chat_p, Duration::from_secs(1)).await;
    seen.extend(after);
    seen
}

/// Com o `Chat` de `C` fechado, cria no banco dele uma conversa com `P` pelo `crypto` (que marca X) e depois
/// apaga a marca: é o que um banco de antes do trinco existir tem em disco (conversas v3 e v4, sem
/// `kin_regime`).
fn legacy_conversation_with_v4(c: &Person, p: &V4) {
    let c_device = CryptoDevice::open(
        &c.identity,
        &c.device.public_key(),
        &c.device.nostr_public_key(),
        &c.db,
        1,
        None,
    )
    .unwrap();
    let p_device = CryptoDevice::open_paired(
        &p.x,
        &p.key.public_key(),
        &p.key.nostr_public_key(),
        &p.db,
        None,
    )
    .unwrap();
    let mut conversation = Conversation::create(&c_device).unwrap();
    conversation
        .invite(&p_device.key_package().unwrap(), &Expected::default())
        .unwrap();
    c_device
        .remember(&p.key.peer_id().to_string(), &conversation.id())
        .unwrap();
    drop(conversation);
    drop(c_device);
    rusqlite::Connection::open(&c.db)
        .unwrap()
        .execute("DELETE FROM kin_regime", [])
        .unwrap();
}

// ---- ao aceitar o v4 ----

/// `C` conversa com `M` (v3 de X); quando aceita `P` (v4 de X), a conversa com `M` cai e a com `P` fica.
#[tokio::test(flavor = "multi_thread")]
async fn accepting_a_v4_device_drops_the_open_v3_conversation_of_the_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    let (mut chat_c, mut chat_m) = (c.open(), m.open());
    connect(&mut chat_c, &mut chat_m).await;
    assert!(chat_c.is_ready(&m.peer_id()));
    let mut chat_p = p.open();

    let seen = p_joins(&mut chat_c, &mut chat_p).await;

    assert_eq!(
        downgraded(&seen),
        [&ChatEvent::PeerDowngraded {
            peer: m.peer_id(),
            identity: m.identity.id()
        }]
    );
    assert!(!chat_c.is_ready(&m.peer_id()));
    assert!(chat_c.is_ready(&p.key.peer_id()));
}

/// Controle: o trinco é por identidade; a conversa com um v3 de **outra** identidade fica.
#[tokio::test(flavor = "multi_thread")]
async fn a_v3_conversation_of_another_identity_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (m, y, c) = (
        Person::new(dir.path(), "m"),
        Person::new(dir.path(), "y"),
        Person::new(dir.path(), "c"),
    );
    let p = V4::new(dir.path(), "p", &m.identity);
    let (mut chat_c, mut chat_m, mut chat_y) = (c.open(), m.open(), y.open());
    connect(&mut chat_c, &mut chat_m).await;
    connect(&mut chat_c, &mut chat_y).await;
    let mut chat_p = p.open();

    let seen = p_joins(&mut chat_c, &mut chat_p).await;

    assert_eq!(downgraded(&seen).len(), 1);
    assert!(!chat_c.is_ready(&m.peer_id()));
    assert!(chat_c.is_ready(&y.peer_id()));
}

// ---- na reabertura ----

/// Um banco de antes do trinco, com conversas v3 e v4 de X e sem `kin_regime`: a reabertura faz o backfill
/// (marca X pela conversa v4) e só então varre, derrubando a v3.
#[tokio::test(flavor = "multi_thread")]
async fn reopening_backfills_the_latch_and_drops_the_v3_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    {
        let (mut chat_c, mut chat_m) = (c.open(), m.open());
        connect(&mut chat_c, &mut chat_m).await;
    }
    legacy_conversation_with_v4(&c, &p);

    let mut reopened = c.open();

    assert!(!reopened.is_ready(&m.peer_id()));
    assert!(reopened.is_ready(&p.key.peer_id()));
    let event = timeout(
        WAIT,
        wait_for(&mut reopened, |e| {
            matches!(e, ChatEvent::PeerDowngraded { .. }).then_some(e)
        }),
    )
    .await
    .expect("sem PeerDowngraded na reabertura");
    assert_eq!(
        event,
        ChatEvent::PeerDowngraded {
            peer: m.peer_id(),
            identity: m.identity.id()
        }
    );
}

/// Controle (confiança no primeiro uso): sem nenhum v4 de X aceito, a conversa v3 volta ao reabrir.
#[tokio::test(flavor = "multi_thread")]
async fn a_v3_conversation_is_kept_while_no_v4_of_the_identity_was_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    {
        let (mut chat_c, mut chat_m) = (c.open(), m.open());
        connect(&mut chat_c, &mut chat_m).await;
    }

    let mut reopened = c.open();

    assert!(reopened.is_ready(&m.peer_id()));
    let event = timeout(
        Duration::from_millis(500),
        wait_for(&mut reopened, |e| {
            matches!(e, ChatEvent::PeerDowngraded { .. }).then_some(e)
        }),
    )
    .await;
    assert!(event.is_err(), "derrubou sem v4 aceito: {event:?}");
}

/// Falha fechada: se o store do trinco não pode ser lido, a reabertura falha, em vez de abrir com uma
/// conversa que talvez devesse ter caído.
#[tokio::test(flavor = "multi_thread")]
async fn reopening_with_an_unreadable_regime_store_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    {
        let (mut chat_c, mut chat_m) = (c.open(), m.open());
        connect(&mut chat_c, &mut chat_m).await;
    }
    rusqlite::Connection::open(&c.db)
        .unwrap()
        // Só apagar a tabela não basta: `Provider::open` a recria (`CREATE TABLE IF NOT EXISTS`). Uma tabela
        // com outro formato sobrevive à abertura e quebra a consulta.
        .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (other TEXT);")
        .unwrap();

    let result = Chat::open(&c.identity, &c.device, config(), &c.db, None);

    assert!(result.is_err(), "abriu com o store do trinco quebrado");
}

/// Controle: a identidade **própria** nunca cai. `M` (v3) e `P` (v4) são do mesmo X e continuam conversando
/// depois de reabrir (a convivência v3/v4 da mesma identidade vale até a migração; limite I1 do ADR 0031).
#[tokio::test(flavor = "multi_thread")]
async fn siblings_of_the_same_identity_are_never_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let m = Person::new(dir.path(), "m");
    let p = V4::new(dir.path(), "p", &m.identity);
    {
        let (mut chat_m, mut chat_p) = (m.open(), p.open());
        connect(&mut chat_m, &mut chat_p).await;
    }

    let (mut reopened_m, mut reopened_p) = (m.open(), p.open());

    assert!(reopened_m.is_ready(&p.key.peer_id()));
    assert!(reopened_p.is_ready(&m.peer_id()));
    let (seen_m, seen_p) =
        settle(&mut reopened_m, &mut reopened_p, Duration::from_millis(500)).await;
    assert!(downgraded(&seen_m).is_empty() && downgraded(&seen_p).is_empty());
}

// ---- P30 (bf): lacunas da auditoria da 3e-ii-b ----

/// Uma pessoa cujo Peer ID é menor (`lower`) ou maior que `other`. Só o lado de **menor** Peer ID convida no
/// handshake; o outro entra (`join`): são dois caminhos de `crypto` que gravam o trinco em linhas diferentes,
/// e com chaves aleatórias um teste só exercitaria um deles, ao acaso.
fn person_ordered(dir: &Path, name: &str, other: &PeerId, lower: bool) -> Person {
    loop {
        let device = DeviceKey::generate();
        if (device.peer_id() < *other) == lower {
            return Person {
                identity: StandaloneIdentity::generate(),
                device,
                db: dir.join(format!("{name}.db")),
            };
        }
    }
}

/// Dirige `chat` por 1 s e devolve o que ele emitiu (o que a abertura enfileirou sai de imediato).
async fn drain(chat: &mut Chat) -> Vec<ChatEvent> {
    let mut seen = Vec::new();
    let _ = timeout(Duration::from_secs(1), async {
        loop {
            seen.push(chat.next_event().await);
        }
    })
    .await;
    seen
}

/// `C` e `M` conversam e `M` sai; `C` deixa uma mensagem na fila para ele e fecha. Devolve o id da mensagem
/// e o certificado de `M`.
async fn queued_for_a_gone_m(c: &Person, m: &Person) -> (MessageId, DeviceCertificate) {
    let (mut chat_c, mut chat_m) = (c.open(), m.open());
    connect(&mut chat_c, &mut chat_m).await;
    let certificate = chat_m.certificate().clone();
    drop(chat_m);
    until_disconnected(&mut chat_c).await;
    let id = chat_c.send(m.peer_id(), "oi", None).unwrap();
    (id, certificate)
}

/// Com o `Chat` de `C` fechado, grava no banco dele o tombstone do device `certificate` de `M`.
fn store_tombstone_while_closed(c: &Person, m: &Person, certificate: &DeviceCertificate) {
    let device = CryptoDevice::open(
        &c.identity,
        &c.device.public_key(),
        &c.device.nostr_public_key(),
        &c.db,
        1,
        None,
    )
    .unwrap();
    let revocation = m.identity.revoke_device(certificate, 2).unwrap();
    assert!(device.store_revocation(&revocation).unwrap());
}

/// `C` conversa com `M` (v3 de X) e aceita `P` (v4 de X); `lower` diz se o Peer ID de `C` é menor que o de `P`
/// (então `C` convida) ou maior (então `C` entra). Nos dois caminhos a conversa com `M` cai e a com `P` fica.
async fn accepting_p_drops_the_v3_conversation(c_is_lower: bool) {
    let dir = tempfile::tempdir().unwrap();
    let m = Person::new(dir.path(), "m");
    let p_key = DeviceKey::generate();
    let c = person_ordered(dir.path(), "c", &p_key.peer_id(), c_is_lower);
    let p = V4::with_key(dir.path(), "p", &m.identity, p_key);
    let (mut chat_c, mut chat_m) = (c.open(), m.open());
    connect(&mut chat_c, &mut chat_m).await;
    let mut chat_p = p.open();

    let seen = p_joins(&mut chat_c, &mut chat_p).await;

    assert_eq!(
        downgraded(&seen),
        [&ChatEvent::PeerDowngraded {
            peer: m.peer_id(),
            identity: m.identity.id()
        }]
    );
    assert!(!chat_c.is_ready(&m.peer_id()));
    assert!(chat_c.is_ready(&p.key.peer_id()));
}

/// T1: `C` tem o menor Peer ID, então **convida** `P` (`Conversation::invite` grava o trinco).
#[tokio::test(flavor = "multi_thread")]
async fn the_v3_conversation_drops_when_c_invites_the_v4_device() {
    accepting_p_drops_the_v3_conversation(true).await;
}

/// T2: `C` tem o maior Peer ID, então **entra** na conversa de `P` (`Conversation::join` grava o trinco).
#[tokio::test(flavor = "multi_thread")]
async fn the_v3_conversation_drops_when_c_joins_the_v4_device() {
    accepting_p_drops_the_v3_conversation(false).await;
}

/// T3: o device de `M` tem tombstone **e** a identidade dele já foi aceita em v4: vence "revogado" (evento e
/// texto do `SendFailed`), não "downgraded". Só os dois motivos juntos exercitam a precedência.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_and_downgraded_device_is_reported_as_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    let (id, certificate) = queued_for_a_gone_m(&c, &m).await;
    legacy_conversation_with_v4(&c, &p);
    store_tombstone_while_closed(&c, &m, &certificate);

    let mut reopened = c.open();
    let seen = drain(&mut reopened).await;

    assert!(!reopened.is_ready(&m.peer_id()));
    assert!(
        seen.contains(&ChatEvent::PeerRevoked {
            peer: m.peer_id(),
            identity: m.identity.id()
        }),
        "sem PeerRevoked: {seen:#?}"
    );
    assert!(downgraded(&seen).is_empty(), "{seen:#?}");
    assert!(
        seen.contains(&ChatEvent::SendFailed {
            peer: m.peer_id(),
            message: Some(id),
            reason: "o device foi revogado".into()
        }),
        "sem o SendFailed de revogado: {seen:#?}"
    );
}

/// T4: a mensagem que estava na fila para o device derrubado por downgrade falha com o texto do trinco.
#[tokio::test(flavor = "multi_thread")]
async fn a_queued_message_fails_with_the_downgrade_reason() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    let (id, _) = queued_for_a_gone_m(&c, &m).await;
    legacy_conversation_with_v4(&c, &p);

    let mut reopened = c.open();
    let seen = drain(&mut reopened).await;

    assert!(
        seen.contains(&ChatEvent::SendFailed {
            peer: m.peer_id(),
            message: Some(id),
            reason: "a identidade do device já usa certificados v4 e o dele é v3".into()
        }),
        "sem o SendFailed de downgrade: {seen:#?}"
    );
    assert_eq!(downgraded(&seen).len(), 1, "{seen:#?}");
}

/// T5: o backfill precisa **gravar** a marca de uma conversa v4 que já estava no banco; se a gravação falha, a
/// abertura falha, em vez de abrir com as conversas v3 de X sem o trinco. (Só a escrita é exercitada: o
/// certificado v4 não consulta o store.)
#[tokio::test(flavor = "multi_thread")]
async fn reopening_fails_when_the_backfill_cannot_write_the_latch() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    legacy_conversation_with_v4(&c, &p);
    rusqlite::Connection::open(&c.db)
        .unwrap()
        // Como no teste da leitura: a tabela com outro formato sobrevive à abertura e quebra o `INSERT`.
        .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (other TEXT);")
        .unwrap();

    let result = Chat::open(&c.identity, &c.device, config(), &c.db, None);

    assert!(result.is_err(), "abriu sem gravar o trinco do backfill");
}

/// `M`, derrubado por downgrade, reabre e reconecta (reenviando o `Hello`): a conversa não ressuscita, nos
/// dois papéis do handshake (`m_is_lower`: `M` convida; senão `C` convida).
async fn a_dropped_v3_device_does_not_come_back(m_is_lower: bool) {
    let dir = tempfile::tempdir().unwrap();
    let c = Person::new(dir.path(), "c");
    let m = person_ordered(dir.path(), "m", &c.peer_id(), m_is_lower);
    let p = V4::new(dir.path(), "p", &m.identity);
    let (mut chat_c, mut chat_m) = (c.open(), m.open());
    connect(&mut chat_c, &mut chat_m).await;
    let mut chat_p = p.open();
    let first = p_joins(&mut chat_c, &mut chat_p).await;
    assert_eq!(downgraded(&first).len(), 1, "{first:#?}");
    assert!(!chat_c.is_ready(&m.peer_id()));
    drop(chat_p);
    drop(chat_m);

    let mut chat_m = m.open();
    let addr = listen(&mut chat_c).await;
    chat_m.dial(addr).unwrap();
    let (seen_c, _) = settle(&mut chat_c, &mut chat_m, Duration::from_secs(3)).await;

    assert!(!chat_c.is_ready(&m.peer_id()));
    assert!(
        !seen_c.iter().any(
            |e| matches!(e, ChatEvent::ConversationReady { peer, .. } if *peer == m.peer_id())
        ),
        "a conversa com o v3 ressuscitou: {seen_c:#?}"
    );
    assert!(chat_c.is_ready(&p.key.peer_id()));
}

/// T6a: `M` tem o menor Peer ID: é `M` quem convida `C` de novo.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_v3_device_that_invites_again_is_refused() {
    a_dropped_v3_device_does_not_come_back(true).await;
}

/// T6b: `M` tem o maior Peer ID: é `C` quem convida `M` de novo.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_v3_device_that_is_invited_again_is_refused() {
    a_dropped_v3_device_does_not_come_back(false).await;
}
