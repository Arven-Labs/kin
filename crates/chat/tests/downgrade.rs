//! P30 3e-ii-b (ADR 0032): o `Chat` derruba as conversas com devices v3 (da mestra) de uma identidade que já
//! foi aceita em regime v4, na hora em que o v4 é aceito e na reabertura (com backfill do trinco).
//!
//! Personagens: `C` é o contato; `M` é um device de X em modo mestra (v3); `P` é um device pareado de X (v4);
//! `Y` é um device v3 de outra identidade.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{
    Person, WAIT, assert_open_error_names_the_peer, connect, connect_until_ready_within, listen,
    receive_while_driving, settle, until_disconnected, wait_for,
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

/// P30 bb (ADR 0031, I1): `M` (v3, com a mestra de X) e `P` (v4 de X) **não** conversam: o v4 recusa o v3 da
/// própria identidade, que só prova quem tem a mestra. Antes (`siblings_of_the_same_identity_are_never_dropped`)
/// a convivência v3/v4 da mesma identidade valia até a migração.
///
/// Os dois papéis do handshake são fixados (só o lado de menor Peer ID convida): se `P` é o menor, é o `invite`
/// do v4 que recusa o v3 e **nenhum** lado fica pronto; se `M` é o menor, `M` convida e fica pronto do lado dele
/// (a conversa de um lado só (c) já aceita, ADR 0039), mas o `join` do **v4** recusa e `P` nunca tem conversa.
async fn a_v4_device_never_talks_with_a_v3_device(p_is_lower: bool) {
    let dir = tempfile::tempdir().unwrap();
    let p_key = DeviceKey::generate();
    let m = person_ordered(dir.path(), "m", &p_key.peer_id(), !p_is_lower);
    let p = V4::with_key(dir.path(), "p", &m.identity, p_key);
    let (mut chat_m, mut chat_p) = (m.open(), p.open());
    let addr = listen(&mut chat_m).await;
    chat_p.dial(addr).unwrap();

    let (seen_m, seen_p) = settle(&mut chat_m, &mut chat_p, Duration::from_secs(3)).await;

    let ready = |events: &[ChatEvent]| {
        events
            .iter()
            .any(|e| matches!(e, ChatEvent::ConversationReady { .. }))
    };
    assert!(!ready(&seen_p), "{seen_p:#?}");
    assert!(!chat_p.is_ready(&m.peer_id()));
    if p_is_lower {
        assert!(!ready(&seen_m), "{seen_m:#?}");
        assert!(!chat_m.is_ready(&p.key.peer_id()));
    }
}

/// `P` (v4) tem o menor Peer ID: é ele quem convida, e o `invite` recusa o KeyPackage v3 da própria identidade.
#[tokio::test(flavor = "multi_thread")]
async fn a_v4_device_that_would_invite_a_v3_device_of_its_own_identity_refuses() {
    a_v4_device_never_talks_with_a_v3_device(true).await;
}

/// `M` (v3) tem o menor Peer ID: é ele quem convida, e o `join` do v4 recusa o Welcome.
#[tokio::test(flavor = "multi_thread")]
async fn a_v4_device_invited_by_a_v3_device_of_its_own_identity_refuses_to_join() {
    a_v4_device_never_talks_with_a_v3_device(false).await;
}

/// Controle: dois devices **v4** da mesma identidade seguem conversando (a regra é só contra o v3 irmão).
#[tokio::test(flavor = "multi_thread")]
async fn two_v4_devices_of_the_same_identity_still_talk() {
    let dir = tempfile::tempdir().unwrap();
    let x = StandaloneIdentity::generate();
    let (p1, p2) = (V4::new(dir.path(), "p1", &x), V4::new(dir.path(), "p2", &x));
    let (mut chat_1, mut chat_2) = (p1.open(), p2.open());

    connect(&mut chat_1, &mut chat_2).await;

    assert!(chat_1.is_ready(&p2.key.peer_id()));
    assert!(chat_2.is_ready(&p1.key.peer_id()));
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

/// P31 (ay): a falha de gravar o trinco no backfill diz de qual peer é a conversa (site de `learn_regime`).
#[tokio::test(flavor = "multi_thread")]
async fn the_reopen_error_names_the_peer_when_the_backfill_cannot_write_the_latch() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    let p = V4::new(dir.path(), "p", &m.identity);
    legacy_conversation_with_v4(&c, &p);
    rusqlite::Connection::open(&c.db)
        .unwrap()
        .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (other TEXT);")
        .unwrap();

    let Err(error) = Chat::open(&c.identity, &c.device, config(), &c.db, None) else {
        panic!("abriu sem gravar o trinco do backfill");
    };

    assert_open_error_names_the_peer(&error, &p.key.peer_id());
}

/// P31 (ay): a falha de ler o store do trinco diz de qual peer é a conversa.
#[tokio::test(flavor = "multi_thread")]
async fn the_reopen_error_names_the_peer_when_the_regime_store_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c) = (Person::new(dir.path(), "m"), Person::new(dir.path(), "c"));
    {
        let (mut chat_c, mut chat_m) = (c.open(), m.open());
        connect(&mut chat_c, &mut chat_m).await;
    }
    rusqlite::Connection::open(&c.db)
        .unwrap()
        .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (other TEXT);")
        .unwrap();

    let Err(error) = Chat::open(&c.identity, &c.device, config(), &c.db, None) else {
        panic!("abriu com o store do trinco quebrado");
    };

    assert_open_error_names_the_peer(&error, &m.peer_id());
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

// Em T6a e T6b, `M` reabre ainda com a conversa e manda o certificado no `Hello`, onde `C` já o recusa. Em T6a
// a recusa é sempre ali (`C`, de maior Peer ID, não manda `KeyPackage`, então não há `Welcome`); só T6b chega ao
// `verify` do `crypto`, se o `KeyPackage` de `M` chegar antes do `Hello` (a regra em si está em
// `crates/crypto/tests/regime.rs`).

/// T6a: `M` tem o menor Peer ID: seria `M` quem convidaria `C` de novo.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_v3_device_that_invites_again_is_refused() {
    a_dropped_v3_device_does_not_come_back(true).await;
}

/// T6b: `M` tem o maior Peer ID: seria `C` quem convidaria `M` de novo.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_v3_device_that_is_invited_again_is_refused() {
    a_dropped_v3_device_does_not_come_back(false).await;
}

// ---- P30 (be): o peer é revalidado a cada mensagem MLS recebida ----
//
// Estado montado: a conversa v3 está de pé e a marca (ou o tombstone) é gravada **por fora, com o `Chat`
// aberto**, numa 2ª conexão ao mesmo banco. É o que uma falha depois do `mark_regime` deixa (marca gravada,
// `ready()` que varreria não rodou) e o que uma derrubada que falhou deixa (tombstone gravado, conversa viva).

/// Grava a marca v4 de `identity` no banco `db`, sem passar pelo `Chat` que o tem aberto.
fn latch_from_outside(db: &Path, identity: &IdentityId) {
    rusqlite::Connection::open(db)
        .unwrap()
        .execute(
            "INSERT OR IGNORE INTO kin_regime (identity) VALUES (?1)",
            [identity.to_base58()],
        )
        .unwrap();
}

/// `C` e `M` (v3 de X) conversam e `M` já entregou uma mensagem a `C` (a premissa: sem a marca, chega).
async fn c_and_m_talking(dir: &Path) -> (Person, Person, Chat, Chat) {
    let (m, c) = (Person::new(dir, "m"), Person::new(dir, "c"));
    let (mut chat_c, mut chat_m) = (c.open(), m.open());
    connect(&mut chat_c, &mut chat_m).await;
    chat_m.send(c.peer_id(), "antes", None).unwrap();
    let (sender, _) = receive_while_driving(&mut chat_c, &mut chat_m).await;
    assert_eq!(sender, m.identity.id());
    (m, c, chat_c, chat_m)
}

fn received(events: &[ChatEvent]) -> Vec<&ChatEvent> {
    events
        .iter()
        .filter(|e| matches!(e, ChatEvent::Received { .. }))
        .collect()
}

/// T1: a identidade de `M` entra na tabela do trinco com a conversa v3 de pé; a próxima mensagem de `M` derruba a
/// conversa (`PeerDowngraded`) e não é entregue.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_from_a_latched_v3_peer_drops_the_conversation_instead_of_delivering() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c, mut chat_c, mut chat_m) = c_and_m_talking(dir.path()).await;
    latch_from_outside(&c.db, &m.identity.id());

    chat_m.send(c.peer_id(), "depois", None).unwrap();
    let (seen_c, _) = settle(&mut chat_c, &mut chat_m, Duration::from_secs(2)).await;

    assert_eq!(
        downgraded(&seen_c),
        [&ChatEvent::PeerDowngraded {
            peer: m.peer_id(),
            identity: m.identity.id()
        }],
        "{seen_c:#?}"
    );
    assert!(received(&seen_c).is_empty(), "{seen_c:#?}");
    assert!(!chat_c.is_ready(&m.peer_id()));
}

/// T2: o tombstone do device de `M` é gravado com a conversa de pé (sem a derrubada ter rodado); a próxima
/// mensagem de `M` derruba a conversa (`PeerRevoked`) e não é entregue.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_from_a_revoked_peer_drops_the_conversation_instead_of_delivering() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c, mut chat_c, mut chat_m) = c_and_m_talking(dir.path()).await;
    // Apesar do nome, serve com o `Chat` aberto: é só a 2ª conexão que grava o tombstone.
    store_tombstone_while_closed(&c, &m, chat_m.certificate());

    chat_m.send(c.peer_id(), "depois", None).unwrap();
    let (seen_c, _) = settle(&mut chat_c, &mut chat_m, Duration::from_secs(2)).await;

    assert!(
        seen_c.contains(&ChatEvent::PeerRevoked {
            peer: m.peer_id(),
            identity: m.identity.id()
        }),
        "sem PeerRevoked: {seen_c:#?}"
    );
    assert!(received(&seen_c).is_empty(), "{seen_c:#?}");
    assert!(!chat_c.is_ready(&m.peer_id()));
}

/// T3: com a tabela do trinco ilegível, `C` não sabe se `M` é v3 de identidade travada: falha fechada, a mensagem
/// não é entregue e vira `Dropped`, mas a conversa não é apagada (não houve motivo para derrubar).
#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_refused_when_the_latch_store_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (m, c, mut chat_c, mut chat_m) = c_and_m_talking(dir.path()).await;
    rusqlite::Connection::open(&c.db)
        .unwrap()
        .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (other TEXT);")
        .unwrap();

    chat_m.send(c.peer_id(), "depois", None).unwrap();
    let (seen_c, _) = settle(&mut chat_c, &mut chat_m, Duration::from_secs(2)).await;

    assert!(received(&seen_c).is_empty(), "{seen_c:#?}");
    assert!(
        seen_c
            .iter()
            .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == m.peer_id())),
        "sem Dropped: {seen_c:#?}"
    );
    assert!(downgraded(&seen_c).is_empty(), "{seen_c:#?}");
    assert!(chat_c.is_ready(&m.peer_id()));
}

/// T4 (controle): a identidade **própria** não é derrubada pelo caminho da mensagem num device **v3** (modo
/// Master), mesmo com ela na tabela: `M1` e `M2` são dois devices v3 de X e a conversa continua. (Antes do P30 bb
/// este teste usava um v4 recebendo de um v3 da mesma identidade; esse par agora nem conversa, ver
/// `a_v4_device_never_talks_with_a_v3_device_of_its_own_identity`.)
#[tokio::test(flavor = "multi_thread")]
async fn a_message_from_a_sibling_never_drops_the_conversation_of_a_v3_device() {
    let dir = tempfile::tempdir().unwrap();
    let m1 = Person::new(dir.path(), "m1");
    let m2 = Person {
        identity: StandaloneIdentity::from_bytes(&m1.identity.to_bytes().unwrap()).unwrap(),
        device: DeviceKey::generate(),
        db: dir.path().join("m2.db"),
    };
    let (mut chat_1, mut chat_2) = (m1.open(), m2.open());
    connect(&mut chat_1, &mut chat_2).await;
    latch_from_outside(&m2.db, &m1.identity.id());

    chat_1.send(m2.peer_id(), "oi", None).unwrap();
    let (_, seen_2) = settle(&mut chat_1, &mut chat_2, Duration::from_secs(2)).await;

    assert!(downgraded(&seen_2).is_empty(), "{seen_2:#?}");
    assert!(chat_2.is_ready(&m1.peer_id()));
}
