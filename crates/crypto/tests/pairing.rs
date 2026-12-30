//! Device pendente de pareamento (P30 fatia 2c-ii, ADR 0016): o device novo guarda a chave MLS e o
//! pedido, recebe o certificado v4 do primário e depois reabre sem `IdentityProvider`.

use std::path::Path;

use kin_crypto::{Conversation, CryptoDevice, Error, Expected, PendingDevice};
use kin_identity::{
    AuthorityIdentity, AuthorityKey, DeviceKey, IdentityProvider, PairRequest, StandaloneIdentity,
};

fn primary_of(master: &StandaloneIdentity) -> AuthorityIdentity {
    let key = AuthorityKey::generate();
    let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
    AuthorityIdentity::new(key, cert).unwrap()
}

/// O primário responde ao pedido com o código confirmado, como a pessoa faria.
fn answer(primary: &AuthorityIdentity, request: &PairRequest) -> kin_identity::DeviceCertificate {
    let sas = request.sas_code(&primary.id());
    primary.answer_pair_request(request, &sas, 2_000).unwrap()
}

/// O caminho feliz inteiro: pede, o primário responde, instala.
fn pair(db: &Path, key: &DeviceKey, primary: &AuthorityIdentity) -> CryptoDevice {
    let pending = PendingDevice::open(db, None).unwrap();
    let request = pending.request(key).unwrap();
    let cert = answer(primary, &request);
    pending
        .install_certificate(key, &cert, &primary.id())
        .unwrap()
}

/// Um device normal (com a mestra), para conversar com o pareado.
fn normal_device(master: &StandaloneIdentity) -> CryptoDevice {
    let key = DeviceKey::generate();
    CryptoDevice::new(master, &key.public_key(), &key.nostr_public_key(), 1).unwrap()
}

fn db_in(dir: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
    dir.path().join(name)
}

// ---- o pedido ----

#[test]
fn a_pending_device_asks_with_its_own_keys() {
    let dir = tempfile::tempdir().unwrap();
    let key = DeviceKey::generate();
    let pending = PendingDevice::open(&db_in(&dir, "new.db"), None).unwrap();

    let request = pending.request(&key).unwrap();

    request.verify().unwrap();
    assert_eq!(request.network_key, key.public_key());
    assert_eq!(request.nostr_key, key.nostr_public_key());
}

/// O código que a pessoa comparou é calculado sobre este pedido: reabrir não pode trocá-lo.
#[test]
fn reopening_a_pending_device_gives_the_same_request() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();

    let first = PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();
    let again_same_session = PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();

    assert_eq!(first, again_same_session);
}

// ---- o fluxo completo ----

#[test]
fn a_paired_device_belongs_to_the_master() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let key = DeviceKey::generate();

    let paired = pair(&db_in(&dir, "new.db"), &key, &primary);

    paired.certificate().verify().unwrap();
    assert_eq!(paired.identity(), &master.id());
    assert!(
        paired.certificate().to_bytes().starts_with(b"KDC\x04"),
        "esperava v4"
    );
    assert_eq!(paired.certificate().network_key, key.public_key());
}

/// P30 bb (ADR 0031, I1): o device pareado (v4) **não** conversa com um device normal (v3, com a mestra) da
/// mesma identidade. Antes essa convivência era permitida até a migração; um v3 "irmão" só prova que alguém
/// tem a mestra, que é o que o v4 existe para não depender. Aqui, o v3 convida e o `join` do v4 recusa.
#[test]
fn a_paired_device_refuses_a_conversation_from_a_v3_device_of_its_own_identity() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let paired = pair(&db_in(&dir, "new.db"), &DeviceKey::generate(), &primary);

    let normal = normal_device(&master);
    let mut from_normal = Conversation::create(&normal).unwrap();
    let invite = from_normal
        .invite(&paired.key_package().unwrap(), &Expected::default())
        .unwrap();

    assert!(matches!(
        Conversation::join(&paired, &invite.welcome, &Expected::default()),
        Err(Error::Downgrade)
    ));
}

/// O inverso: o pareado (v4) convida o device normal (v3) da mesma identidade e o `invite` recusa, sem membro novo.
#[test]
fn a_paired_device_refuses_to_invite_a_v3_device_of_its_own_identity() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let paired = pair(&db_in(&dir, "new.db"), &DeviceKey::generate(), &primary);

    let normal = normal_device(&master);
    let mut from_paired = Conversation::create(&paired).unwrap();
    let epoch = from_paired.epoch();

    assert!(matches!(
        from_paired.invite(&normal.key_package().unwrap(), &Expected::default()),
        Err(Error::Downgrade)
    ));
    assert_eq!(from_paired.epoch(), epoch);
}

#[test]
fn installing_works_after_reopening_the_pending_device() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();

    let request = PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();
    // o device reiniciou; o primário respondeu ao pedido que a pessoa comparou
    let cert = answer(&primary, &request);
    let pending = PendingDevice::open(&db, None).unwrap();
    assert_eq!(pending.request(&key).unwrap(), request);

    let device = pending
        .install_certificate(&key, &cert, &primary.id())
        .unwrap();
    assert_eq!(device.identity(), &master.id());
}

// ---- certificado errado: recusa e o banco segue pendente ----

/// Os três tipos de certificado que não podem ser instalados, cada um com o que o atacante faria.
fn wrong_certificates(
    request: &PairRequest,
    primary: &AuthorityIdentity,
) -> Vec<(&'static str, kin_identity::DeviceCertificate)> {
    let intruder = StandaloneIdentity::generate();
    let other_keys = DeviceKey::generate();
    let other_request = {
        let dir = tempfile::tempdir().unwrap();
        PendingDevice::open(&db_in(&dir, "other.db"), None)
            .unwrap()
            .request(&other_keys)
            .unwrap()
    };
    let mut broken = answer(primary, request);
    broken.signature[0] ^= 1;
    vec![
        (
            "identidade do intruso, com as chaves certas",
            intruder
                .authorize_device(
                    &request.signing_key,
                    &request.network_key,
                    &request.nostr_key,
                    2_000,
                )
                .unwrap(),
        ),
        (
            "certificado de outro pedido",
            answer(primary, &other_request),
        ),
        ("assinatura quebrada", broken),
    ]
}

#[test]
fn a_wrong_certificate_is_refused_and_the_database_stays_pending() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let request = PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();

    for (what, cert) in wrong_certificates(&request, &primary) {
        let pending = PendingDevice::open(&db, None).unwrap();
        let result = pending.install_certificate(&key, &cert, &primary.id());
        assert!(result.is_err(), "instalou: {what}");
    }

    // continua pendente, com o mesmo pedido, e o certificado certo ainda vale
    let pending = PendingDevice::open(&db, None).unwrap();
    assert_eq!(pending.request(&key).unwrap(), request);
    let device = pending
        .install_certificate(&key, &answer(&primary, &request), &primary.id())
        .unwrap();
    assert_eq!(device.identity(), &master.id());
}

/// P30 3e-i (auditoria I1): a própria mestra, a identidade esperada, emite um v3 com as chaves do pedido.
/// Instalar o v3 consumiria o pedido e deixaria o banco preso (`open_paired` o recusa e `request` dá
/// `AlreadyPaired`): a instalação o recusa, com o banco ainda pendente e o v4 ainda valendo.
#[test]
fn a_certificate_issued_by_the_master_is_refused_on_install_and_the_database_stays_pending() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let request = PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();
    let v3 = master
        .authorize_device(
            &request.signing_key,
            &request.network_key,
            &request.nostr_key,
            2_000,
        )
        .unwrap();

    let result =
        PendingDevice::open(&db, None)
            .unwrap()
            .install_certificate(&key, &v3, &master.id());

    assert!(matches!(result, Err(Error::NotAuthorityIssued)));
    let pending = PendingDevice::open(&db, None).unwrap();
    assert_eq!(pending.request(&key).unwrap(), request);
    let device = pending
        .install_certificate(&key, &answer(&primary, &request), &master.id())
        .unwrap();
    assert_eq!(device.identity(), &master.id());
}

#[test]
fn a_certificate_of_another_expected_identity_is_refused() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let key = DeviceKey::generate();
    let pending = PendingDevice::open(&db_in(&dir, "new.db"), None).unwrap();
    let request = pending.request(&key).unwrap();
    let cert = answer(&primary, &request);

    // o certificado é bom, mas a pessoa esperava outra identidade
    let expected = StandaloneIdentity::generate().id();
    assert!(pending.install_certificate(&key, &cert, &expected).is_err());
}

/// Auditoria 2c-ii, I2: o pedido guardado é de uma `device.key`; se a que está em uso agora é outra
/// (regenerada ou restaurada), instalar deixaria o banco pareado com chaves que o device não tem.
#[test]
fn installing_with_another_device_key_is_refused_and_the_database_stays_pending() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let pending = PendingDevice::open(&db, None).unwrap();
    let request = pending.request(&key).unwrap();
    let cert = answer(&primary, &request);

    let other = DeviceKey::generate();
    assert!(matches!(
        pending.install_certificate(&other, &cert, &primary.id()),
        Err(Error::DeviceMismatch)
    ));

    // segue pendente, e com a chave certa ainda instala
    let pending = PendingDevice::open(&db, None).unwrap();
    assert_eq!(pending.request(&key).unwrap(), request);
    pending
        .install_certificate(&key, &cert, &primary.id())
        .unwrap();
}

// ---- descartar o pedido (auditoria 2c-ii, S4) ----

/// A pessoa viu um código diferente no primário e desistiu: o pedido some e o próximo é outro (outro
/// nonce, outro código). O certificado cobre as **chaves**, não o nonce: um certificado do pedido
/// antigo, emitido pelo primário de verdade para as chaves deste device, continua sendo válido; o de um
/// pedido com as chaves de um intruso nunca casa (testado em `wrong_certificates`).
#[test]
fn a_discarded_request_is_replaced_by_a_new_one_with_another_code() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let pending = PendingDevice::open(&db, None).unwrap();
    let old = pending.request(&key).unwrap();

    pending.discard_request().unwrap();
    let new = pending.request(&key).unwrap();

    new.verify().unwrap();
    assert_ne!(new.nonce, old.nonce);
    assert_ne!(new.sas_code(&primary.id()), old.sas_code(&primary.id()));
    assert_eq!(new.signing_key, old.signing_key, "a chave MLS é a mesma");
    // e o banco guarda o novo, não o antigo
    assert_eq!(
        PendingDevice::open(&db, None)
            .unwrap()
            .request(&key)
            .unwrap(),
        new
    );
}

#[test]
fn discarding_without_a_request_is_harmless() {
    let dir = tempfile::tempdir().unwrap();
    let pending = PendingDevice::open(&db_in(&dir, "new.db"), None).unwrap();
    pending.discard_request().unwrap();
    pending.request(&DeviceKey::generate()).unwrap();
}

#[test]
fn installing_without_a_request_is_an_error() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    // um certificado qualquer, de outro pedido
    let someone = PendingDevice::open(&db_in(&dir, "someone.db"), None).unwrap();
    let cert = answer(&primary, &someone.request(&DeviceKey::generate()).unwrap());

    let empty = PendingDevice::open(&db_in(&dir, "empty.db"), None).unwrap();
    assert!(matches!(
        empty.install_certificate(&DeviceKey::generate(), &cert, &primary.id()),
        Err(Error::NotPending)
    ));
}

// ---- depois de instalar ----

#[test]
fn a_paired_device_reopens_without_an_identity_provider_and_keeps_its_conversations() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    // Um device normal de OUTRA identidade: o pareado não conversa com um v3 da própria (P30 bb).
    let normal = normal_device(&StandaloneIdentity::generate());

    let (cert, id) = {
        let paired = pair(&db, &key, &primary);
        let mut from_normal = Conversation::create(&normal).unwrap();
        let invite = from_normal
            .invite(&paired.key_package().unwrap(), &Expected::default())
            .unwrap();
        let on_paired = Conversation::join(&paired, &invite.welcome, &Expected::default()).unwrap();
        paired.remember("normal", &on_paired.id()).unwrap();
        (paired.certificate().clone(), on_paired.id())
    };

    let reopened = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    )
    .unwrap();
    assert_eq!(reopened.certificate(), &cert);
    assert_eq!(reopened.identity(), &master.id());
    assert!(Conversation::load(&reopened, &id).unwrap().is_some());
}

#[test]
fn a_paired_database_is_no_longer_pending() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let _ = pair(&db, &DeviceKey::generate(), &primary);

    assert!(matches!(
        PendingDevice::open(&db, None),
        Err(Error::AlreadyPaired)
    ));
}

// ---- open_paired recusa o que não é um device pareado ----

#[test]
fn open_paired_refuses_a_pending_or_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    let who = StandaloneIdentity::generate().id();

    let pending_db = db_in(&dir, "pending.db");
    PendingDevice::open(&pending_db, None)
        .unwrap()
        .request(&key)
        .unwrap();
    assert!(matches!(
        CryptoDevice::open_paired(&who, &net, &nostr, &pending_db, None),
        Err(Error::NotPaired)
    ));

    assert!(matches!(
        CryptoDevice::open_paired(&who, &net, &nostr, &db_in(&dir, "empty.db"), None),
        Err(Error::NotPaired)
    ));
}

#[test]
fn open_paired_refuses_other_network_or_nostr_keys() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let _ = pair(&db, &key, &primary);
    let other = DeviceKey::generate();
    let me = primary.id();

    assert!(matches!(
        CryptoDevice::open_paired(&me, &other.public_key(), &key.nostr_public_key(), &db, None),
        Err(Error::DeviceMismatch)
    ));
    assert!(matches!(
        CryptoDevice::open_paired(&me, &key.public_key(), &other.nostr_public_key(), &db, None),
        Err(Error::DeviceMismatch)
    ));
}

/// Auditoria 2c-ii, I1: um certificado **válido** de outra identidade, para as mesmas três chaves,
/// colocado no banco. `authorize_device` não exige prova de posse, então qualquer um o emite. Sem fixar a
/// identidade esperada (guardada fora do banco), a reabertura o aceitaria.
#[test]
fn open_paired_refuses_a_certificate_of_another_identity_for_the_same_keys() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    let paired = pair(&db, &key, &primary);
    let mls = paired.certificate().signing_key.clone();
    drop(paired);

    let intruder = StandaloneIdentity::generate();
    let forged = intruder
        .authorize_device(&mls, &key.public_key(), &key.nostr_public_key(), 2_000)
        .unwrap();
    forged.verify().unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE kin_meta SET value = ?1 WHERE key = 'device_certificate'",
        [forged.to_bytes()],
    )
    .unwrap();
    drop(conn);

    let result = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );
    assert!(matches!(result, Err(Error::IdentityMismatch)));
}

/// P31(b): o certificado do banco é verificado a cada abertura, e a chave MLS dele é a do signer.
#[test]
fn open_paired_refuses_a_tampered_or_swapped_certificate_in_the_database() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());

    let tamper = |name: &str, new_cert: &dyn Fn(&kin_identity::DeviceCertificate) -> Vec<u8>| {
        let db = db_in(&dir, name);
        let paired = pair(&db, &key, &primary);
        let replacement = new_cert(paired.certificate());
        drop(paired);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE kin_meta SET value = ?1 WHERE key = 'device_certificate'",
            [replacement],
        )
        .unwrap();
        drop(conn);
        db
    };

    // assinatura quebrada
    let broken = tamper("broken.db", &|cert| {
        let mut cert = cert.clone();
        cert.signature[0] ^= 1;
        cert.to_bytes()
    });
    assert!(CryptoDevice::open_paired(&master.id(), &net, &nostr, &broken, None).is_err());

    // certificado válido, das mesmas chaves de rede e Nostr, mas de outra chave MLS
    let other_mls = DeviceKey::generate();
    let swapped = tamper("swapped.db", &|_| {
        primary
            .authorize_device(&other_mls.public_key(), &net, &nostr, 2_000)
            .unwrap()
            .to_bytes()
    });
    assert!(CryptoDevice::open_paired(&master.id(), &net, &nostr, &swapped, None).is_err());
}

/// O pedido só existe enquanto o certificado não chegou: pareado, o banco não o guarda mais.
#[test]
fn pairing_removes_the_pending_request_from_the_database() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();

    let before = {
        let _ = PendingDevice::open(&db, None)
            .unwrap()
            .request(&key)
            .unwrap();
        stored_keys(&db)
    };
    let _ = pair(&db, &key, &primary);
    let after = stored_keys(&db);

    assert!(before.contains(&"pair_request".to_string()));
    assert!(!after.contains(&"pair_request".to_string()), "{after:?}");
    assert!(after.contains(&"device_certificate".to_string()));
}

fn stored_keys(db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn.prepare("SELECT key FROM kin_meta").unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn delete_meta(db: &Path, key: &str) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let changed = conn
        .execute("DELETE FROM kin_meta WHERE key = ?1", [key])
        .unwrap();
    assert_eq!(changed, 1, "a chave {key} estava no banco");
}

fn meta_value(db: &Path, key: &str) -> Option<Vec<u8>> {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn
        .prepare("SELECT value FROM kin_meta WHERE key = ?1")
        .unwrap();
    let mut rows = stmt.query([key]).unwrap();
    rows.next()
        .unwrap()
        .map(|row| row.get::<_, Vec<u8>>(0).unwrap())
}

fn stored_signer_blob(db: &Path) -> Vec<u8> {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.query_row(
        "SELECT signature_key FROM openmls_signature_keys",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn replace_stored_signer_blob(db: &Path, blob: &[u8]) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let changed = conn
        .execute(
            "UPDATE openmls_signature_keys SET signature_key = ?1",
            [blob],
        )
        .unwrap();
    assert_eq!(changed, 1, "a chave de assinatura estava no banco");
}

/// P31 (bc): troca um byte da chave privada que o openmls guarda, deixando a pública (e o
/// certificado) como estavam; o par privada/pública deixa de conferir.
fn corrupt_stored_signer_private(db: &Path) {
    let blob = stored_signer_blob(db);
    let mut stored: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let private = stored["private"].as_array_mut().unwrap();
    let first = private[0].as_u64().unwrap() as u8;
    private[0] = serde_json::json!(first ^ 1);
    replace_stored_signer_blob(db, &serde_json::to_vec(&stored).unwrap());
}

/// P31 (bc): encurta a chave privada guardada (31 bytes): `SignatureKeyPair::sign` falha antes de
/// assinar.
fn truncate_stored_signer_private(db: &Path) {
    let blob = stored_signer_blob(db);
    let mut stored: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    let private = stored["private"].as_array_mut().unwrap();
    private.pop().expect("a privada tinha 32 bytes");
    replace_stored_signer_blob(db, &serde_json::to_vec(&stored).unwrap());
}

/// P31 (bc): troca o campo `public` do par guardado por bytes que não são uma chave Ed25519 válida,
/// mantendo a privada.
fn replace_stored_signer_public(db: &Path, public: Vec<u8>) {
    let blob = stored_signer_blob(db);
    let mut stored: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    stored["public"] = serde_json::json!(public);
    replace_stored_signer_blob(db, &serde_json::to_vec(&stored).unwrap());
}

// ---- P31 (bc): par privada/pública do signer ----

#[test]
fn opening_a_master_device_refuses_a_signer_whose_private_key_does_not_match_the_public_one() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    corrupt_stored_signer_private(&db);
    let signer_before = stored_signer_blob(&db);
    let meta_signer_before = meta_value(&db, "signer_public");
    let cert_before = meta_value(&db, "device_certificate");

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
    assert_eq!(
        stored_signer_blob(&db),
        signer_before,
        "a recusa não apaga nada"
    );
    assert_eq!(meta_value(&db, "signer_public"), meta_signer_before);
    assert_eq!(meta_value(&db, "device_certificate"), cert_before);
}

#[test]
fn open_paired_refuses_a_signer_whose_private_key_does_not_match_the_public_one() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    drop(pair(&db, &key, &primary));
    corrupt_stored_signer_private(&db);
    let signer_before = stored_signer_blob(&db);
    let meta_signer_before = meta_value(&db, "signer_public");
    let cert_before = meta_value(&db, "device_certificate");

    let result = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
    assert_eq!(
        stored_signer_blob(&db),
        signer_before,
        "a recusa não apaga nada"
    );
    assert_eq!(meta_value(&db, "signer_public"), meta_signer_before);
    assert_eq!(meta_value(&db, "device_certificate"), cert_before);
}

#[test]
fn a_pending_device_refuses_a_signer_whose_private_key_does_not_match_the_public_one() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    drop(PendingDevice::open(&db, None).unwrap());
    corrupt_stored_signer_private(&db);
    let signer_before = stored_signer_blob(&db);
    let meta_signer_before = meta_value(&db, "signer_public");

    let result = PendingDevice::open(&db, None);

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
    assert_eq!(
        stored_signer_blob(&db),
        signer_before,
        "a recusa não apaga nada"
    );
    assert_eq!(meta_value(&db, "signer_public"), meta_signer_before);
}

#[test]
fn opening_a_device_refuses_a_signer_with_a_truncated_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    truncate_stored_signer_private(&db);
    let signer_before = stored_signer_blob(&db);
    let meta_signer_before = meta_value(&db, "signer_public");
    let cert_before = meta_value(&db, "device_certificate");

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
    assert_eq!(
        stored_signer_blob(&db),
        signer_before,
        "a recusa não apaga nada"
    );
    assert_eq!(meta_value(&db, "signer_public"), meta_signer_before);
    assert_eq!(meta_value(&db, "device_certificate"), cert_before);
}

/// P31 (bc): trocar o par guardado por outro par coerente (privada e pública juntas) deixando o
/// `signer_public` de `kin_meta` como estava: o `SignatureKeyPair::read` usa a pública do meta só
/// como id e devolveria o par novo; a leitura confere o campo `public` do JSON contra o meta.
#[test]
fn a_pending_device_refuses_a_signer_replaced_by_another_coherent_pair() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let other = db_in(&dir, "other.db");
    drop(PendingDevice::open(&db, None).unwrap());
    drop(PendingDevice::open(&other, None).unwrap());
    replace_stored_signer_blob(&db, &stored_signer_blob(&other));
    let signer_before = stored_signer_blob(&db);
    let meta_signer_before = meta_value(&db, "signer_public");

    let result = PendingDevice::open(&db, None);

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
    assert_eq!(stored_signer_blob(&db), signer_before);
    assert_eq!(meta_value(&db, "signer_public"), meta_signer_before);
}

#[test]
fn opening_a_master_device_refuses_a_signer_with_a_malformed_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    replace_stored_signer_public(&db, vec![0u8; 31]);

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
}

#[test]
fn open_paired_refuses_a_signer_with_a_malformed_public_key() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    drop(pair(&db, &key, &primary));
    replace_stored_signer_public(&db, vec![0u8; 31]);

    let result = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );

    assert!(matches!(result, Err(Error::SignerKeyMismatch)));
}

/// P31 (bc): o par trocado no banco não pode esconder o erro de identidade que vem antes na ordem de
/// `open_paired` (o certificado é conferido e comparado à identidade esperada antes do signer).
#[test]
fn open_paired_reports_identity_mismatch_before_a_swapped_signer_pair() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let other = db_in(&dir, "other.db");
    let key = DeviceKey::generate();
    drop(pair(&db, &key, &primary));
    drop(PendingDevice::open(&other, None).unwrap());
    replace_stored_signer_blob(&db, &stored_signer_blob(&other));
    let expected_other = StandaloneIdentity::generate().id();

    let result = CryptoDevice::open_paired(
        &expected_other,
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );

    assert!(matches!(result, Err(Error::IdentityMismatch)));
}

/// P31 (bc): o par trocado no banco não pode esconder `DeviceMismatch` em `build` (identidade e chaves de
/// rede são conferidas antes do certificado e do signer).
#[test]
fn opening_a_master_device_reports_device_mismatch_before_a_swapped_signer_pair() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let other = db_in(&dir, "other.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let wrong = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    drop(CryptoDevice::open(&ana, &net, &nostr, &other, 1, None).unwrap());
    replace_stored_signer_blob(&db, &stored_signer_blob(&other));

    let result = CryptoDevice::open(
        &ana,
        &wrong.public_key(),
        &wrong.nostr_public_key(),
        &db,
        2,
        None,
    );

    assert!(matches!(result, Err(Error::DeviceMismatch)));
}

#[test]
fn signer_key_mismatch_carries_the_defined_message() {
    assert_eq!(
        Error::SignerKeyMismatch.to_string(),
        "a chave de assinatura guardada no banco não corresponde à chave pública dela; restaure o backup ou use um --data-dir novo"
    );
}

// ---- P31 (l): estados parciais de signer/certificado ----

#[test]
fn opening_a_master_device_refuses_a_signer_without_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    let signer_before = meta_value(&db, "signer_public").expect("signer_public gravado");
    assert!(meta_value(&db, "device_certificate").is_some(), "premissa");
    delete_meta(&db, "device_certificate");

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);

    assert!(matches!(result, Err(Error::IncompleteDeviceState)));
    assert_eq!(meta_value(&db, "signer_public"), Some(signer_before));
    assert_eq!(meta_value(&db, "device_certificate"), None);
}

#[test]
fn opening_a_master_device_refuses_a_certificate_without_signer() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    let cert_before = meta_value(&db, "device_certificate").expect("device_certificate gravado");
    delete_meta(&db, "signer_public");

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);

    assert!(matches!(result, Err(Error::IncompleteDeviceState)));
    assert_eq!(meta_value(&db, "device_certificate"), Some(cert_before));
    assert_eq!(meta_value(&db, "signer_public"), None);
}

#[test]
fn a_pending_device_refuses_a_certificate_without_signer() {
    let primary = primary_of(&StandaloneIdentity::generate());
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    drop(pair(&db, &DeviceKey::generate(), &primary));
    let cert_before = meta_value(&db, "device_certificate").expect("device_certificate gravado");
    delete_meta(&db, "signer_public");

    let result = PendingDevice::open(&db, None);

    assert!(matches!(result, Err(Error::IncompleteDeviceState)));
    assert_eq!(meta_value(&db, "signer_public"), None);
    assert_eq!(meta_value(&db, "device_certificate"), Some(cert_before));
}

#[test]
fn open_paired_refuses_a_certificate_without_signer() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    drop(pair(&db, &key, &primary));
    let cert_before = meta_value(&db, "device_certificate").expect("device_certificate gravado");
    delete_meta(&db, "signer_public");

    let result = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );

    assert!(matches!(result, Err(Error::IncompleteDeviceState)));
    assert_eq!(meta_value(&db, "signer_public"), None);
    assert_eq!(meta_value(&db, "device_certificate"), Some(cert_before));
}

#[test]
fn incomplete_device_state_carries_the_defined_message() {
    assert_eq!(
        Error::IncompleteDeviceState.to_string(),
        "estado do device incompleto no banco: a chave de assinatura e o certificado têm de existir juntos; restaure o backup ou use um --data-dir novo"
    );
}

/// O banco é só um arquivo: um pedido guardado de outra `device.key` não pode ser devolvido como se
/// fosse deste device.
#[test]
fn a_stored_request_of_another_device_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();

    let other = DeviceKey::generate();
    let pending = PendingDevice::open(&db, None).unwrap();
    assert!(matches!(
        pending.request(&other),
        Err(Error::DeviceMismatch)
    ));
}

// ---- trinco v4: um pareado nunca abre com certificado da mestra (P30 3e-i) ----

/// Um banco criado pela mestra (certificado v3) tem a identidade certa e as chaves certas: antes do
/// trinco, `open_paired` o abria e o device ficava com a mestra fora do regime novo.
#[test]
fn open_paired_refuses_a_certificate_issued_by_the_master() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v3.db");
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    drop(CryptoDevice::open(&master, &net, &nostr, &db, 1, None).unwrap());

    let result = CryptoDevice::open_paired(&master.id(), &net, &nostr, &db, None);

    assert!(matches!(result, Err(Error::NotAuthorityIssued)));
}

/// Controle: o mesmo `open_paired` abre um banco pareado por autoridade (v4).
#[test]
fn open_paired_still_opens_a_certificate_issued_by_an_authority() {
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v4.db");
    let key = DeviceKey::generate();
    drop(pair(&db, &key, &primary));

    let result = CryptoDevice::open_paired(
        &master.id(),
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        None,
    );

    assert!(result.is_ok());
}

/// A identidade errada continua sendo o primeiro erro, mesmo num banco v3 (a ordem das checagens não
/// esconde `IdentityMismatch` atrás do trinco).
#[test]
fn a_v3_database_of_another_identity_still_reports_identity_mismatch() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v3.db");
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    drop(CryptoDevice::open(&master, &net, &nostr, &db, 1, None).unwrap());
    let other = StandaloneIdentity::generate().id();

    let result = CryptoDevice::open_paired(&other, &net, &nostr, &db, None);

    assert!(matches!(result, Err(Error::IdentityMismatch)));
}

/// P31 (ba): num banco v3 (certificado da mestra), o trinco v4 é dito antes de as chaves de rede e
/// Nostr serem conferidas; as chaves de outro device não escondem `NotAuthorityIssued` atrás de
/// `DeviceMismatch`.
#[test]
fn a_v3_database_reports_not_authority_issued_before_device_mismatch() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v3.db");
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    drop(CryptoDevice::open(&master, &net, &nostr, &db, 1, None).unwrap());
    let other = DeviceKey::generate();

    let result = CryptoDevice::open_paired(
        &master.id(),
        &other.public_key(),
        &other.nostr_public_key(),
        &db,
        None,
    );

    assert!(matches!(result, Err(Error::NotAuthorityIssued)));
}

/// P31 (ba): o certificado guardado num banco v3 não cobre o signer copiado de outro banco (o que
/// também deixa `signer_public` divergente do par): o trinco v4 é dito antes de `InvalidCredential`
/// e de `SignerKeyMismatch`.
#[test]
fn a_v3_database_reports_not_authority_issued_before_invalid_credential() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v3.db");
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    drop(CryptoDevice::open(&master, &net, &nostr, &db, 1, None).unwrap());

    let other_db = db_in(&dir, "other.db");
    PendingDevice::open(&other_db, None)
        .unwrap()
        .request(&DeviceKey::generate())
        .unwrap();
    replace_stored_signer_blob(&db, &stored_signer_blob(&other_db));

    let result = CryptoDevice::open_paired(&master.id(), &net, &nostr, &db, None);

    assert!(matches!(result, Err(Error::NotAuthorityIssued)));
}

/// P31 (ba): um certificado v3 adulterado não chega ao trinco: o `verify` da abertura o recusa com
/// `InvalidCertificate`, não `NotAuthorityIssued`.
#[test]
fn a_tampered_v3_certificate_fails_verify_before_not_authority_issued() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "v3.db");
    let key = DeviceKey::generate();
    let (net, nostr) = (key.public_key(), key.nostr_public_key());
    let stored = CryptoDevice::open(&master, &net, &nostr, &db, 1, None)
        .unwrap()
        .certificate()
        .clone();
    let mut broken = stored.clone();
    broken.signature[0] ^= 1;
    let forged = broken.to_bytes();
    kin_identity::DeviceCertificate::from_bytes(&forged)
        .expect("os bytes adulterados ainda decodificam: a recusa vem do verify, não do parser");
    assert!(
        matches!(
            broken.verify(),
            Err(kin_identity::Error::InvalidCertificate)
        ),
        "o certificado v3 adulterado não passa no verify"
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    let changed = conn
        .execute(
            "UPDATE kin_meta SET value = ?1 WHERE key = 'device_certificate'",
            [forged],
        )
        .unwrap();
    assert_eq!(changed, 1, "o certificado estava no banco");
    drop(conn);

    let result = CryptoDevice::open_paired(&master.id(), &net, &nostr, &db, None);

    assert!(matches!(
        result,
        Err(Error::Identity(kin_identity::Error::InvalidCertificate))
    ));
}

// ---- um banco pendente não vira mestra ou primário por engano ----

#[test]
fn a_pending_database_cannot_be_opened_as_a_master_device() {
    let master = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = db_in(&dir, "new.db");
    let key = DeviceKey::generate();
    PendingDevice::open(&db, None)
        .unwrap()
        .request(&key)
        .unwrap();

    let result = CryptoDevice::open(
        &master,
        &key.public_key(),
        &key.nostr_public_key(),
        &db,
        1,
        None,
    );

    assert!(matches!(result, Err(Error::PairingInProgress)));
}
