use kin_crypto::{Conversation, CryptoDevice, Decrypted, Error, Expected};
use kin_identity::{
    AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceKey, IdentityProvider, Issuer,
    NostrPublicKey, PublicKey, StandaloneIdentity,
};

fn text(d: Decrypted) -> Vec<u8> {
    match d {
        Decrypted::Message { plaintext, .. } => plaintext,
        other => panic!("esperava mensagem, veio {other:?}"),
    }
}

#[test]
fn conversation_survives_a_restart_on_both_sides() {
    let (net_ana, net_bia) = (key(), key());
    let (nostr_ana, nostr_bia) = (nostr(), nostr());
    let dir = tempfile::tempdir().unwrap();
    let (db_ana, db_bia) = (dir.path().join("ana.db"), dir.path().join("bia.db"));
    let (ana, bia) = (
        StandaloneIdentity::generate(),
        StandaloneIdentity::generate(),
    );

    let (id, in_flight) = {
        let (dev_ana, dev_bia) = (
            CryptoDevice::open(&ana, &net_ana, &nostr_ana, &db_ana, 1, None).unwrap(),
            CryptoDevice::open(&bia, &net_bia, &nostr_bia, &db_bia, 1, None).unwrap(),
        );
        let mut c_ana = Conversation::create(&dev_ana).unwrap();
        let invite = c_ana
            .invite(&dev_bia.key_package().unwrap(), &Expected::default())
            .unwrap();
        let mut c_bia =
            Conversation::join(&dev_bia, &invite.welcome, &Expected::default()).unwrap();
        dev_ana.remember("bia", &c_ana.id()).unwrap();
        dev_bia.remember("ana", &c_bia.id()).unwrap();

        let first = c_ana.encrypt(b"antes").unwrap();
        assert_eq!(text(c_bia.decrypt(&first).unwrap()), b"antes");
        // Cifrada antes do restart, entregue só depois.
        (c_ana.id(), c_ana.encrypt(b"em voo").unwrap())
    };

    let dev_ana = CryptoDevice::open(&ana, &net_ana, &nostr_ana, &db_ana, 2, None).unwrap();
    let dev_bia = CryptoDevice::open(&bia, &net_bia, &nostr_bia, &db_bia, 2, None).unwrap();
    assert_eq!(
        dev_ana.remembered().unwrap(),
        vec![("bia".into(), id.clone())]
    );
    let mut c_ana = Conversation::load(&dev_ana, &id)
        .unwrap()
        .expect("conversa da ana");
    let mut c_bia = Conversation::load(&dev_bia, &id)
        .unwrap()
        .expect("conversa da bia");
    assert_eq!(c_ana.peers().unwrap(), vec![bia.id()]);

    assert_eq!(text(c_bia.decrypt(&in_flight).unwrap()), b"em voo");
    let back = c_bia.encrypt(b"depois").unwrap();
    assert_eq!(text(c_ana.decrypt(&back).unwrap()), b"depois");
    // Estado persistido também lembra o que já foi consumido.
    assert!(matches!(c_bia.decrypt(&in_flight), Err(Error::Duplicate)));
}

#[test]
fn reopening_keeps_the_device_key_and_rejects_another_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let net = key();
    let nostr = nostr();
    let first = CryptoDevice::open(&ana, &net, &nostr, &path, 1, None).unwrap();
    // O KeyPackage carrega a chave do device: recarregar não pode trocá-la.
    let kp_before = Conversation::create(&first).unwrap().id();
    drop(first);
    let second = CryptoDevice::open(&ana, &net, &nostr, &path, 99, None).unwrap();
    assert!(Conversation::load(&second, &kp_before).unwrap().is_some());

    let other = StandaloneIdentity::generate();
    assert!(matches!(
        CryptoDevice::open(&other, &net, &nostr, &path, 1, None),
        Err(Error::IdentityMismatch)
    ));
    // P15: o certificado salvo cobre a chave de rede antiga; outra chave de rede não serve.
    assert!(matches!(
        CryptoDevice::open(&ana, &key(), &nostr, &path, 1, None),
        Err(Error::DeviceMismatch)
    ));
    assert!(
        Conversation::load(&second, b"nao existe")
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_nostr_key_is_certified_and_reopening_with_another_one_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let device = DeviceKey::generate();
    let (net, nostr) = (device.public_key(), device.nostr_public_key());

    let first = CryptoDevice::open(&ana, &net, &nostr, &path, 1, None).unwrap();
    assert_eq!(first.certificate().nostr_key, nostr);
    first.certificate().verify().unwrap();
    drop(first);

    // Mesma chave: reabre, e o certificado salvo continua cobrindo a chave Nostr.
    let again = CryptoDevice::open(&ana, &net, &nostr, &path, 99, None).unwrap();
    assert_eq!(again.certificate().nostr_key, nostr);
    drop(again);

    // ADR 0004: outra chave Nostr não é a que o certificado salvo cobre.
    let other = DeviceKey::generate().nostr_public_key();
    assert!(matches!(
        CryptoDevice::open(&ana, &net, &other, &path, 1, None),
        Err(Error::DeviceMismatch)
    ));
}

fn nostr() -> NostrPublicKey {
    DeviceKey::generate().nostr_public_key()
}

fn key() -> PublicKey {
    DeviceKey::generate().public_key()
}

/// P36 (ADR 0043): a identidade da instância de estado sobrevive ao restart (mesmo banco, mesmo id), é
/// estável entre chamadas e não é um valor fixo.
#[test]
fn the_state_id_is_stable_and_survives_a_restart() {
    let (net, nostr) = (key(), nostr());
    let identity = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.db");

    let first = {
        let device = CryptoDevice::open(&identity, &net, &nostr, &db, 1, None).unwrap();
        let id = device.state_id().unwrap();
        assert_eq!(device.state_id().unwrap(), id, "estável entre chamadas");
        id
    };
    assert_ne!(first, [0; 16], "o id é aleatório, não um valor fixo");
    let device = CryptoDevice::open(&identity, &net, &nostr, &db, 2, None).unwrap();
    assert_eq!(
        device.state_id().unwrap(),
        first,
        "o mesmo banco, o mesmo id"
    );
}

/// P36 (ADR 0043): se o banco some (o `b` perdeu o `mls.sqlite`), o id some junto: o device novo, mesmo com a
/// mesma identidade e as mesmas chaves, tem outro. É o que o `Hello` usa para dizer "perdi o estado".
#[test]
fn a_new_database_gets_a_new_state_id_even_for_the_same_identity_and_keys() {
    let (net, nostr) = (key(), nostr());
    let identity = StandaloneIdentity::generate();
    let dir = tempfile::tempdir().unwrap();

    let old = CryptoDevice::open(&identity, &net, &nostr, &dir.path().join("old.db"), 1, None)
        .unwrap()
        .state_id()
        .unwrap();
    let new = CryptoDevice::open(&identity, &net, &nostr, &dir.path().join("new.db"), 1, None)
        .unwrap()
        .state_id()
        .unwrap();
    assert_ne!(old, new);
    // Em memória: um id por device, nunca um valor compartilhado.
    let (a, b) = (
        CryptoDevice::new(&identity, &net, &nostr, 1).unwrap(),
        CryptoDevice::new(&identity, &net, &nostr, 1).unwrap(),
    );
    assert_ne!(a.state_id().unwrap(), b.state_id().unwrap());
}

/// Troca o certificado guardado no banco (o banco é só um arquivo: P31(b)).
fn replace_stored_certificate(db: &std::path::Path, certificate: Vec<u8>) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let changed = conn
        .execute(
            "UPDATE kin_meta SET value = ?1 WHERE key = 'device_certificate'",
            [certificate],
        )
        .unwrap();
    assert_eq!(changed, 1, "o certificado estava no banco");
}

/// P31(b): o certificado do banco é verificado a cada abertura, como já é no pareado.
#[test]
fn reopening_refuses_a_certificate_with_a_broken_signature_in_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let (net, nostr) = (key(), nostr());
    let stored = CryptoDevice::open(&ana, &net, &nostr, &db, 1, None)
        .unwrap()
        .certificate()
        .clone();
    let mut broken = stored.clone();
    broken.signature[0] ^= 1;
    replace_stored_certificate(&db, broken.to_bytes());

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);
    assert!(matches!(
        result,
        Err(Error::Identity(kin_identity::Error::InvalidCertificate))
    ));
}

/// Autoridade certificada por `master` em `created_at = 1_000`, como nos testes de v4 do `identity`.
fn primary_of(master: &StandaloneIdentity) -> AuthorityIdentity {
    let key = AuthorityKey::generate();
    let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
    AuthorityIdentity::new(key, cert).unwrap()
}

/// P31(b): o ramo v4 em `open` confere também o certificado de autoridade embutido no certificado
/// guardado, não só a assinatura da autoridade sobre o device: com a assinatura da própria autoridade
/// adulterada (e a do device intacta), o banco não reabre.
#[test]
fn reopening_refuses_a_v4_certificate_with_a_forged_authority_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let master = StandaloneIdentity::generate();
    let primary = primary_of(&master);
    let (net, nostr) = (key(), nostr());
    let stored = CryptoDevice::open(&primary, &net, &nostr, &db, 1, None)
        .unwrap()
        .certificate()
        .clone();
    assert!(
        matches!(stored.issuer, Issuer::Authority(_)),
        "o device é v4"
    );
    // Controle: com o certificado intacto o banco reabre; a recusa abaixo vem só da adulteração.
    drop(CryptoDevice::open(&primary, &net, &nostr, &db, 2, None).unwrap());

    let mut broken = stored.clone();
    let Issuer::Authority(authority) = &mut broken.issuer else {
        unreachable!("o device é v4");
    };
    authority.signature[0] ^= 1;
    assert_eq!(
        broken.signature, stored.signature,
        "a assinatura do device segue intacta"
    );
    let forged = broken.to_bytes();
    DeviceCertificate::from_bytes(&forged)
        .expect("os bytes adulterados ainda decodificam: a recusa vem do verify, não do parser");
    assert!(
        broken.verify().is_err(),
        "o certificado de autoridade adulterado não passa no verify"
    );
    replace_stored_certificate(&db, forged);

    let result = CryptoDevice::open(&primary, &net, &nostr, &db, 2, None);
    assert!(matches!(
        result,
        Err(Error::Identity(kin_identity::Error::InvalidCertificate))
    ));
}

/// P31(b): um certificado válido, da mesma identidade e das mesmas chaves de rede e Nostr, mas de outra
/// chave MLS, não serve ao signer guardado no banco.
#[test]
fn reopening_refuses_a_valid_certificate_of_another_mls_key_in_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let (net, nostr) = (key(), nostr());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    let other_mls = DeviceKey::generate();
    let swapped = ana
        .authorize_device(&other_mls.public_key(), &net, &nostr, 2_000)
        .unwrap();
    swapped.verify().expect("o certificado trocado é válido");
    replace_stored_certificate(&db, swapped.to_bytes());

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);
    assert!(matches!(result, Err(Error::InvalidCredential)));
}

/// Cria o banco de `ana` e quebra a assinatura do certificado guardado.
fn database_with_a_broken_certificate(
    db: &std::path::Path,
    ana: &StandaloneIdentity,
    net: &PublicKey,
    nostr: &NostrPublicKey,
) {
    let mut broken = CryptoDevice::open(ana, net, nostr, db, 1, None)
        .unwrap()
        .certificate()
        .clone();
    broken.signature[0] ^= 1;
    replace_stored_certificate(db, broken.to_bytes());
}

/// A ordem dos checks (P31 b): outra identidade é dita antes de o certificado quebrado ser conferido.
#[test]
fn another_identity_is_reported_before_a_broken_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let (net, nostr) = (key(), nostr());
    database_with_a_broken_certificate(&db, &ana, &net, &nostr);

    let other = StandaloneIdentity::generate();
    let result = CryptoDevice::open(&other, &net, &nostr, &db, 2, None);
    assert!(matches!(result, Err(Error::IdentityMismatch)));
}

/// A ordem dos checks (P31 b): outra chave de rede é dita antes de o certificado quebrado ser conferido.
#[test]
fn another_network_key_is_reported_before_a_broken_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let (net, nostr) = (key(), nostr());
    database_with_a_broken_certificate(&db, &ana, &net, &nostr);

    let result = CryptoDevice::open(&ana, &key(), &nostr, &db, 2, None);
    assert!(matches!(result, Err(Error::DeviceMismatch)));
}

/// A ordem dos checks (P31 b): o certificado quebrado é dito antes de a chave MLS não bater.
#[test]
fn a_broken_certificate_is_reported_before_another_mls_key() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("kin.db");
    let ana = StandaloneIdentity::generate();
    let (net, nostr) = (key(), nostr());
    drop(CryptoDevice::open(&ana, &net, &nostr, &db, 1, None).unwrap());
    let mut swapped = ana
        .authorize_device(&DeviceKey::generate().public_key(), &net, &nostr, 2_000)
        .unwrap();
    swapped.signature[0] ^= 1;
    replace_stored_certificate(&db, swapped.to_bytes());

    let result = CryptoDevice::open(&ana, &net, &nostr, &db, 2, None);
    assert!(matches!(
        result,
        Err(Error::Identity(kin_identity::Error::InvalidCertificate))
    ));
}
