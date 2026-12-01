use kin_crypto::{Conversation, CryptoDevice, Decrypted, Error, Expected};
use kin_identity::{
    AuthorityIdentity, AuthorityKey, DeviceKey, IdentityId, IdentityProvider, PeerId,
    StandaloneIdentity,
};

struct Person {
    identity: StandaloneIdentity,
    id: IdentityId,
    peer: PeerId,
    device: CryptoDevice,
}

fn person() -> Person {
    let identity = StandaloneIdentity::generate();
    let network = DeviceKey::generate();
    let device = CryptoDevice::new(
        &identity,
        &network.public_key(),
        &network.nostr_public_key(),
        1_000,
    )
    .unwrap();
    Person {
        id: identity.id(),
        peer: network.peer_id(),
        identity,
        device,
    }
}

/// Ana convida Bia e as duas passam a ter a mesma conversa.
fn pair() -> (Person, Person, Conversation, Conversation) {
    let (ana, bia) = (person(), person());
    let mut conv_ana = Conversation::create(&ana.device).unwrap();
    let invite = conv_ana
        .invite(
            &bia.device.key_package().unwrap(),
            &Expected {
                identity: Some(&bia.id),
                peer: Some(&bia.peer),
            },
        )
        .unwrap();
    let conv_bia = Conversation::join(
        &bia.device,
        &invite.welcome,
        &Expected {
            identity: Some(&ana.id),
            peer: Some(&ana.peer),
        },
    )
    .unwrap();
    (ana, bia, conv_ana, conv_bia)
}

#[test]
fn a_member_exposes_the_certified_nostr_key_of_the_other_members() {
    let (ana, bia, c_ana, c_bia) = pair();
    assert_eq!(
        c_ana.peer_nostr_keys().unwrap(),
        vec![bia.device.certificate().nostr_key]
    );
    assert_eq!(
        c_bia.peer_nostr_keys().unwrap(),
        vec![ana.device.certificate().nostr_key]
    );
}

fn identity(p: &Person) -> Expected<'_> {
    Expected {
        identity: Some(&p.id),
        peer: None,
    }
}

fn from(p: &Person) -> Expected<'_> {
    Expected {
        identity: None,
        peer: Some(&p.peer),
    }
}

fn text(d: Decrypted) -> Vec<u8> {
    match d {
        Decrypted::Message { plaintext, .. } => plaintext,
        other => panic!("esperava mensagem, veio {other:?}"),
    }
}

#[test]
fn messages_flow_both_ways_and_carry_the_sender_identity() {
    let (ana, bia, mut c_ana, mut c_bia) = pair();
    assert_eq!(c_ana.id(), c_bia.id());
    assert_eq!(c_ana.epoch(), c_bia.epoch());
    assert_eq!(c_ana.peers().unwrap(), vec![bia.identity.id()]);
    assert_eq!(c_bia.peers().unwrap(), vec![ana.identity.id()]);
    assert_eq!(c_ana.peer_ids().unwrap(), vec![bia.peer]);
    assert_eq!(c_bia.peer_ids().unwrap(), vec![ana.peer]);

    let wire = c_ana.encrypt(b"oi bia").unwrap();
    assert!(
        !wire.windows(6).any(|w| w == b"oi bia"),
        "texto claro vazou"
    );
    match c_bia.decrypt(&wire).unwrap() {
        Decrypted::Message { sender, plaintext } => {
            assert_eq!(sender, ana.identity.id());
            assert_eq!(plaintext, b"oi bia");
        }
        other => panic!("{other:?}"),
    }

    let reply = c_bia.encrypt(b"oi ana").unwrap();
    assert_eq!(text(c_ana.decrypt(&reply).unwrap()), b"oi ana");
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let mut wire = c_ana.encrypt(b"segredo").unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 0xff;
    assert!(c_bia.decrypt(&wire).is_err());
    assert!(matches!(c_bia.decrypt(b"lixo"), Err(Error::Malformed)));
}

#[test]
fn redelivery_is_reported_as_duplicate_and_does_not_break_the_conversation() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let wire = c_ana.encrypt(b"uma vez so").unwrap();
    assert_eq!(text(c_bia.decrypt(&wire).unwrap()), b"uma vez so");
    assert!(matches!(c_bia.decrypt(&wire), Err(Error::Duplicate)));

    let next = c_ana.encrypt(b"seguinte").unwrap();
    assert_eq!(text(c_bia.decrypt(&next).unwrap()), b"seguinte");
}

#[test]
fn out_of_order_delivery_within_tolerance_still_decrypts() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let m1 = c_ana.encrypt(b"1").unwrap();
    let m2 = c_ana.encrypt(b"2").unwrap();
    let m3 = c_ana.encrypt(b"3").unwrap();
    assert_eq!(text(c_bia.decrypt(&m3).unwrap()), b"3");
    assert_eq!(text(c_bia.decrypt(&m1).unwrap()), b"1");
    assert_eq!(text(c_bia.decrypt(&m2).unwrap()), b"2");
}

/// P19 (a): a Ana cifra `skipped` mensagens que nunca chegam e só a seguinte chega à Bia. O limite foi medido no
/// CI (PR de medição #399, run 46556021632): 2000 puladas passam, 2001 não. Os valores abaixo são literais de
/// propósito: se usassem `MAX_FORWARD_DISTANCE`, trocar a constante moveria o teste junto e nada falharia.
fn deliver_after_skipping(skipped: usize) -> Result<Decrypted, Error> {
    let (_, _, mut c_ana, mut c_bia) = pair();
    for _ in 0..skipped {
        c_ana.encrypt(b"perdida").unwrap();
    }
    let wire = c_ana.encrypt(b"chegou").unwrap();
    c_bia.decrypt(&wire)
}

#[test]
fn skipping_2000_generations_still_decrypts() {
    assert_eq!(text(deliver_after_skipping(2000).unwrap()), b"chegou");
}

/// O erro é um `Error::Mls` genérico (não `Duplicate` nem `TooOld`): o chat o devolve como erro por mensagem.
#[test]
fn skipping_2001_generations_is_refused_with_a_plain_mls_error() {
    assert!(matches!(deliver_after_skipping(2001), Err(Error::Mls(_))));
}

/// A recusa não muda o estado do receptor: uma mensagem de gap pequeno ainda decifra depois dela, e uma mais
/// adiante também (o gap conta a partir do que o receptor já aceitou).
#[test]
fn a_refused_far_generation_leaves_the_conversation_usable() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let wires: Vec<Vec<u8>> = (0..2003)
        .map(|i| c_ana.encrypt(format!("m{i}").as_bytes()).unwrap())
        .collect();

    assert!(matches!(c_bia.decrypt(&wires[2001]), Err(Error::Mls(_))));
    assert_eq!(text(c_bia.decrypt(&wires[1]).unwrap()), b"m1");
    assert_eq!(text(c_bia.decrypt(&wires[2002]).unwrap()), b"m2002");
}

#[test]
fn message_from_another_conversation_is_rejected() {
    let (_, _, _, mut c_bia) = pair();
    let (_, _, mut other_ana, _) = pair();
    let wire = other_ana.encrypt(b"nao e pra voce").unwrap();
    assert!(matches!(
        c_bia.decrypt(&wire),
        Err(Error::WrongConversation)
    ));
}

#[test]
fn key_rotation_advances_the_epoch_on_both_sides() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let before = c_ana.epoch();

    let commit = c_ana.rotate_keys().unwrap();
    assert_eq!(c_ana.epoch(), before + 1);
    assert_eq!(c_bia.decrypt(&commit).unwrap(), Decrypted::EpochChanged);
    assert_eq!(c_bia.epoch(), c_ana.epoch());

    let wire = c_bia.encrypt(b"depois da rotacao").unwrap();
    assert_eq!(text(c_ana.decrypt(&wire).unwrap()), b"depois da rotacao");
}

#[test]
fn late_message_from_the_previous_epoch_still_decrypts() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let late = c_ana.encrypt(b"enviada antes do commit").unwrap();
    let commit = c_ana.rotate_keys().unwrap();

    // O commit chega antes da mensagem (sem ordem garantida).
    c_bia.decrypt(&commit).unwrap();
    assert_eq!(
        text(c_bia.decrypt(&late).unwrap()),
        b"enviada antes do commit"
    );
}

#[test]
fn message_from_a_future_epoch_is_reported_until_the_commit_arrives() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let commit = c_ana.rotate_keys().unwrap();
    let early = c_ana.encrypt(b"nova epoca").unwrap();

    assert!(matches!(c_bia.decrypt(&early), Err(Error::UnknownEpoch)));
    c_bia.decrypt(&commit).unwrap();
    assert_eq!(text(c_bia.decrypt(&early).unwrap()), b"nova epoca");
}

#[test]
fn only_the_creator_of_the_conversation_is_the_committer() {
    let (_, _, c_ana, c_bia) = pair();
    assert!(c_ana.is_committer());
    assert!(!c_bia.is_committer());
}

#[test]
fn a_non_committer_cannot_issue_commits() {
    let (_, _, c_ana, mut c_bia) = pair();
    let before = c_bia.epoch();
    assert!(matches!(c_bia.rotate_keys(), Err(Error::NotCommitter)));
    assert!(matches!(c_bia.commit_pending(), Err(Error::NotCommitter)));
    assert_eq!(c_bia.epoch(), before);
    assert_eq!(c_ana.epoch(), before);
}

#[test]
fn a_non_committer_rotates_its_key_through_a_proposal_the_committer_commits() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let before = c_ana.epoch();

    let proposal = c_bia.propose_rotation().unwrap();
    assert_eq!(c_ana.decrypt(&proposal).unwrap(), Decrypted::ProposalQueued);
    assert_eq!(c_ana.epoch(), before, "proposta sozinha não muda a época");

    let commit = c_ana.commit_pending().unwrap();
    assert_eq!(c_bia.decrypt(&commit).unwrap(), Decrypted::EpochChanged);
    assert_eq!((c_ana.epoch(), c_bia.epoch()), (before + 1, before + 1));

    let wire = c_bia.encrypt(b"depois da proposta").unwrap();
    assert_eq!(text(c_ana.decrypt(&wire).unwrap()), b"depois da proposta");
    let wire = c_ana.encrypt(b"e de volta").unwrap();
    assert_eq!(text(c_bia.decrypt(&wire).unwrap()), b"e de volta");
}

#[test]
fn a_proposal_delivered_twice_still_yields_a_single_epoch_step() {
    let (_, _, mut c_ana, mut c_bia) = pair();
    let before = c_ana.epoch();

    let proposal = c_bia.propose_rotation().unwrap();
    c_ana.decrypt(&proposal).unwrap();
    // Reentrega (at-least-once): ou é ignorada ou vira Duplicate, mas não pode duplicar a proposta.
    let _ = c_ana.decrypt(&proposal);

    let commit = c_ana.commit_pending().unwrap();
    c_bia.decrypt(&commit).unwrap();
    assert_eq!((c_ana.epoch(), c_bia.epoch()), (before + 1, before + 1));
}

#[test]
fn welcome_is_useless_to_a_device_it_was_not_made_for() {
    let (ana, bia) = (person(), person());
    let intruder = person();
    let mut conv = Conversation::create(&ana.device).unwrap();
    let invite = conv
        .invite(&bia.device.key_package().unwrap(), &Expected::default())
        .unwrap();

    assert!(matches!(
        Conversation::join(&intruder.device, &invite.welcome, &Expected::default()),
        Err(Error::NotForThisDevice)
    ));
}

#[test]
fn identity_expectations_are_enforced_on_invite_and_join() {
    let (ana, bia) = (person(), person());
    let stranger = person();
    let mut conv = Conversation::create(&ana.device).unwrap();

    let kp = bia.device.key_package().unwrap();
    assert!(matches!(
        conv.invite(&kp, &identity(&stranger)),
        Err(Error::UnexpectedIdentity)
    ));
    assert!(matches!(
        conv.invite(b"lixo", &Expected::default()),
        Err(Error::Malformed)
    ));

    let invite = conv.invite(&kp, &identity(&bia)).unwrap();
    assert!(matches!(
        Conversation::join(&bia.device, &invite.welcome, &identity(&stranger)),
        Err(Error::UnexpectedIdentity)
    ));
}

/// P15: um KeyPackage legítimo de Bia apresentado por outro Peer ID (um peer M repassando o pacote
/// dela) é recusado, e o mesmo vale para o Welcome na volta.
#[test]
fn network_peer_expectations_are_enforced_on_invite_and_join() {
    let (ana, bia) = (person(), person());
    let relay = person(); // o peer que, na rede, entregou o pacote da Bia
    let mut conv = Conversation::create(&ana.device).unwrap();

    let kp = bia.device.key_package().unwrap();
    assert!(matches!(
        conv.invite(&kp, &from(&relay)),
        Err(Error::UnexpectedPeer)
    ));
    // Recusar não pode ter alterado a conversa: o convite certo ainda funciona.
    assert_eq!(conv.epoch(), 0);
    let invite = conv.invite(&kp, &from(&bia)).unwrap();
    Conversation::join(&bia.device, &invite.welcome, &from(&ana)).unwrap();

    // O openmls consome o KeyPackage ao ler o Welcome, então cada tentativa usa um convite novo.
    let welcome = || {
        let mut conv = Conversation::create(&ana.device).unwrap();
        let kp = bia.device.key_package().unwrap();
        conv.invite(&kp, &Expected::default()).unwrap().welcome
    };
    // Welcome entregue por outro Peer ID (ou "convidante" que seria a própria Bia): recusado.
    assert!(matches!(
        Conversation::join(&bia.device, &welcome(), &from(&relay)),
        Err(Error::UnexpectedPeer)
    ));
    assert!(matches!(
        Conversation::join(&bia.device, &welcome(), &from(&bia)),
        Err(Error::UnexpectedPeer)
    ));
    // Identidade certa mas Peer ID errado também.
    let mixed = Expected {
        identity: Some(&ana.id),
        peer: Some(&relay.peer),
    };
    assert!(matches!(
        Conversation::join(&bia.device, &welcome(), &mixed),
        Err(Error::UnexpectedPeer)
    ));
}

// 3.5 (achado da auditoria): a conversa é 1:1. Um membro não pode, por commit, levar outros ao grupo:
// quem entrasse leria o que o dono do device envia por "conversa 1:1" (fan-out e espelho).

#[test]
fn a_commit_that_would_add_a_third_member_is_refused_and_changes_nothing() {
    let (_ana, _bia, mut conv_ana, mut conv_bia) = pair();
    let cleo = person();
    let growth = conv_ana
        .invite(&cleo.device.key_package().unwrap(), &Expected::default())
        .unwrap();
    let epoch = conv_bia.epoch();

    let result = conv_bia.decrypt(&growth.commit);

    assert!(matches!(result, Err(Error::TooManyMembers)), "{result:?}");
    assert_eq!(conv_bia.epoch(), epoch, "a época não avançou");
    assert_eq!(conv_bia.peers().unwrap().len(), 1, "continua 1:1");
}

#[test]
fn a_welcome_into_a_group_of_three_is_refused() {
    let (ana, bia) = (person(), person());
    let cleo = person();
    let mut conv = Conversation::create(&ana.device).unwrap();
    conv.invite(&bia.device.key_package().unwrap(), &Expected::default())
        .unwrap();
    let to_cleo = conv
        .invite(&cleo.device.key_package().unwrap(), &Expected::default())
        .unwrap();

    let result = Conversation::join(&cleo.device, &to_cleo.welcome, &Expected::default());

    assert!(matches!(result, Err(Error::TooManyMembers)));
}

#[test]
fn a_key_rotation_commit_is_still_accepted_between_the_two_members() {
    let (_ana, _bia, mut conv_ana, mut conv_bia) = pair();
    let commit = conv_ana.rotate_keys().unwrap();

    let result = conv_bia.decrypt(&commit);

    assert!(matches!(result, Ok(Decrypted::EpochChanged)), "{result:?}");
}

// ---- certificado v4 (P30 fatia 2a): device certificado pela autoridade ----

/// Device da identidade de `master`, certificado pela autoridade (v4), sem a mestra presente.
fn device_v4(master: &StandaloneIdentity) -> (PeerId, CryptoDevice) {
    let key = AuthorityKey::generate();
    let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
    let primary = AuthorityIdentity::new(key, cert).unwrap();
    let network = DeviceKey::generate();
    let device = CryptoDevice::new(
        &primary,
        &network.public_key(),
        &network.nostr_public_key(),
        2_000,
    )
    .unwrap();
    (network.peer_id(), device)
}

#[test]
fn a_v3_device_and_a_v4_device_of_the_same_identity_talk_as_that_identity() {
    let ana = person();
    let (peer_v4, ana_v4) = device_v4(&ana.identity);
    let mut conv = Conversation::create(&ana.device).unwrap();

    let invite = conv
        .invite(
            &ana_v4.key_package().unwrap(),
            &Expected {
                identity: Some(&ana.id),
                peer: Some(&peer_v4),
            },
        )
        .unwrap();
    let mut conv_v4 = Conversation::join(&ana_v4, &invite.welcome, &identity(&ana)).unwrap();

    assert_eq!(conv.peers().unwrap(), vec![ana.id.clone()]);
    assert_eq!(conv_v4.peers().unwrap(), vec![ana.id.clone()]);
    match conv_v4.decrypt(&conv.encrypt(b"oi").unwrap()).unwrap() {
        Decrypted::Message { sender, plaintext } => {
            assert_eq!(sender, ana.id);
            assert_eq!(plaintext, b"oi");
        }
        other => panic!("{other:?}"),
    }
    let back = conv_v4.encrypt(b"oi de volta").unwrap();
    assert_eq!(text(conv.decrypt(&back).unwrap()), b"oi de volta");
}

#[test]
fn a_v4_device_of_another_identity_is_refused_when_an_identity_is_expected() {
    let (ana, bia) = (person(), person());
    let (_, stranger_v4) = device_v4(&StandaloneIdentity::generate());
    let mut conv = Conversation::create(&ana.device).unwrap();

    assert!(matches!(
        conv.invite(&stranger_v4.key_package().unwrap(), &identity(&bia)),
        Err(Error::UnexpectedIdentity)
    ));
}

// ---- derrubar o par (P30 3d-ii-a, ADR 0028) ----

/// Os certificados dos outros membros dão as 3 chaves do par (e só do par, não o próprio).
#[test]
fn peer_certificates_are_the_other_members_certificates() {
    let (ana, bia, conv_ana, conv_bia) = pair();

    let of_bia = conv_ana.peer_certificates().unwrap();
    let of_ana = conv_bia.peer_certificates().unwrap();

    assert_eq!(of_bia.len(), 1);
    assert_eq!(of_bia[0].to_bytes(), bia.device.certificate().to_bytes());
    assert_eq!(of_ana.len(), 1);
    assert_eq!(of_ana[0].to_bytes(), ana.device.certificate().to_bytes());
}

/// O certificado devolvido é o que `is_revoked` consulta: com o tombstone de Bia, ele vale "revogado".
#[test]
fn a_peer_certificate_is_what_the_revocation_store_answers_about() {
    let (ana, bia, conv_ana, _) = pair();
    let cert = &conv_ana.peer_certificates().unwrap()[0];
    assert!(!ana.device.is_revoked(cert).unwrap());

    ana.device
        .store_revocation(
            &bia.identity
                .revoke_device(bia.device.certificate(), 2_000)
                .unwrap(),
        )
        .unwrap();

    assert!(ana.device.is_revoked(cert).unwrap());
}

/// Depois de `delete` o grupo não carrega mais (e outro grupo do mesmo banco não é tocado).
#[test]
fn deleting_a_conversation_removes_it_from_the_database() {
    let (ana, _, conv_ana, _) = pair();
    let other = Conversation::create(&ana.device).unwrap();
    let (id, other_id) = (conv_ana.id(), other.id());
    assert!(Conversation::load(&ana.device, &id).unwrap().is_some());

    conv_ana.delete().unwrap();

    assert!(Conversation::load(&ana.device, &id).unwrap().is_none());
    assert!(
        Conversation::load(&ana.device, &other_id)
            .unwrap()
            .is_some()
    );
}

/// `forget_conversation` tira só o label pedido de `remembered` e não falha se ele não existe.
#[test]
fn forgetting_a_conversation_drops_only_that_label() {
    let ana = person();
    ana.device.remember("a", b"grupo-a").unwrap();
    ana.device.remember("b", b"grupo-b").unwrap();

    ana.device.forget_conversation("a").unwrap();
    ana.device.forget_conversation("nunca-existiu").unwrap();

    assert_eq!(
        ana.device.remembered().unwrap(),
        vec![("b".to_string(), b"grupo-b".to_vec())]
    );
}

// ---- revogação (P30 3d-i, ADR 0027) ----

/// Quem tem o tombstone do device de Bia não a convida.
#[test]
fn a_device_with_a_tombstone_is_not_invited() {
    let (ana, bia) = (person(), person());
    ana.device
        .store_revocation(
            &bia.identity
                .revoke_device(bia.device.certificate(), 2_000)
                .unwrap(),
        )
        .unwrap();
    let mut conv = Conversation::create(&ana.device).unwrap();

    assert!(matches!(
        conv.invite(&bia.device.key_package().unwrap(), &identity(&bia)),
        Err(Error::Revoked)
    ));
}

/// Quem tem o tombstone do device de quem o convidou não entra na conversa.
#[test]
fn a_welcome_from_a_device_with_a_tombstone_is_refused() {
    let (ana, bia) = (person(), person());
    let mut conv_ana = Conversation::create(&ana.device).unwrap();
    let invite = conv_ana
        .invite(&bia.device.key_package().unwrap(), &identity(&bia))
        .unwrap();
    bia.device
        .store_revocation(
            &ana.identity
                .revoke_device(ana.device.certificate(), 2_000)
                .unwrap(),
        )
        .unwrap();

    assert!(matches!(
        Conversation::join(&bia.device, &invite.welcome, &identity(&ana)),
        Err(Error::Revoked)
    ));
}

/// O tombstone de um device não atrapalha o convite a outro device da mesma pessoa.
#[test]
fn a_tombstone_for_another_device_does_not_block_the_invite() {
    let (ana, bia) = (person(), person());
    let lost = DeviceKey::generate();
    let lost_cert = bia
        .identity
        .authorize_device(
            &lost.public_key(),
            &lost.public_key(),
            &lost.nostr_public_key(),
            1_500,
        )
        .unwrap();
    ana.device
        .store_revocation(&bia.identity.revoke_device(&lost_cert, 2_000).unwrap())
        .unwrap();
    let mut conv = Conversation::create(&ana.device).unwrap();

    assert!(
        conv.invite(&bia.device.key_package().unwrap(), &identity(&bia))
            .is_ok()
    );
}
