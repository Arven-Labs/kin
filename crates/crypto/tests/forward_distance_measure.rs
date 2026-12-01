//! MEDIÇÃO (branch descartável, P19 a / P21 b): até quantas mensagens puladas o receptor aceita?
//! Não é para mesclar. O teste termina com `panic!` para o log do CI mostrar o resultado.

use std::time::Instant;

use kin_crypto::{Conversation, CryptoDevice, Decrypted, Expected};
use kin_identity::{DeviceKey, IdentityId, IdentityProvider, PeerId, StandaloneIdentity};

struct Person {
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
        device,
    }
}

fn pair() -> (Conversation, Conversation) {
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
    (conv_ana, conv_bia)
}

fn describe(result: Result<Decrypted, kin_crypto::Error>) -> String {
    match result {
        Ok(Decrypted::Message { plaintext, .. }) => {
            format!("ACEITOU ({})", String::from_utf8_lossy(&plaintext))
        }
        Ok(other) => format!("OK {other:?}"),
        Err(e) => format!("RECUSOU variante={e:?} texto={e}"),
    }
}

#[test]
fn measure_forward_distance() {
    let start = Instant::now();
    let mut lines = Vec::new();

    // (i) `skipped` mensagens cifradas e nunca entregues, depois a seguinte chega ao receptor.
    for skipped in [0_usize, 9, 10, 11, 100, 1999, 2000, 2001, 2002] {
        let (mut ana, mut bia) = pair();
        for _ in 0..skipped {
            ana.encrypt(b"perdida").unwrap();
        }
        let wire = ana.encrypt(b"chegou").unwrap();
        lines.push(format!(
            "(i) puladas={skipped}: {}",
            describe(bia.decrypt(&wire))
        ));
    }
    lines.push(format!("(i) tempo ate aqui: {:?}", start.elapsed()));

    // (ii) depois de uma recusa (2001 puladas), a conversa ainda decifra mensagens de gap pequeno?
    let (mut ana, mut bia) = pair();
    let msgs: Vec<Vec<u8>> = (0..2004_usize)
        .map(|i| ana.encrypt(format!("m{i}").as_bytes()).unwrap())
        .collect();
    lines.push(format!(
        "(ii) m2001 (2001 puladas): {}",
        describe(bia.decrypt(&msgs[2001]))
    ));
    lines.push(format!(
        "(ii) depois, m1 (gap 1): {}",
        describe(bia.decrypt(&msgs[1]))
    ));
    lines.push(format!(
        "(ii) depois, m2002 (gap 2002 desde m1): {}",
        describe(bia.decrypt(&msgs[2002]))
    ));
    lines.push(format!(
        "(ii) depois, m0: {}",
        describe(bia.decrypt(&msgs[0]))
    ));
    lines.push(format!(
        "(ii) depois, m2003: {}",
        describe(bia.decrypt(&msgs[2003]))
    ));
    // Resposta de bia a ana ainda funciona (a conversa nao morreu para o outro sentido)?
    let reply = bia.encrypt(b"resposta").unwrap();
    lines.push(format!(
        "(ii) ana decifra a resposta de bia: {}",
        describe(ana.decrypt(&reply))
    ));
    lines.push(format!("tempo total: {:?}", start.elapsed()));

    panic!("MEDIDO\n{}", lines.join("\n"));
}
