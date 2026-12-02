//! Emissão da prova de frescor pelo primário (P30 fatia 4d, ADR 0048).
//!
//! Esqueleto (commit só de testes): as funções compilam com comportamento neutro.
#![allow(dead_code)]

use std::time::Duration;

use kin_chat::Chat;

use crate::keys::LocalIdentity;

/// De quanto em quanto tempo o primário reemite.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Validade de cada prova: o teto do formato (7 dias).
pub const TTL_SECS: u64 = kin_identity::MAX_TTL_SECS;

/// O que fazer num evento de emissão (o relógio do timer ou o `/freshness`).
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Emitir com este `issued_at`.
    Emit { issued_at: u64 },
    /// Este device não tem a chave de autoridade: não emite.
    NotPrimary,
    /// O relógio do sistema falhou (0): falha fechado, não emite.
    ClockFailed,
}

/// Esqueleto: nunca emite.
pub fn decide(_is_primary: bool, _last_issued: Option<u64>, _now: u64) -> Decision {
    Decision::NotPrimary
}

/// Estado da emissão: o último `issued_at` emitido.
#[derive(Default)]
pub struct Emitter {
    last_issued: Option<u64>,
}

impl Emitter {
    /// Esqueleto: não emite nada.
    pub fn emit(&mut self, _chat: &mut Chat, _identity: &LocalIdentity, _now: u64) -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_identity::{DeviceKey, IdentityProvider, StandaloneIdentity};
    use kin_transport::NodeConfig;

    /// Um primário (só a autoridade, sem a mestra) e a identidade que a certificou.
    fn primary() -> LocalIdentity {
        let master = StandaloneIdentity::generate();
        let key = kin_identity::AuthorityKey::generate();
        let chain = master.certify_authority(&key.public_key(), 1).unwrap();
        LocalIdentity::Primary(Box::new(
            kin_identity::AuthorityIdentity::new(key, chain).unwrap(),
        ))
    }

    fn chat_of(identity: &LocalIdentity) -> Chat {
        Chat::new(
            identity.provider().unwrap(),
            &DeviceKey::generate(),
            NodeConfig {
                mdns: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    /// O relógio real mais um desvio: o `Chat` confere a prova contra o relógio dele (folga de 5 minutos
    /// no futuro), então o teste fixa um `issued_at` que nenhum outro valor do cenário repete.
    fn clock(offset: u64) -> u64 {
        crate::now_secs() + offset
    }

    /// Um tombstone de um device novo, assinado pela autoridade do primário.
    fn revocation_by(primary: &LocalIdentity) -> kin_identity::DeviceRevocation {
        let LocalIdentity::Primary(authority) = primary else {
            panic!("só o primário assina aqui");
        };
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
    }

    /// `issued_at` estritamente crescente (P41 f): igual ao relógio quando ele avançou, e `último + 1` quando
    /// o relógio parou ou voltou. Cada linha: (último emitido, agora, esperado).
    #[test]
    fn issued_at_is_strictly_increasing_even_when_the_clock_stalls_or_goes_back() {
        let cases = [
            (None, 1_000, 1_000),
            (Some(999), 1_000, 1_000),
            (Some(1_000), 1_000, 1_001),
            (Some(1_500), 1_000, 1_501),
            (Some(1_000), 1_001, 1_001),
        ];
        let mut failed = Vec::new();
        for (last, now, expected) in cases {
            let got = decide(true, last, now);
            let want = Decision::Emit {
                issued_at: expected,
            };
            if got != want {
                failed.push(format!(
                    "último {last:?}, agora {now}: esperava {expected}, deu {got:?}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Relógio em 0 falha fechado, mesmo havendo um último emitido (senão sairia `último + 1`).
    #[test]
    fn a_clock_that_reads_zero_emits_nothing() {
        assert_eq!(
            decide(true, Some(1_000), 1_000),
            Decision::Emit { issued_at: 1_001 },
            "controle: com o relógio bom emite"
        );
        assert_eq!(decide(true, None, 0), Decision::ClockFailed);
        assert_eq!(decide(true, Some(5), 0), Decision::ClockFailed);
    }

    #[test]
    fn a_non_primary_never_emits() {
        assert_eq!(
            decide(true, None, 1_000),
            Decision::Emit { issued_at: 1_000 },
            "controle: o primário emite neste estado"
        );
        assert_eq!(decide(false, None, 1_000), Decision::NotPrimary);
        assert_eq!(decide(false, Some(1), 0), Decision::NotPrimary);
    }

    #[test]
    fn the_validity_is_seven_days_and_the_schedule_is_a_day() {
        assert_eq!(TTL_SECS, 7 * 24 * 60 * 60);
        assert_eq!(INTERVAL, Duration::from_secs(24 * 60 * 60));
    }

    /// O resumo leva só os tombstones da PRÓPRIA identidade: o Chat também guarda um de uma identidade
    /// aceita (a Carol), e a prova do primário só bate com os 2 próprios (count e digest).
    #[tokio::test]
    async fn the_proof_summarises_the_primarys_own_tombstones_and_not_a_contacts() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        for _ in 0..2 {
            chat.broadcast_revocation(&revocation_by(&identity))
                .unwrap();
        }
        let carol = StandaloneIdentity::generate();
        chat.trust(carol.id()).unwrap();
        let device = DeviceKey::generate();
        let certificate = carol
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        chat.broadcast_revocation(&carol.revoke_device(&certificate, 2).unwrap())
            .unwrap();
        let now = clock(40);

        let reply = Emitter::default().emit(&mut chat, &identity, now);

        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!(report.issued_at, now, "{reply}");
        assert_eq!(report.not_after, now + 604_800);
        assert_eq!((report.proof_count, report.local_count), (2, 2));
        assert!(report.matches, "o resumo é só dos 2 tombstones próprios");
        assert!(!reply.starts_with("(não emiti"), "{reply}");
    }

    #[tokio::test]
    async fn a_primary_without_tombstones_emits_a_proof_with_count_zero() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let now = clock(41);

        Emitter::default().emit(&mut chat, &identity, now);

        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!(report.issued_at, now);
        assert_eq!((report.proof_count, report.local_count), (0, 0));
        assert!(report.matches);
    }

    /// Duas emissões no mesmo segundo, e uma com o relógio para trás: cada uma sai com `issued_at` maior que
    /// a anterior, então o store as aceita (com `<=` ele manteria a primeira).
    #[tokio::test]
    async fn emissions_with_a_stalled_or_older_clock_still_replace_the_kept_proof() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let now = clock(42);

        emitter.emit(&mut chat, &identity, now);
        emitter.emit(&mut chat, &identity, now);
        assert_eq!(
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at,
            now + 1,
            "mesmo segundo"
        );

        emitter.emit(&mut chat, &identity, now - 10);
        assert_eq!(
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at,
            now + 2,
            "relógio para trás"
        );
    }

    /// Relógio em 0: nada é emitido (a prova guardada continua a anterior) e a resposta diz o motivo.
    #[tokio::test]
    async fn a_clock_of_zero_emits_nothing_and_says_why() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let now = clock(43);
        emitter.emit(&mut chat, &identity, now);
        assert_eq!(
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at,
            now,
            "controle: com o relógio bom emite"
        );

        let reply = emitter.emit(&mut chat, &identity, 0);

        assert!(reply.contains("relógio"), "{reply}");
        assert_eq!(
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at,
            now
        );
    }

    /// `/freshness` fora do primário (Master e pareado): a mesma mensagem do `/revoke` e nada emitido. O
    /// primário, no mesmo estado, emite (o efeito existe).
    #[tokio::test]
    async fn only_the_primary_emits_and_the_others_get_the_not_primary_reply() {
        let primary = primary();
        let mut primary_chat = chat_of(&primary);
        Emitter::default().emit(&mut primary_chat, &primary, clock(44));
        assert!(primary_chat.freshness_of(&primary.id()).unwrap().is_some());

        let master = StandaloneIdentity::generate();
        let paired = LocalIdentity::Paired(master.id());
        let master = LocalIdentity::Master(Box::new(master));
        for other in [&master, &paired] {
            let mut chat = chat_of(&master);
            let reply = Emitter::default().emit(&mut chat, other, clock(44));

            assert_eq!(reply, crate::NOT_PRIMARY);
            assert!(chat.freshness_of(&master.id()).unwrap().is_none());
        }
    }
}
