//! Emissão da prova de frescor pelo primário (P30 fatia 4d, ADR 0048).
//!
//! Só o primário tem a chave de autoridade, então só ele assina; o `Chat` grava e entrega, nunca assina.
//! O primário emite ao subir e depois que passa 1 dia pelo **relógio de parede** (o laço do `main` confere a
//! cada 10 minutos, [`due`]) e à mão com `/freshness`. Quando emitir e com que `issued_at` é a função pura
//! [`decide`]; [`Emitter`] guarda o último `issued_at` emitido e faz o efeito (monta o resumo, assina e
//! entrega ao `Chat`).

use std::time::Duration;

use kin_chat::{Chat, FreshnessBroadcast};
use kin_identity::{AuthorityIdentity, Freshness};

use crate::keys::LocalIdentity;

/// Validade de cada prova: o teto do formato (7 dias).
pub const TTL_SECS: u64 = kin_identity::MAX_TTL_SECS - 1;

/// Depois de quanto tempo, pelo relógio de parede, a prova emitida está devida para reemissão.
pub const REISSUE_SECS: u64 = 24 * 60 * 60;

/// De quanto em quanto tempo o laço do `main` confere se a reemissão está devida. Curto de propósito: o
/// `tokio::time::interval` conta pelo relógio monotônico do processo (`tokio::time::Instant` embrulha
/// `std::time::Instant`, `tokio-1.54.1/src/time/instant.rs`; no Linux o `std` lê `CLOCK_MONOTONIC`,
/// `library/std/src/sys/time/unix.rs`), e esse relógio **não conta a suspensão** da máquina (isto é do
/// `clock_gettime(2)`; **não lido aqui**, e o `std` diz que contar ou não a suspensão não é garantido). Um
/// período de 24 h poderia então se estender por dias de máquina suspensa; com tique curto o atraso é de
/// no máximo 10 minutos depois de a máquina acordar.
pub const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);

/// Resposta de `/freshness` fora do primário (não a de `/devices` e `/revoke`, que fala de devices).
pub const NOT_PRIMARY: &str = "(só o primário emite a prova de frescor: rode a CLI no diretório com authority.key; este device não tem a chave de autoridade)";

/// A reemissão está devida? Sim se nada foi emitido nesta execução, ou se o relógio de parede `now` chegou a
/// `último + 24 h`. Relógio **atrás** do último emitido (ou em 0) não está devida, e a soma satura (não
/// estoura).
pub fn due(last_issued: Option<u64>, now: u64) -> bool {
    last_issued.is_none_or(|last| now >= last.saturating_add(REISSUE_SECS))
}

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

/// Decide a emissão a partir do estado (o último `issued_at` emitido) e do relógio `now`. O `issued_at` é
/// estritamente crescente: `max(now, último + 1)`. Sem isso, duas provas no mesmo segundo, ou uma com o
/// relógio para trás, empatariam no rank do store e a segunda seria descartada (P41 f).
pub fn decide(is_primary: bool, last_issued: Option<u64>, now: u64) -> Decision {
    if !is_primary {
        return Decision::NotPrimary;
    }
    if now == 0 {
        return Decision::ClockFailed;
    }
    let issued_at = last_issued.map_or(now, |last| now.max(last.saturating_add(1)));
    Decision::Emit { issued_at }
}

/// Estado da emissão (só em memória): o último `issued_at` emitido e a última linha de falha mostrada.
#[derive(Default)]
pub struct Emitter {
    last_issued: Option<u64>,
    /// A última linha de FALHA que o usuário viu; um sucesso a zera. O tique do timer só imprime uma falha
    /// que difere dela: sem isso, uma falha que persiste (relógio atrás do guardado) imprimiria uma linha a
    /// cada tentativa de 10 min, 144 por dia no meio da conversa.
    last_message: Option<String>,
}

impl Emitter {
    /// O braço do timer: tenta emitir se [`due`] e devolve a linha a imprimir. `None` se ainda não é a hora
    /// ou se a falha é a mesma já mostrada. A tentativa continua a cada tique (é a recuperação automática
    /// quando o relógio alcança o guardado); só a **linha** é suprimida. Um sucesso sempre imprime.
    pub fn emit_if_due(
        &mut self,
        chat: &mut Chat,
        identity: &LocalIdentity,
        now: u64,
    ) -> Option<String> {
        if !due(self.last_issued, now) {
            return None;
        }
        let (line, emitted) = self.run(chat, identity, now);
        if emitted {
            self.last_message = None;
            return Some(line);
        }
        if self.last_message.as_deref() == Some(line.as_str()) {
            return None;
        }
        self.last_message = Some(line.clone());
        Some(line)
    }

    /// `/freshness`: emite uma prova agora, se `identity` for o primário, e devolve a linha para o usuário
    /// (sucesso ou motivo de não ter emitido). **Sempre** devolve a linha, repetida ou não.
    pub fn emit(&mut self, chat: &mut Chat, identity: &LocalIdentity, now: u64) -> String {
        let (line, emitted) = self.run(chat, identity, now);
        self.last_message = (!emitted).then(|| line.clone());
        line
    }

    /// Tenta emitir e devolve a linha e se emitiu (o store aceitou a prova).
    fn run(&mut self, chat: &mut Chat, identity: &LocalIdentity, now: u64) -> (String, bool) {
        let authority = match identity {
            LocalIdentity::Primary(authority) => Some(authority.as_ref()),
            LocalIdentity::Master(_) | LocalIdentity::Paired(_) => None,
        };
        match (
            decide(authority.is_some(), self.last_issued, now),
            authority,
        ) {
            (Decision::Emit { issued_at }, Some(authority)) => {
                match issue(chat, authority, issued_at) {
                    Ok(Some(proof)) => {
                        self.last_issued = Some(issued_at);
                        let line = format!(
                            "(prova de frescor emitida: resumo de {} tombstone(s), válida por {} dias; enviada aos contatos \
                             que aceitei, os conectados agora e os que conectarem depois (no máximo uma vez a cada 2 min \
                             por contato; o reenvio para quando a prova vence), enquanto o kin estiver aberto)",
                            proof.revocations.count,
                            TTL_SECS / (24 * 60 * 60),
                        );
                        (line, true)
                    }
                    // `last_issued` não anda: não houve emissão.
                    Ok(None) => (not_kept_reply(chat, identity), false),
                    Err(e) => (format!("(não emiti a prova de frescor: {e})"), false),
                }
            }
            (Decision::ClockFailed, _) => (
                "(não emiti a prova de frescor: o relógio do sistema falhou (devolveu 0))"
                    .to_string(),
                false,
            ),
            _ => (NOT_PRIMARY.to_string(), false),
        }
    }
}

/// O texto de quando o store já guarda uma prova igual ou melhor: não emitiu, e (se der para ler) qual
/// `issued_at` está guardado. O relógio atrás do guardado é a causa provável depois de um reinício. O texto diz
/// que o kin tenta de novo sozinho (o tique do timer) e que `/freshness` força na hora.
fn not_kept_reply(chat: &Chat, identity: &LocalIdentity) -> String {
    let kept = match chat.freshness_of(&identity.id()) {
        Ok(Some(report)) => format!(" (issued_at {})", report.issued_at),
        _ => String::new(),
    };
    format!(
        "(não emiti a prova de frescor: o store já guarda uma prova igual ou melhor{kept}; nada foi gravado nem \
         enviado. O kin tenta de novo sozinho a cada 10 min; se o relógio do sistema está atrás da última prova, \
         acerte-o, e /freshness tenta na hora)"
    )
}

/// Monta o resumo dos tombstones da PRÓPRIA identidade, assina com a autoridade e entrega ao `Chat`.
/// `None` se o store já guarda uma prova igual ou melhor (nada foi gravado nem enviado).
fn issue(
    chat: &mut Chat,
    authority: &AuthorityIdentity,
    issued_at: u64,
) -> Result<Option<Freshness>, String> {
    let revocations = chat.own_revocations().map_err(|e| e.to_string())?;
    let proof = authority
        .issue_freshness(issued_at, TTL_SECS, &revocations)
        .map_err(|e| e.to_string())?;
    match chat
        .broadcast_freshness(&proof)
        .map_err(|e| e.to_string())?
    {
        FreshnessBroadcast::Stored => Ok(Some(proof)),
        FreshnessBroadcast::NotKept => Ok(None),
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
    fn the_validity_is_seven_days_the_reissue_a_day_and_the_check_ten_minutes() {
        assert_eq!(TTL_SECS, 7 * 24 * 60 * 60);
        assert_eq!(REISSUE_SECS, 24 * 60 * 60);
        assert_eq!(CHECK_EVERY, Duration::from_secs(10 * 60));
    }

    /// A reemissão está devida sem prova emitida, ou com o relógio de parede em `último + 24 h` ou depois.
    /// Relógio ATRÁS do último (ou em 0) não emite e não estoura (`último + 24 h` satura). Cada linha:
    /// (último emitido, agora, devida).
    #[test]
    fn the_reissue_is_due_at_exactly_a_day_after_the_last_and_never_with_the_clock_behind() {
        let cases = [
            (None, 1_000, true),
            (Some(1_000), 1_000, false),
            (Some(1_000), 1_000 + 86_399, false),
            (Some(1_000), 1_000 + 86_400, true),
            (Some(1_000), 1_000 + 86_401, true),
            (Some(5_000), 4_000, false),
            (Some(1_000), 0, false),
            (Some(u64::MAX), 10, false),
        ];
        let mut failed = Vec::new();
        for (last, now, expected) in cases {
            let got = due(last, now);
            if got != expected {
                failed.push(format!(
                    "último {last:?}, agora {now}: esperava {expected}, deu {got}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// O laço de 10 min chama `emit_if_due`: com 1 dia menos 1 s depois da emissão não emite nada (a prova
    /// guardada segue a primeira) e com 1 dia exato emite uma nova. As datas são do passado (a prova de
    /// `t0` ainda vale, 7 dias) porque o `Chat` confere o futuro contra o relógio real.
    #[tokio::test]
    async fn the_timer_path_emits_only_once_a_day_has_passed_by_the_wall_clock() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let t0 = clock(0) - 90_000;
        let first = emitter.emit_if_due(&mut chat, &identity, t0);
        assert!(first.is_some(), "controle: sem prova emitida, emite");
        let stored = |chat: &Chat| {
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at
        };
        assert_eq!(stored(&chat), t0);

        let early = emitter.emit_if_due(&mut chat, &identity, t0 + 86_399);
        assert_eq!(early, None);
        assert_eq!(stored(&chat), t0, "1 s antes de 24 h: nada novo");

        let on_time = emitter.emit_if_due(&mut chat, &identity, t0 + 86_400);
        assert!(on_time.is_some());
        assert_eq!(stored(&chat), t0 + 86_400, "em 24 h exatos: emitiu");
    }

    /// O store já guarda uma prova de `issued_at` MAIOR (relógio que voltou, ou prova de outra emissão): a
    /// emissão não vale. O texto diz a verdade (não emitiu, e qual `issued_at` está guardado), nada é gravado e
    /// o `last_issued` não anda (senão a reemissão de 24 h esperaria por uma emissão que não houve).
    #[tokio::test]
    async fn a_proof_the_store_does_not_keep_is_reported_as_not_emitted() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let ahead = clock(60);
        let reply = Emitter::default().emit(&mut chat, &identity, ahead);
        assert!(
            reply.contains("emitida"),
            "controle: a primeira emite: {reply}"
        );
        let mut emitter = Emitter::default();

        let reply = emitter.emit(&mut chat, &identity, clock(20));

        assert!(reply.starts_with("(não emiti"), "{reply}");
        assert!(!reply.contains("emitida"), "{reply}");
        assert!(reply.contains(&ahead.to_string()), "{reply}");
        assert_eq!(emitter.last_issued, None);
        assert_eq!(
            chat.freshness_of(&identity.id())
                .unwrap()
                .unwrap()
                .issued_at,
            ahead
        );
    }

    /// O primário emite uma prova (`issued_at` = `now`) com o store à frente de tudo o que os testes de timer
    /// abaixo tentam emitir, e devolve o `Chat` pronto.
    fn chat_with_the_store_ahead(identity: &LocalIdentity) -> Chat {
        let mut chat = chat_of(identity);
        let reply = Emitter::default().emit(&mut chat, identity, clock(60));
        assert!(
            reply.contains("emitida"),
            "controle: a prova à frente foi emitida: {reply}"
        );
        chat
    }

    /// O texto do `NotKept` diz que o sistema tenta de novo sozinho (a cada 10 min) e que `/freshness` força.
    /// O tique repetido de uma falha com a MESMA linha imprime uma vez só (senão seriam 144 linhas por dia no
    /// meio da conversa); o `/freshness` manual (`emit`) imprime sempre.
    #[tokio::test]
    async fn the_timer_prints_a_repeated_failure_only_once() {
        let identity = primary();
        let mut chat = chat_with_the_store_ahead(&identity);
        let mut emitter = Emitter::default();
        let old = clock(0) - 2_000;

        let first = emitter.emit_if_due(&mut chat, &identity, old);

        let line = first.expect("a primeira falha imprime");
        assert!(line.starts_with("(não emiti"), "{line}");
        assert!(
            line.contains("tenta de novo sozinho a cada 10 min"),
            "{line}"
        );
        assert!(line.contains("/freshness"), "{line}");
        assert_eq!(emitter.emit_if_due(&mut chat, &identity, old + 1), None);
        assert_eq!(emitter.emit_if_due(&mut chat, &identity, old + 2), None);
        let manual = emitter.emit(&mut chat, &identity, old + 3);
        assert!(manual.starts_with("(não emiti"), "{manual}");
    }

    /// Uma falha com texto DIFERENTE imprime, e a anterior volta a imprimir depois dela (a comparação é com a
    /// última linha impressa, não com um conjunto).
    #[tokio::test]
    async fn a_failure_with_a_different_text_is_printed() {
        let identity = primary();
        let mut chat = chat_with_the_store_ahead(&identity);
        let mut emitter = Emitter::default();
        let old = clock(0) - 2_000;

        let not_kept = emitter.emit_if_due(&mut chat, &identity, old).unwrap();
        assert!(not_kept.contains("o store já guarda"), "{not_kept}");
        let clock_failed = emitter
            .emit_if_due(&mut chat, &identity, 0)
            .expect("outro texto imprime");
        assert!(clock_failed.contains("relógio"), "{clock_failed}");
        assert_eq!(emitter.emit_if_due(&mut chat, &identity, 0), None);

        let again = emitter.emit_if_due(&mut chat, &identity, old);
        assert_eq!(again, Some(not_kept), "o texto de antes volta a imprimir");
    }

    /// Uma falha que vem DEPOIS de uma emissão aceita imprime (a reemissão devida de 24 h cai no `NotKept`
    /// porque outra emissão deixou o store à frente), e o sucesso imprime sempre e zera a última falha.
    #[tokio::test]
    async fn a_failure_after_a_success_is_printed_and_a_success_clears_the_last_failure() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let t0 = clock(0) - 200_000;
        let first = emitter.emit_if_due(&mut chat, &identity, t0).unwrap();
        assert!(first.contains("emitida"), "controle: emitiu: {first}");
        // Outra emissão (outro `Emitter`) deixa o store à frente da reemissão devida em `t0 + 24 h`.
        let other = Emitter::default().emit(&mut chat, &identity, clock(0) - 50);
        assert!(other.contains("emitida"), "{other}");

        let failed = emitter
            .emit_if_due(&mut chat, &identity, t0 + 86_400)
            .expect("falha depois de um sucesso imprime");
        assert!(failed.starts_with("(não emiti"), "{failed}");
        assert!(emitter.last_message.is_some(), "a falha foi lembrada");
        assert_eq!(
            emitter.last_issued,
            Some(t0),
            "a falha não move last_issued"
        );

        // Uma emissão aceita (o relógio passou do guardado, que é de `agora - 50`) imprime e esquece a falha.
        let ok = emitter.emit_if_due(&mut chat, &identity, clock(0));
        assert!(ok.is_some_and(|line| line.contains("emitida")));
        assert_eq!(emitter.last_message, None);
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
        assert!(
            reply.contains("aos contatos que aceitei"),
            "o reenvio olha quem EU aceitei, não o contrário: {reply}"
        );
        assert!(!reply.contains("aceitam esta identidade"), "{reply}");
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

    /// `/freshness` fora do primário (Master e pareado): mensagem própria da prova de frescor (não a de
    /// `/devices` e `/revoke`) e nada emitido. O primário, no mesmo estado, emite (o efeito existe).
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

            assert_eq!(reply, NOT_PRIMARY);
            assert!(reply.contains("frescor"), "{reply}");
            assert!(!reply.contains("revoga"), "{reply}");
            assert!(chat.freshness_of(&master.id()).unwrap().is_none());
        }
    }
}
