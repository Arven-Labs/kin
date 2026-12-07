//! Emissão da prova de frescor pelo primário (P30 fatia 4d, ADR 0048).
//!
//! Só o primário tem a chave de autoridade, então só ele assina; o `Chat` grava e entrega, nunca assina.
//! O primário emite ao subir e depois que passa 1 dia pelo **relógio de parede** (o laço do `main` confere a
//! cada 10 minutos, [`due`]) e à mão com `/freshness`. Quando emitir e com que `issued_at` é a função pura
//! [`decide`]; [`Emitter`] guarda o último `issued_at` emitido e faz o efeito (monta o resumo, assina e
//! entrega ao `Chat`).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use kin_chat::{Chat, Divergence, FORGET_PROOF_COST, FreshnessBroadcast, FreshnessReport};
use kin_identity::{AuthorityIdentity, DeviceRevocation, Freshness, IdentityId};

use crate::keys::LocalIdentity;

/// Validade de cada prova: o teto do formato (7 dias).
pub const TTL_SECS: u64 = kin_identity::MAX_TTL_SECS;

/// Depois de quanto tempo, pelo relógio de parede, a prova emitida está devida para reemissão.
pub const REISSUE_SECS: u64 = 24 * 60 * 60;

/// De quanto em quanto tempo o laço do `main` confere se a reemissão está devida **e** se a prova guardada
/// de algum contato venceu (aviso da 4e; o primeiro aviso só sai no tique seguinte a conhecer o contato,
/// até 10 min depois). Curto de propósito: o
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

/// Intervalo mínimo entre dois `/freshness` digitados (P41 k), **melhor esforço**: o receptor aceita 4 provas
/// por peer a cada 60 s (`FRESHNESS_PER_WINDOW` e `REVOCATION_WINDOW` no `chat`) e descarta o resto, e 4 por
/// 60 s é exatamente 1 a cada 15 s. O intervalo só reduz o risco de o comando repetido à mão estourar a cota;
/// **não garante** ficar abaixo dela: a 5ª prova no limite da janela cai ou não conforme a latência, e a cota
/// também é gasta pelo reenvio ao conectar e pela emissão ao subir. Vale só para o `/freshness` digitado: o
/// timer e a reemissão depois de um `/revoke` não passam por aqui.
pub const MANUAL_GAP_SECS: u64 = 15;

/// O que fazer num evento de emissão (o relógio do timer ou o `/freshness`).
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Emitir com este `issued_at`.
    Emit { issued_at: u64 },
    /// Este device não tem a chave de autoridade: não emite.
    NotPrimary,
    /// O relógio do sistema falhou (0): falha fechado, não emite.
    ClockFailed,
    /// O relógio está `behind_secs` atrás da última prova emitida e o `issued_at` novo (`último + 1`)
    /// passaria da folga de [`kin_identity::CLOCK_SKEW_SECS`] à frente do relógio: o store recusaria.
    ClockBehind { behind_secs: u64 },
}

/// Decide a emissão a partir do estado (o último `issued_at` emitido) e do relógio `now`. O `issued_at` é
/// estritamente crescente: `max(now, último + 1)`. Sem isso, duas provas no mesmo segundo, ou uma com o
/// relógio para trás, empatariam no rank do store e a segunda seria descartada (P41 f). Se `último + 1` passa
/// de `now + CLOCK_SKEW_SECS`, o store (`verify_at`, `crypto/src/provider.rs`, `store_freshness`) recusaria com
/// um erro sem causa: devolve [`Decision::ClockBehind`] (P41 j).
pub fn decide(is_primary: bool, last_issued: Option<u64>, now: u64) -> Decision {
    if !is_primary {
        return Decision::NotPrimary;
    }
    if now == 0 {
        return Decision::ClockFailed;
    }
    if let Some(last) = last_issued
        && last.saturating_add(1) > now.saturating_add(kin_identity::CLOCK_SKEW_SECS)
    {
        return Decision::ClockBehind {
            behind_secs: last.saturating_sub(now),
        };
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
    /// O relógio (`now`) da última emissão feita pelo `/freshness` digitado e aceita; só ela alimenta a trava
    /// de [`MANUAL_GAP_SECS`]. O timer, a reemissão depois do `/revoke` e uma tentativa recusada não a movem.
    last_manual: Option<u64>,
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

    /// Emite uma prova agora, se `identity` for o primário, e devolve a linha para o usuário (sucesso ou
    /// motivo de não ter emitido). **Sempre** devolve a linha, repetida ou não. Sem a trava do `/freshness`
    /// digitado: quem a quer é [`Emitter::emit_manual`].
    pub fn emit(&mut self, chat: &mut Chat, identity: &LocalIdentity, now: u64) -> String {
        let (line, emitted) = self.run(chat, identity, now);
        self.last_message = (!emitted).then(|| line.clone());
        line
    }

    /// `/freshness` digitado: como [`Emitter::emit`], mas recusa, sem emitir, se a última emissão feita por
    /// aqui foi há menos de [`MANUAL_GAP_SECS`] (P41 k). Só uma emissão aceita começa a contar o intervalo.
    pub fn emit_manual(&mut self, chat: &mut Chat, identity: &LocalIdentity, now: u64) -> String {
        if let Some(remaining) = manual_wait(self.last_manual, now) {
            return manual_refused_reply(remaining);
        }
        let before = self.last_issued;
        let line = self.emit(chat, identity, now);
        // Uma emissão aceita sempre move `last_issued` (o `issued_at` é estritamente crescente, `decide`).
        if self.last_issued != before {
            self.last_manual = Some(now);
        }
        line
    }

    /// O `/revoke` de ponta a ponta: grava e envia o `revocation` e reemite a prova **só se a prova guardada
    /// não cobre o resumo atual** (P41 i). `Chat::broadcast_revocation` devolve `Ok` também para um tombstone
    /// já gravado (reenvio explícito), e reemitir nesse caso mandaria uma prova nova com o MESMO resumo,
    /// gastando uma das 4 vagas por 60 s de cada contato.
    ///
    /// A decisão é pelo **estado da prova** (`Chat::freshness_of`), não por o tombstone ser novo: se a
    /// reemissão de um `/revoke` anterior falhou (relógio, store à frente), o tombstone já está gravado e a
    /// prova guardada continua sem ele, e repetir o `/revoke` depois de consertar o relógio tem de reemitir.
    /// Reemite se não há prova (`Ok(None)`), se `freshness_of` falhou (relógio em 0, leitura: lado seguro; o
    /// erro, se persistir, aparece na linha da emissão) ou se `matches` é `false`. Só não reemite com
    /// `Ok(Some(r))` e `r.matches` (o resumo da prova guardada é igual ao dos tombstones próprios). `matches`
    /// não olha a validade (`expired` é outro campo): uma prova vencida cujo resumo bate também não é
    /// reemitida aqui (o timer e o `/freshness` a renovam). Erro do `Chat` ao gravar ou enviar vira `Err` (o
    /// chamador diz "não revoguei"); o `Ok` é a linha da reemissão, ou a de "já cobre o resumo".
    pub fn revoke_and_reemit(
        &mut self,
        chat: &mut Chat,
        identity: &LocalIdentity,
        revocation: &DeviceRevocation,
        now: u64,
    ) -> Result<String, String> {
        chat.broadcast_revocation(revocation)
            .map_err(|e| e.to_string())?;
        if let Ok(Some(report)) = chat.freshness_of(&identity.id())
            && report.matches
        {
            return Ok(ALREADY_RECORDED.to_string());
        }
        Ok(self.reemit_after_revoke(chat, identity, now))
    }

    /// Depois de um `/revoke` que gravou e enviou o tombstone: reemite a prova para o resumo contar o tombstone
    /// novo (P41 i). Sem isso, quem recebeu o tombstone por push tem `n + 1` e a prova emitida diz `n`, e
    /// `matches` fica `false` por até 24 h. Usa o mesmo `Emitter` (o `issued_at` segue crescente e `last_issued`
    /// coerente) e **não** passa pela trava do `/freshness` digitado. Se a emissão não vale (store à frente,
    /// relógio), a linha diz que a revogação ficou gravada e que a prova NÃO foi renovada.
    pub fn reemit_after_revoke(
        &mut self,
        chat: &mut Chat,
        identity: &LocalIdentity,
        now: u64,
    ) -> String {
        let (line, emitted) = self.run(chat, identity, now);
        self.last_message = (!emitted).then(|| line.clone());
        if emitted {
            return line;
        }
        not_renewed_reply(&line)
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
                    Ok(None) => (not_kept_reply(chat, identity, self.last_issued), false),
                    Err(e) => (format!("(não emiti a prova de frescor: {e})"), false),
                }
            }
            (Decision::ClockFailed, _) => (
                "(não emiti a prova de frescor: o relógio do sistema falhou (devolveu 0))"
                    .to_string(),
                false,
            ),
            (Decision::ClockBehind { behind_secs }, _) => (clock_behind_reply(behind_secs), false),
            _ => (NOT_PRIMARY.to_string(), false),
        }
    }
}

/// O prefixo do reemit que não emitiu, numa frase só com a linha da falha (`failure`). A linha da falha já
/// vem entre parênteses (e `(...) (...)` seria duplo), então o parêntese de abertura dela é aproveitado; se
/// ela não começar por `(`, o prefixo fecha o seu próprio parêntese no fim e a linha fica balanceada.
fn not_renewed_reply(failure: &str) -> String {
    let (reason, close) = match failure.strip_prefix('(') {
        Some(reason) => (reason, ""),
        None => (failure, ")"),
    };
    format!(
        "(a revogação está gravada, mas a prova de frescor NÃO foi renovada, e o resumo dela pode estar sem este \
         tombstone até a próxima emissão; {reason}{close}"
    )
}

/// A linha de um `/revoke` cujo tombstone já estava gravado e cuja prova guardada já cobre o resumo atual: a
/// prova não é reemitida. O reenvio do tombstone só alcança as conversas conectadas que aceitam a identidade
/// (`Chat::broadcast_revocation`).
const ALREADY_RECORDED: &str = "(o tombstone já estava gravado e foi reenviado a quem está conectado; a prova de frescor \
                                não foi reemitida, porque a prova guardada já cobre o resumo atual)";

/// Quantos segundos faltam para um `/freshness` digitado ser aceito, ou `None` se já pode (P41 k). Só olha a
/// última emissão digitada. Relógio ATRÁS dela (voltou) também é `None`: recusar até ele alcançar poderia
/// bloquear o comando por horas.
fn manual_wait(last_manual: Option<u64>, now: u64) -> Option<u64> {
    let elapsed = now.checked_sub(last_manual?)?;
    MANUAL_GAP_SECS
        .checked_sub(elapsed)
        .filter(|left| *left > 0)
}

/// O texto da recusa do `/freshness` digitado: o tempo restante e por que o intervalo existe (melhor esforço,
/// sem prometer ficar abaixo da cota do contato).
fn manual_refused_reply(remaining: u64) -> String {
    format!(
        "(/freshness recusado: a última emissão digitada foi há {} s; espere mais {remaining} s (no máximo 1 a cada \
         {MANUAL_GAP_SECS} s). Nada foi emitido nem enviado. Cada contato aceita só 4 provas por minuto e descarta \
         as seguintes; o intervalo só reduz o risco de passar disso, não o elimina)",
        MANUAL_GAP_SECS.saturating_sub(remaining),
    )
}

/// O texto de quando o relógio está atrás da última prova emitida o bastante para o store recusar a nova: a
/// causa (o atraso e o limite), que nada foi gravado, e o que resolve. O timer **não** repete a tentativa
/// sozinho enquanto o relógio estiver atrás ([`due`] só vale 24 h depois da última prova), então o texto manda
/// rodar `/freshness` depois. Dois casos: relógio errado (acertar) ou já certo, com a última prova emitida com
/// ele adiantado (esperar até o atraso cair abaixo do limite: `atraso - (limite - 1)` segundos, porque o store
/// recusa a partir de `atraso >= limite`).
fn clock_behind_reply(behind_secs: u64) -> String {
    let skew = kin_identity::CLOCK_SKEW_SECS;
    let wait = behind_secs.saturating_sub(skew - 1);
    format!(
        "(não emiti a prova de frescor: o relógio do sistema está {behind_secs} s atrás da última prova que emiti, e a \
         nova teria de levar uma data mais de {} min à frente do relógio, o que o store recusa. Nada foi gravado nem \
         enviado. Acerte o relógio do sistema se ele estiver errado; se estiver certo (a última prova saiu com ele \
         adiantado), espere {wait} s. Depois rode /freshness; sozinho, o kin só reemite 24 h depois da última prova, \
         pelo relógio do sistema)",
        skew / 60,
    )
}

/// O texto de quando o store já guarda uma prova igual ou melhor: não emitiu, e (se der para ler) qual
/// `issued_at` está guardado. O relógio atrás do guardado é a causa provável depois de um reinício. O texto diz
/// que o kin tenta de novo sozinho **conforme o estado**: a cada 10 min só se nada foi emitido nesta execução
/// (`last_issued == None`, [`due`] sempre verdadeiro); com um `last_issued`, só 24 h depois dele. E que
/// `/freshness` força na hora.
fn not_kept_reply(chat: &Chat, identity: &LocalIdentity, last_issued: Option<u64>) -> String {
    let kept = match chat.freshness_of(&identity.id()) {
        Ok(Some(report)) => format!(" (issued_at {})", report.issued_at),
        _ => String::new(),
    };
    let retry = if last_issued.is_none() {
        "O kin tenta de novo sozinho a cada 10 min"
    } else {
        "O kin só tenta de novo sozinho 24 h depois da última prova que emiti, pelo relógio do sistema"
    };
    format!(
        "(não emiti a prova de frescor: o store já guarda uma prova igual ou melhor{kept}; nada foi gravado nem \
         enviado. {retry}; se o relógio do sistema está atrás da última prova, acerte-o, e /freshness tenta na \
         hora)"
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

// --- 4e: aviso de prova vencida ou atrasada (P30, ADR 0048) ---
//
// O vencimento é o relógio passando, não um evento: um tique do `main` lê o ESTADO da prova que este device
// guarda de cada identidade que viu (`Chat::freshness_of`) e compara com o que já avisou. Só avisa; nada
// é bloqueado (ADR 0048, decisão 3).

/// Em que pé está a prova que **eu** guardo de uma identidade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Nada a dizer: a prova vale e o resumo bate, ou a divergência é ambígua (`LocalAhead`).
    Ok,
    /// A prova que guardo venceu. Tem precedência: com o primário parado, `matches` pode ficar `false` para
    /// sempre e isso não diz nada de tombstone.
    Expired,
    /// A prova vale, mas o resumo dela diz que falta ao menos um tombstone aqui (`LocalBehind`).
    Behind,
}

/// O pé da prova a partir do relatório do `Chat`.
pub fn standing_of(report: &FreshnessReport) -> Standing {
    if report.expired {
        Standing::Expired
    } else if report.divergence() == Divergence::LocalBehind {
        Standing::Behind
    } else {
        Standing::Ok
    }
}

/// Dias inteiros (para baixo) desde `not_after`. Relógio atrás do vencimento dá 0, sem estourar.
pub fn days_expired(not_after: u64, now: u64) -> u64 {
    now.saturating_sub(not_after) / 86_400
}

/// A prova que **eu** guardo de `identity` venceu, pelo relógio deste computador. Não diz que a identidade
/// foi comprometida, nem que o primário está fora, nem que falta tombstone. O que a faz sumir: eu conectado
/// ao **primário** dessa identidade (um device pareado não entrega prova, P41 n), com o kin dele aberto e ele
/// me aceitando (`accepts_identity` no `chat`: se ele me deu `/untrust`, a prova não chega), e a entrega é
/// só a quem está conectado (P41 p). Para um **contato**, `/untrust` também tira o aviso (`freshness_of`
/// devolve `None`), mas o texto não o sugere: ele apaga `contact_devices` e `expected`, um efeito grande
/// para um aviso que diz o que foi barrado; e para a identidade **própria** o `/untrust` é recusado
/// (`Error::OwnIdentity`). `blocking`: P30 4f. Um **contato** com a prova vencida tem o que manda descartado e
/// o que se envia a ele recusado (`Chat::identity_proof_expired`); a identidade **própria** nunca é barrada
/// (`blocking = false`, o texto antigo: nada foi bloqueado).
pub fn expired_notice(identity: &str, days: u64, blocking: bool) -> String {
    let since = match days {
        0 => "há menos de 1 dia".to_string(),
        1 => "há 1 dia".to_string(),
        n => format!("há {n} dias"),
    };
    let effect = if blocking {
        "por isso descarto as mensagens que ela me manda (se foi enviado direto, quem escreveu vê \"entregue\" e a mensagem \
         pode não ser reenviada) e recuso o que eu enviar a ela; a conversa e as mensagens guardadas não foram \
         apagadas"
    } else {
        "nada foi bloqueado e a conversa segue"
    };
    let escape = if blocking {
        format!(". {}", forget_proof_escape(identity))
    } else {
        String::new()
    };
    format!(
        "(a prova de frescor de {identity} que guardo venceu {since}, pelo relógio deste computador; {effect}. \
         O aviso some quando eu estiver conectado ao primário dessa identidade, \
         com o kin dele aberto e me aceitando, e ele me mandar uma prova nova (reemite a cada 24 h e reenvia \
         ao conectar). Sem isso, volta quando eu reiniciar o kin e reconectar{escape})"
    )
}

/// P30 4f: descartei uma mensagem de `identity` (recebida de `peer`) porque a prova de frescor que guardo dela
/// venceu. Diz o fato, o que se perde (pelo envio direto o remetente viu "entregue"), o que mais é recusado e o
/// que faz voltar (prova nova **gravada**, vinda do primário; quem só alcança um device pareado não recebe
/// prova, P41 n). Pede para conferir o relógio: um relógio adiantado vence todas as provas. Uma vez por
/// conexão e por peer.
pub fn message_blocked_notice(peer: &str, identity: &str) -> String {
    format!(
        "(descartei uma mensagem de {identity} (via {peer}): a prova de frescor que guardo dessa identidade \
         venceu, pelo relógio deste computador (confira se ele está certo). Se ela a enviou direto, viu \
         \"entregue\" e a mensagem pode não ser reenviada; o que eu enviar a essa identidade também é recusado \
         até lá. A conversa não foi apagada. Volta quando eu estiver conectado ao primário dessa identidade, \
         com o kin dele aberto e me aceitando, e ele me mandar uma prova nova que eu grave; quem só alcança um \
         device pareado dele não recebe prova. {escape}. Este aviso sai uma vez por conexão)",
        escape = forget_proof_escape(identity),
    )
}

/// Resposta a `/forget-proof` de uma identidade: diz o que foi apagado, o que mudou e o custo. Sai também
/// quando não havia prova guardada (idempotente) ou a identidade não estava barrada: o texto não afirma nem
/// uma coisa nem outra. O aviso de tombstone faltando (4e) também some, porque `freshness_of` dá `None`.
pub fn forget_proof_done(identity: &str) -> String {
    format!(
        "(a prova de frescor que eu guardava de {identity}, se havia, foi apagada; os tombstones ficaram. Se ela \
         estava barrada, o bloqueio caiu; o aviso de prova vencida e o de tombstone faltando somem. Custo: \
         {FORGET_PROOF_COST})"
    )
}

/// `/forget-proof` sem argumento: não apaga nada. O alvo implícito (a conversa atual) muda sozinho quando
/// outro contato reconecta, e a prova apagada não volta se o primário não a reenviar (decisão do dono,
/// 2026-12-07).
pub const FORGET_PROOF_USAGE: &str = "(use `/forget-proof <prefixo>`: o id do aviso de bloqueio serve. Apaga a prova de frescor guardada \
     dessa identidade e não se desfaz)";

/// `/forget-proof` da identidade própria: recusado (ela nunca é barrada; apagar a prova só abriria o furo).
pub const FORGET_PROOF_OWN: &str =
    "(essa é a sua identidade: ela nunca é barrada, então não há bloqueio para levantar)";

/// P41 a: a saída à mão do bloqueio e o que ela custa, para os avisos de bloqueio. `/forget-proof` apaga a
/// prova guardada (`Chat::forget_freshness`): a barra cai na hora e o aviso some.
fn forget_proof_escape(identity: &str) -> String {
    format!(
        "Para sair do bloqueio sem esperar, `/forget-proof {identity}` apaga a prova que guardo dessa identidade; \
         o custo: {FORGET_PROOF_COST}"
    )
}

/// O resumo da prova de `identity` diz que há ao menos um tombstone que **este** device não tem. Não diz
/// qual nem de quem. O reenvio ao conectar é em lotes de 4 e espaçado (`REVOCATIONS_RESEND_MAX` e
/// `revocation_resend_gap` no `chat`), então pode ser preciso reconectar mais de uma vez. O "4" do texto é
/// **escrito à mão**: a constante é privada do `chat` e nenhum teste a prende.
pub fn behind_notice(identity: &str) -> String {
    format!(
        "(a prova de frescor de {identity} diz que há ao menos um tombstone (device revogado) que este device \
         ainda não tem; nada foi bloqueado. O aviso some quando o tombstone chegar, por push ou reenvio ao \
         conectar; o reenvio é em lotes de 4 e espaçado, então pode ser preciso reconectar mais de uma vez)"
    )
}

/// Duração para a tela: "2 d 5 h", "3 h 10 min", "12 min", "menos de 1 min".
/// Com dias, os minutos não aparecem; com horas, os minutos só se sobrarem.
pub fn format_age(secs: u64) -> String {
    let (days, hours, minutes) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    match (days, hours, minutes) {
        (0, 0, 0) => "menos de 1 min".into(),
        (0, 0, m) => format!("{m} min"),
        (0, h, 0) => format!("{h} h"),
        (0, h, m) => format!("{h} h {m} min"),
        (d, 0, _) => format!("{d} d"),
        (d, h, _) => format!("{d} d {h} h"),
    }
}

/// `/proofs` (P41): o que o kin viu, não o que o primário fez. Uma prova de 3 dias pode ser o primário
/// desligado ou eu desconectado dele (a prova só vai a quem está conectado, sem caixa postal), e o relatório
/// não distingue. A idade é `now − issued_at`; "vence em" e "venceu há" usam `not_after` (a mesma conta do
/// `FreshnessReport::expired` e de `days_expired`). Só as identidades vistas nesta execução (`identities`, que
/// repete a identidade por device) e a própria, cada uma lida **uma vez**; a própria sai primeiro. Relógio em
/// 0: uma linha só, sem leitura.
pub fn proofs_report<'a>(
    identities: impl IntoIterator<Item = &'a IdentityId>,
    own: &IdentityId,
    now: u64,
    mut read: impl FnMut(&IdentityId) -> Result<Option<FreshnessReport>, String>,
) -> Vec<String> {
    if now == 0 {
        return vec![
            "(o relógio do sistema devolveu 0: não dá para calcular a idade das provas)".into(),
        ];
    }
    let mut ordered = vec![own.clone()];
    for identity in identities {
        if !ordered.contains(identity) {
            ordered.push(identity.clone());
        }
    }
    let mut lines = vec![
        "(provas de frescor guardadas, das identidades vistas nesta execução e da sua; o primário reemite a \
         cada 24 h (conferido a cada 10 min) com o kin aberto e reenvia ao conectar a quem está \
         conectado ao device dele, então idade bem maior que isso quer dizer que não guardei prova mais \
         nova: primário desligado, eu sem conectar a ele (só a um device pareado, que não entrega prova), \
         ele não me aceitar, ou a prova nova perder no rank (aparece o aviso de prova não guardada). No primário, a linha \"a sua\" é a prova que ele mesmo emitiu)"
            .to_string(),
    ];
    for identity in &ordered {
        let label = if identity == own {
            format!("{} (a sua)", identity.to_base58())
        } else {
            identity.to_base58()
        };
        let age = |since: u64| format_age(now.saturating_sub(since));
        lines.push(match read(identity) {
            Ok(Some(report)) if now > report.not_after => format!(
                "{label}: venceu há {} (emitida há {})",
                age(report.not_after),
                age(report.issued_at)
            ),
            Ok(Some(report)) => format!(
                "{label}: emitida há {}, vence em {}",
                age(report.issued_at),
                format_age(report.not_after.saturating_sub(now))
            ),
            Ok(None) if identity == own => format!("{label}: sem prova guardada"),
            Ok(None) => format!("{label}: sem prova guardada (ou identidade não aceita)"),
            Err(reason) => {
                format!("{label}: não consegui ler a prova de frescor ou os tombstones: {reason}")
            }
        });
    }
    lines
}

/// O relógio do sistema devolveu 0: sem leitura nem aviso de vencimento até ele voltar.
pub fn clock_notice() -> String {
    "(o relógio do sistema devolveu 0: sem aviso de vencimento da prova de frescor até ele voltar)"
        .into()
}

/// Não deu para ler a prova de `identity`: falha fechada, que não vira "tudo certo". Para um contato
/// (`blocking`) acrescenta a ressalva da barra (P30 4f): a barra lê só a prova (`identity_proof_expired`), então
/// uma prova guardada vencida e **legível** barra mesmo sem aviso de vencimento (é o caso do tombstone ilegível).
/// O texto é condicional porque o mesmo erro cobre a prova ilegível, que não barra (fail-open), e diz "a prova ou
/// os tombstones" porque `freshness_of` lê as duas coisas. A identidade própria nunca é barrada, então não leva a
/// ressalva. Sem "venceu": o helper `run` dos testes classifica a linha por esse termo.
pub fn unreadable_notice(identity: &str, reason: &str, blocking: bool) -> String {
    let caveat = if blocking {
        format!(
            ". Se a prova que guardo dela estiver vencida e eu conseguir lê-la, as mensagens dela são descartadas e o \
             que eu enviar a ela é recusado, mesmo sem aviso de vencimento. {}",
            forget_proof_escape(identity)
        )
    } else {
        String::new()
    };
    format!(
        "(não consegui ler a prova de frescor ou os tombstones de {identity}: {reason}; sem aviso de vencimento \
         para ela até a leitura voltar{caveat})"
    )
}

/// O que já avisei nesta execução, por identidade (base58). Em memória: reiniciar o kin reavisa.
#[derive(Debug, Default)]
pub struct Warned {
    /// O último estado avisado (`Expired` ou `Behind`); `Ok` não fica guardado.
    marks: HashMap<String, Standing>,
    /// Identidades cuja última leitura falhou e já foi dita.
    unreadable: HashSet<String>,
    /// O relógio em 0 já foi dito (volta a `false` quando o relógio volta).
    clock_noted: bool,
    /// A minha identidade (P30 4f): a única que **nunca** é barrada, então o aviso de vencida dela diz que nada
    /// foi bloqueado. `None` (o `Default`): toda identidade é tratada como contato.
    own: Option<IdentityId>,
}

impl Warned {
    /// Um `Warned` que sabe qual é a minha identidade (a que nunca é barrada).
    pub fn for_identity(own: IdentityId) -> Self {
        Self {
            own: Some(own),
            ..Self::default()
        }
    }

    /// Uma leitura de `identity` (`Chat::freshness_of`, já com o erro em texto) e o relógio `now` (para os
    /// dias). Devolve a linha a imprimir, se houver. Avisa na **transição** para `Expired` ou `Behind`; o mesmo
    /// estado não repete; voltar a `Ok` (ou a "sem prova") limpa a marca. Erro de leitura mantém a marca e diz
    /// uma vez que não leu.
    pub fn check(
        &mut self,
        identity: &IdentityId,
        reading: Result<Option<FreshnessReport>, String>,
        now: u64,
    ) -> Option<String> {
        let key = identity.to_base58();
        let report = match reading {
            Err(reason) => {
                return self.unreadable.insert(key.clone()).then(|| {
                    unreadable_notice(&key, &reason, self.own.as_ref() != Some(identity))
                });
            }
            Ok(None) => {
                self.marks.remove(&key);
                self.unreadable.remove(&key);
                return None;
            }
            Ok(Some(report)) => report,
        };
        self.unreadable.remove(&key);
        let standing = standing_of(&report);
        if standing == Standing::Ok {
            self.marks.remove(&key);
            return None;
        }
        if self.marks.insert(key.clone(), standing) == Some(standing) {
            return None;
        }
        Some(match standing {
            Standing::Expired => expired_notice(
                &key,
                days_expired(report.not_after, now),
                self.own.as_ref() != Some(identity),
            ),
            _ => behind_notice(&key),
        })
    }

    /// `check` para cada identidade, lendo do `chat`. É o que o tique do `main` chama.
    pub fn check_contacts<'a>(
        &mut self,
        chat: &Chat,
        identities: impl IntoIterator<Item = &'a IdentityId>,
        now: u64,
    ) -> Vec<String> {
        self.check_all(identities, now, |identity| {
            chat.freshness_of(identity).map_err(|e| e.to_string())
        })
    }

    /// O laço de `check_contacts` com a leitura injetada (o teste não precisa de um `Chat` com relógio
    /// controlado). Cada identidade é lida **uma vez** por varredura (`met` repete a identidade por device).
    /// Relógio em 0 (`now == 0`): uma linha só, e nenhuma leitura (o `Chat` a recusaria para cada identidade
    /// com um erro que não diz a causa).
    pub fn check_all<'a>(
        &mut self,
        identities: impl IntoIterator<Item = &'a IdentityId>,
        now: u64,
        mut read: impl FnMut(&IdentityId) -> Result<Option<FreshnessReport>, String>,
    ) -> Vec<String> {
        if now == 0 {
            return if std::mem::replace(&mut self.clock_noted, true) {
                Vec::new()
            } else {
                vec![clock_notice()]
            };
        }
        self.clock_noted = false;
        let mut seen = HashSet::new();
        identities
            .into_iter()
            .filter(|identity| seen.insert(identity.to_base58()))
            .filter_map(|identity| {
                let reading = read(identity);
                self.check(identity, reading, now)
            })
            .collect()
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
    /// o relógio parou ou voltou (até 299 s: acima disso é `ClockBehind`, P41 j, testado abaixo). Cada linha:
    /// (último emitido, agora, esperado).
    #[test]
    fn issued_at_is_strictly_increasing_even_when_the_clock_stalls_or_goes_back() {
        let cases = [
            (None, 1_000, 1_000),
            (Some(999), 1_000, 1_000),
            (Some(1_000), 1_000, 1_001),
            (Some(1_200), 1_000, 1_201),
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

    /// O `issued_at` guardado para a identidade do primário.
    fn stored_issued_at(chat: &Chat, identity: &LocalIdentity) -> u64 {
        chat.freshness_of(&identity.id())
            .unwrap()
            .unwrap()
            .issued_at
    }

    /// Relógio atrás da última prova (P41 j). `issued_at = último + 1` fica `atraso + 1` segundos à frente do
    /// relógio, e o store (`verify_at`, `CLOCK_SKEW_SECS` = 300) recusa o que passa de `agora + 300`: com atraso
    /// de 299 s o `issued_at` é `agora + 300` e passa; com 300 s é `agora + 301` e não. Cada linha: (último,
    /// agora, esperado). O 4º e o 5º caso não coincidem com o limite.
    #[test]
    fn a_clock_300_seconds_behind_the_last_proof_is_refused_and_299_is_not() {
        let now = 10_000;
        let cases = [
            (
                Some(now + 298),
                Decision::Emit {
                    issued_at: now + 299,
                },
            ),
            (
                Some(now + 299),
                Decision::Emit {
                    issued_at: now + 300,
                },
            ),
            (Some(now + 300), Decision::ClockBehind { behind_secs: 300 }),
            (Some(now + 301), Decision::ClockBehind { behind_secs: 301 }),
            (
                Some(u64::MAX),
                Decision::ClockBehind {
                    behind_secs: u64::MAX - now,
                },
            ),
            (Some(now), Decision::Emit { issued_at: now + 1 }),
            (Some(now - 5), Decision::Emit { issued_at: now }),
        ];
        let mut failed = Vec::new();
        for (last, want) in cases {
            let got = decide(true, last, now);
            if got != want {
                failed.push(format!(
                    "último {last:?}, agora {now}: esperava {want:?}, deu {got:?}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        assert_eq!(decide(true, Some(now + 300), 0), Decision::ClockFailed);
        assert_eq!(decide(false, Some(now + 300), now), Decision::NotPrimary);
    }

    /// Pelo `Emitter`, com o `Chat` de verdade: 299 s atrás emite (controle: `issued_at = agora + 300`, o
    /// limite do store); 300 s atrás NÃO emite, a linha diz a causa (o atraso e o limite de 5 min), o que
    /// resolve, e não é o "prova de frescor inválida" do erro cru do store; nada novo é gravado.
    #[tokio::test]
    async fn a_clock_behind_the_last_proof_says_the_cause_and_emits_nothing() {
        let behind_by = |behind: u64| async move {
            let identity = primary();
            let mut chat = chat_of(&identity);
            let mut emitter = Emitter::default();
            let last = clock(behind);
            let first = emitter.emit(&mut chat, &identity, last);
            assert!(
                first.contains("emitida"),
                "controle: a última emitiu: {first}"
            );
            let reply = emitter.emit(&mut chat, &identity, last - behind);
            (
                reply,
                stored_issued_at(&chat, &identity),
                last,
                emitter.last_issued,
            )
        };

        let (reply, stored, last, last_issued) = behind_by(299).await;
        assert!(
            reply.contains("emitida"),
            "299 s atrás ainda emite: {reply}"
        );
        assert_eq!(stored, last + 1);
        assert_eq!(last_issued, Some(last + 1));

        let (reply, stored, last, last_issued) = behind_by(300).await;
        assert!(reply.starts_with("(não emiti"), "{reply}");
        assert!(reply.contains("300 s atrás da última prova"), "{reply}");
        assert!(reply.contains("mais de 5 min à frente"), "{reply}");
        assert!(reply.contains("Acerte o relógio"), "{reply}");
        assert!(reply.contains("espere 1 s"), "{reply}");
        assert!(!reply.contains("inválida"), "{reply}");
        assert_eq!(stored, last, "nada novo foi gravado");
        assert_eq!(last_issued, Some(last));
    }

    /// Depois de um `/revoke` o resumo emitido tem de contar o tombstone novo (P41 i). Com 2 tombstones
    /// emitidos e um 3º gravado depois, a prova guardada diz 2 e `matches` é `false` (a premissa); a
    /// reemissão leva `issued_at` ao `último + 1` do mesmo `Emitter`, o resumo passa a 3 e `matches` a `true`.
    #[tokio::test]
    async fn the_reemit_after_a_revoke_makes_the_summary_count_the_new_tombstone() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        for _ in 0..2 {
            chat.broadcast_revocation(&revocation_by(&identity))
                .unwrap();
        }
        let mut emitter = Emitter::default();
        let now = clock(50);
        emitter.emit(&mut chat, &identity, now);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let stale = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((stale.proof_count, stale.local_count), (2, 3), "premissa");
        assert!(!stale.matches, "premissa: o resumo emitido está atrasado");

        let reply = emitter.reemit_after_revoke(&mut chat, &identity, now);

        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (3, 3), "{reply}");
        assert!(report.matches);
        assert_eq!(report.issued_at, now + 1, "{reply}");
        assert_eq!(emitter.last_issued, Some(now + 1));
        assert!(reply.starts_with("(prova de frescor emitida"), "{reply}");
        assert!(reply.contains("resumo de 3 tombstone(s)"), "{reply}");
    }

    /// Se a reemissão não vale (o store já guarda uma prova melhor, o `NotKept`), a linha NÃO diz que a prova
    /// foi emitida: diz que o tombstone ficou gravado e que a prova não foi renovada, e a prova guardada
    /// continua a velha, sem o tombstone novo.
    #[tokio::test]
    async fn a_reemit_the_store_does_not_keep_says_the_proof_was_not_renewed() {
        let identity = primary();
        let mut chat = chat_with_the_store_ahead(&identity);
        let ahead = stored_issued_at(&chat, &identity);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let mut emitter = Emitter::default();

        let reply = emitter.reemit_after_revoke(&mut chat, &identity, clock(20));

        assert!(reply.starts_with("(a revogação está gravada"), "{reply}");
        assert!(reply.contains("NÃO foi renovada"), "{reply}");
        assert!(reply.contains("o store já guarda"), "{reply}");
        assert!(!reply.contains("emitida"), "{reply}");
        assert!(
            !reply.contains(") ("),
            "um parêntese só, sem '(...) (...)': {reply}"
        );
        assert!(
            !reply.contains("; ("),
            "a linha da falha entra sem o seu parêntese de abertura: {reply}"
        );
        assert_eq!(emitter.last_issued, None);
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!(report.issued_at, ahead);
        assert_eq!((report.proof_count, report.local_count), (0, 1));
    }

    /// A trava do `/freshness` digitado, pela função pura: quanto falta, nos limites exatos de 14 e 15 s.
    /// Cada linha: (última emissão digitada, agora, falta).
    #[test]
    fn the_manual_gap_waits_the_time_left_until_exactly_15_seconds() {
        assert_eq!(MANUAL_GAP_SECS, 15);
        let cases = [
            (None, 1_000, None),
            (Some(1_000), 1_000, Some(15)),
            (Some(1_000), 1_001, Some(14)),
            (Some(1_000), 1_005, Some(10)),
            (Some(1_000), 1_014, Some(1)),
            (Some(1_000), 1_015, None),
            (Some(1_000), 1_016, None),
            (Some(1_000), 999, None),
        ];
        let mut failed = Vec::new();
        for (last, now, want) in cases {
            let got = manual_wait(last, now);
            if got != want {
                failed.push(format!(
                    "última {last:?}, agora {now}: esperava {want:?}, deu {got:?}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// `/freshness` digitado duas vezes: dentro de 15 s a 2ª recusa com o tempo que falta e NÃO emite (a prova
    /// guardada e o `last_issued` seguem os da 1ª), e uma recusa não recomeça a contagem: aos 14 s da 1ª ainda
    /// faltava 1 s, e aos 15 s emite.
    #[tokio::test]
    async fn a_second_manual_freshness_within_15_seconds_is_refused_with_the_time_left() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let now = clock(70);
        let first = emitter.emit_manual(&mut chat, &identity, now);
        assert!(first.contains("emitida"), "controle: a 1ª emite: {first}");

        let at_5 = emitter.emit_manual(&mut chat, &identity, now + 5);

        assert!(at_5.starts_with("(/freshness recusado"), "{at_5}");
        assert!(at_5.contains("espere mais 10 s"), "{at_5}");
        assert!(!at_5.contains("emitida"), "{at_5}");
        assert_eq!(stored_issued_at(&chat, &identity), now);
        assert_eq!(emitter.last_issued, Some(now));

        let at_14 = emitter.emit_manual(&mut chat, &identity, now + 14);
        assert!(at_14.contains("espere mais 1 s"), "{at_14}");
        assert_eq!(stored_issued_at(&chat, &identity), now);

        let at_15 = emitter.emit_manual(&mut chat, &identity, now + 15);
        assert!(at_15.contains("emitida"), "{at_15}");
        assert_eq!(stored_issued_at(&chat, &identity), now + 15);
    }

    /// A reemissão depois do `/revoke` não passa pela trava (emite a 6 s do `/freshness` digitado) e também não
    /// a move: o `/freshness` seguinte conta os 15 s da emissão DIGITADA (aos 14 s ainda falta 1 s; com a
    /// reemissão contando, faltariam 7 s).
    #[tokio::test]
    async fn the_revoke_reemit_is_not_held_by_the_manual_gap_and_does_not_move_it() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        let now = clock(70);
        emitter.emit_manual(&mut chat, &identity, now);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();

        let reemit = emitter.reemit_after_revoke(&mut chat, &identity, now + 6);

        assert!(reemit.starts_with("(prova de frescor emitida"), "{reemit}");
        assert_eq!(stored_issued_at(&chat, &identity), now + 6);
        let at_14 = emitter.emit_manual(&mut chat, &identity, now + 14);
        assert!(at_14.contains("espere mais 1 s"), "{at_14}");
        let at_15 = emitter.emit_manual(&mut chat, &identity, now + 15);
        assert!(at_15.contains("emitida"), "{at_15}");
        assert_eq!(stored_issued_at(&chat, &identity), now + 15);
    }

    /// `/revoke` do MESMO device duas vezes (o `Chat` devolve `Ok` também para tombstone já gravado): a 1ª
    /// reemite (2 tombstones: um de outro device e este), a 2ª NÃO reemite e o texto diz por quê, e a prova
    /// guardada e o `last_issued` seguem os da 1ª. Um `/revoke` de um device NOVO depois volta a reemitir
    /// (o resumo passa a 3), o que prova que a comparação é por contagem e não "nunca reemite".
    #[tokio::test]
    async fn a_repeated_revoke_of_the_same_device_emits_one_proof_only() {
        let identity = primary();
        let LocalIdentity::Primary(authority) = &identity else {
            panic!("só o primário assina aqui");
        };
        let mut chat = chat_of(&identity);
        let mut emitter = Emitter::default();
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let device = DeviceKey::generate();
        let certificate = authority
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        let revocation = authority.revoke_device(&certificate, 2).unwrap();
        let now = clock(50);

        let first = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation, now)
            .unwrap();

        assert!(first.starts_with("(prova de frescor emitida"), "{first}");
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (2, 2));
        assert_eq!(report.issued_at, now);

        let second = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation, now + 1)
            .unwrap();

        assert!(second.contains("já estava gravado"), "{second}");
        assert!(second.contains("não foi reemitida"), "{second}");
        assert!(second.contains("já cobre o resumo"), "{second}");
        assert!(second.contains("a quem está conectado"), "{second}");
        assert!(!second.starts_with("(prova de frescor emitida"), "{second}");
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (2, 2));
        assert_eq!(report.issued_at, now, "nenhuma prova nova");
        assert_eq!(emitter.last_issued, Some(now));

        let third = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation_by(&identity), now + 2)
            .unwrap();

        assert!(third.starts_with("(prova de frescor emitida"), "{third}");
        assert!(third.contains("resumo de 3 tombstone(s)"), "{third}");
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (3, 3));
        assert_eq!(report.issued_at, now + 2);
    }

    /// O `/revoke` cuja reemissão FALHOU (o store tinha uma prova à frente, `NotKept`) deixa a prova guardada
    /// sem o tombstone. Com o relógio já passando da prova guardada, repetir o `/revoke` do MESMO device
    /// (o `Chat` devolve `Ok`, a contagem de tombstones não cresce) tem de reemitir, com o resumo que conta
    /// os 2 tombstones, e a resposta não pode dizer "já estava gravado" nem que a prova já cobre o resumo.
    #[tokio::test]
    async fn repeating_a_revoke_after_a_failed_reemit_emits_the_proof_with_the_tombstone() {
        let identity = primary();
        let LocalIdentity::Primary(authority) = &identity else {
            panic!("só o primário assina aqui");
        };
        let mut chat = chat_with_the_store_ahead(&identity);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let device = DeviceKey::generate();
        let certificate = authority
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        let revocation = authority.revoke_device(&certificate, 2).unwrap();
        let mut emitter = Emitter::default();
        let base = clock(0);

        let failed = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation, base + 20)
            .unwrap();

        assert!(failed.contains("NÃO foi renovada"), "{failed}");
        let stale = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((stale.proof_count, stale.local_count), (0, 2), "premissa");
        assert!(
            !stale.matches,
            "premissa: a prova guardada não tem o tombstone"
        );

        let again = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation, base + 70)
            .unwrap();

        assert!(again.starts_with("(prova de frescor emitida"), "{again}");
        assert!(!again.contains("já estava gravado"), "{again}");
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (2, 2), "{again}");
        assert!(report.matches);
        assert_eq!(report.issued_at, base + 70);
    }

    /// Sem nenhuma prova guardada (a emissão ao subir falhou, por exemplo), um `/revoke` de um tombstone que o
    /// store já conhecia também reemite: não há prova que "já cubra" o resumo.
    #[tokio::test]
    async fn a_revoke_with_no_proof_stored_emits_even_if_the_tombstone_was_already_known() {
        let identity = primary();
        let LocalIdentity::Primary(authority) = &identity else {
            panic!("só o primário assina aqui");
        };
        let mut chat = chat_of(&identity);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let device = DeviceKey::generate();
        let certificate = authority
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        let revocation = authority.revoke_device(&certificate, 2).unwrap();
        chat.broadcast_revocation(&revocation).unwrap();
        assert!(
            chat.freshness_of(&identity.id()).unwrap().is_none(),
            "premissa: nenhuma prova guardada"
        );
        let mut emitter = Emitter::default();
        let now = clock(50);

        let reply = emitter
            .revoke_and_reemit(&mut chat, &identity, &revocation, now)
            .unwrap();

        assert!(reply.starts_with("(prova de frescor emitida"), "{reply}");
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (2, 2), "{reply}");
        assert_eq!(report.issued_at, now);
    }

    /// A linha de falha entra no prefixo sem o seu parêntese de abertura; se ela não o tiver, o prefixo fecha o
    /// parêntese mesmo assim, e a linha final fica balanceada nos dois casos.
    #[test]
    fn the_not_renewed_prefix_is_balanced_whether_or_not_the_failure_line_has_parentheses() {
        for failure in ["(com parênteses (e um aninhado))", "sem parênteses"] {
            let reply = not_renewed_reply(failure);

            let opens = reply.matches('(').count();
            let closes = reply.matches(')').count();
            assert_eq!(opens, closes, "{failure:?} deu {reply}");
            assert!(reply.starts_with("(a revogação está gravada"), "{reply}");
            assert!(reply.ends_with(')'), "{reply}");
            assert!(!reply.contains("; ("), "{reply}");
        }
    }

    /// Uma tentativa de `/freshness` que FALHA (o store já guarda uma prova à frente: `NotKept`) não começa a
    /// contar o intervalo: 11 s depois, uma que emite de verdade não é recusada. Com o relógio do cenário
    /// fixo em `base`, a falha é em `base + 90` (a prova guardada é de `base + 100`) e a emissão em
    /// `base + 101`.
    #[tokio::test]
    async fn a_manual_attempt_that_fails_does_not_start_the_gap() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let base = clock(0);
        let ahead = Emitter::default().emit(&mut chat, &identity, base + 100);
        assert!(ahead.contains("emitida"), "controle: {ahead}");
        let mut emitter = Emitter::default();

        let failed = emitter.emit_manual(&mut chat, &identity, base + 90);

        assert!(failed.starts_with("(não emiti"), "{failed}");
        assert_eq!(emitter.last_issued, None);
        let ok = emitter.emit_manual(&mut chat, &identity, base + 101);
        assert!(ok.contains("emitida"), "{ok}");
        assert!(!ok.contains("recusado"), "{ok}");
        assert_eq!(stored_issued_at(&chat, &identity), base + 101);
    }

    /// O texto do relógio atrás com um atraso grande (a função pura): o atraso e quanto esperar
    /// (`atraso - 299`), e não só o caso de 300 s.
    #[test]
    fn the_clock_behind_text_says_how_long_to_wait_for_a_big_lag() {
        let reply = clock_behind_reply(3_600);

        assert!(reply.contains("3600 s atrás da última prova"), "{reply}");
        assert!(reply.contains("espere 3301 s"), "{reply}");
    }

    /// A reemissão depois do `/revoke` que NÃO emitiu guarda a linha da falha: o tique do timer, com a mesma
    /// falha, não a repete.
    #[tokio::test]
    async fn a_reemit_that_did_not_emit_remembers_the_failure_so_the_timer_does_not_repeat_it() {
        let identity = primary();
        let mut chat = chat_with_the_store_ahead(&identity);
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let mut emitter = Emitter::default();
        let now = clock(20);

        let reply = emitter.reemit_after_revoke(&mut chat, &identity, now);

        assert!(reply.contains("NÃO foi renovada"), "{reply}");
        let remembered = emitter.last_message.clone().expect("a falha foi lembrada");
        assert!(remembered.starts_with("(não emiti"), "{remembered}");
        assert_eq!(emitter.emit_if_due(&mut chat, &identity, now + 1), None);
    }

    /// O texto do `NotKept` só promete a tentativa sozinha a cada 10 min quando nada foi emitido nesta
    /// execução (`last_issued == None`: `due` é sempre verdadeiro). Com um `last_issued`, o `due` só vale 24 h
    /// depois dele, e o texto diz isso em vez de prometer os 10 min.
    #[tokio::test]
    async fn the_not_kept_text_promises_the_automatic_retry_only_when_nothing_was_emitted() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let base = clock(0);
        let mut emitter = Emitter::default();
        let first = emitter.emit(&mut chat, &identity, base - 1_000);
        assert!(first.contains("emitida"), "controle: {first}");
        let ahead = Emitter::default().emit(&mut chat, &identity, base + 60);
        assert!(ahead.contains("emitida"), "controle: {ahead}");

        let with_last = emitter.emit(&mut chat, &identity, base - 500);

        assert!(with_last.starts_with("(não emiti"), "{with_last}");
        assert_eq!(emitter.last_issued, Some(base - 1_000));
        assert!(
            with_last.contains("24 h depois da última prova"),
            "{with_last}"
        );
        assert!(!with_last.contains("a cada 10 min"), "{with_last}");
        assert!(with_last.contains("/freshness"), "{with_last}");

        let without_last = Emitter::default().emit(&mut chat, &identity, base - 500);
        assert!(
            without_last.contains("tenta de novo sozinho a cada 10 min"),
            "{without_last}"
        );
    }

    // --- 4e: aviso de prova vencida ou atrasada ---

    /// Um relatório à mão (a função pura não lê o store).
    fn report(
        expired: bool,
        matches: bool,
        proof_count: u32,
        local_count: u32,
        not_after: u64,
    ) -> FreshnessReport {
        FreshnessReport {
            issued_at: 1,
            not_after,
            expired,
            proof_count,
            local_count,
            matches,
        }
    }

    /// O pé da prova: vencida manda (com a prova vencida e o primário parado, `matches` pode ficar `false` para
    /// sempre, então não diz nada de tombstone); válida com o resumo diferente e a prova contando tantos
    /// tombstones quanto eu, ou mais, é `Behind`; a prova contando menos que eu é ambígua e fica `Ok`.
    /// Cada linha: (vencida, bate, na prova, aqui, esperado).
    #[test]
    fn the_standing_is_expired_first_then_behind_only_when_the_proof_counts_as_many_or_more() {
        let cases = [
            (false, true, 2, 2, Standing::Ok),
            (false, false, 2, 2, Standing::Behind),
            (false, false, 3, 2, Standing::Behind),
            (false, false, 1, 2, Standing::Ok),
            (true, true, 2, 2, Standing::Expired),
            (true, false, 3, 2, Standing::Expired),
            (true, false, 1, 2, Standing::Expired),
            (true, false, 2, 2, Standing::Expired),
        ];
        let mut failed = Vec::new();
        for (expired, matches, proof, local, expected) in cases {
            let got = standing_of(&report(expired, matches, proof, local, 10));
            if got != expected {
                failed.push(format!(
                    "vencida {expired}, bate {matches}, prova {proof}, aqui {local}: esperava {expected:?}, deu {got:?}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Dias inteiros desde o vencimento (`not_after`), arredondando para baixo, e relógio atrás não estoura.
    /// Cada linha: (not_after, agora, dias).
    #[test]
    fn the_days_since_expiry_are_whole_days_rounded_down() {
        let cases = [
            (1_000, 1_000, 0),
            (1_000, 1_000 + 86_399, 0),
            (1_000, 1_000 + 86_400, 1),
            (1_000, 1_000 + 3 * 86_400 + 5, 3),
            (1_000, 500, 0),
        ];
        let mut failed = Vec::new();
        for (not_after, now, expected) in cases {
            let got = days_expired(not_after, now);
            if got != expected {
                failed.push(format!(
                    "not_after {not_after}, agora {now}: esperava {expected}, deu {got}"
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// O texto diz o fato (a prova que EU guardo venceu, há quanto), que nada foi bloqueado e o que o faz
    /// sumir (o primário, com o kin aberto, mandar uma prova nova). Cada linha: (dias, trecho de tempo).
    #[test]
    fn the_expired_notice_says_how_long_what_was_not_blocked_and_what_makes_it_go_away() {
        let cases = [(0, "há menos de 1 dia"), (1, "há 1 dia"), (3, "há 3 dias")];
        let mut failed = Vec::new();
        for (days, when) in cases {
            let notice = expired_notice("IdBase58", days, false);
            if !(notice.contains("IdBase58") && notice.contains(when)) {
                failed.push(format!("{days} dias: {notice}"));
            }
            if days == 1 && notice.contains("há 1 dias") {
                failed.push(format!("plural errado: {notice}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
        let notice = expired_notice("IdBase58", 3, false);
        assert!(notice.contains("venceu"), "{notice}");
        assert!(notice.contains("guardo"), "{notice}");
        assert!(notice.contains("nada foi bloqueado"), "{notice}");
        assert!(notice.contains("primário"), "{notice}");
        assert!(notice.contains("aberto"), "{notice}");
        assert!(notice.contains("24 h"), "{notice}");
        assert!(notice.contains("me aceitando"), "{notice}");
        assert!(
            !notice.contains("/untrust"),
            "para a identidade própria o /untrust é recusado: {notice}"
        );
        assert!(notice.contains("relógio deste computador"), "{notice}");
    }

    #[test]
    fn the_behind_notice_says_a_tombstone_is_missing_here_and_what_makes_it_go_away() {
        let notice = behind_notice("IdBase58");
        assert!(notice.contains("IdBase58"), "{notice}");
        assert!(notice.contains("ao menos um tombstone"), "{notice}");
        assert!(notice.contains("ainda não tem"), "{notice}");
        assert!(notice.contains("nada foi bloqueado"), "{notice}");
        assert!(notice.contains("push ou reenvio"), "{notice}");
        assert!(notice.contains("lotes de 4"), "{notice}");
        assert!(notice.contains("mais de uma vez"), "{notice}");
        assert!(!notice.contains("venceu"), "{notice}");
    }

    #[test]
    fn the_unreadable_notice_says_the_reason_and_that_there_is_no_expiry_warning() {
        let notice = unreadable_notice("IdBase58", "relógio do sistema em 0", false);
        // Texto inteiro: a identidade PRÓPRIA nunca é barrada, então não promete bloqueio.
        assert_eq!(
            notice,
            "(não consegui ler a prova de frescor ou os tombstones de IdBase58: relógio do sistema em 0; \
             sem aviso de vencimento para ela até a leitura voltar)"
        );
    }

    /// P30 4f: o aviso de leitura falha de um CONTATO diz que, se a prova que guardo dele já estiver vencida e
    /// legível, a barra vale mesmo sem aviso de vencimento. Condicional de propósito: o mesmo texto cobre a prova
    /// ilegível (fail-open, não barra) e o tombstone ilegível (barra se a prova vencida é legível). Não pode dizer
    /// "venceu": o helper `run` dos testes classifica a linha por esse termo.
    #[test]
    fn the_unreadable_notice_of_a_contact_says_an_expired_readable_proof_still_blocks() {
        let notice = unreadable_notice("IdBase58", "leitura falhou", true);
        assert_eq!(
            notice,
            "(não consegui ler a prova de frescor ou os tombstones de IdBase58: leitura falhou; \
             sem aviso de vencimento para ela até a leitura voltar. Se a prova que guardo dela estiver \
             vencida e eu conseguir lê-la, as mensagens dela são descartadas e o que eu enviar a ela é \
             recusado, mesmo sem aviso de vencimento. Para sair do bloqueio sem esperar, \
             `/forget-proof IdBase58` apaga a prova que guardo dessa identidade; o custo: até chegar uma prova \
             nova o frescor dela não é conferido, e uma prova de uma autoridade que ela já trocou volta a ser \
             aceita, mesmo recém-emitida por quem ainda tenha a chave antiga, e pode voltar a ganhar da prova \
             nova do primário no rank)"
        );
        assert!(!notice.contains("venceu"), "{notice}");
    }

    /// P30 4f: o `Warned` liga a ressalva só para o contato: a leitura falha da identidade PRÓPRIA sai sem ela, a
    /// de qualquer outra (e a de um `Warned` que não sabe a própria) sai com ela.
    #[test]
    fn the_warned_gives_the_unreadable_caveat_to_a_contact_and_not_to_the_own_identity() {
        let (own, contact) = (primary().id(), primary().id());
        let mut warned = Warned::for_identity(own.clone());

        let own_line = warned.check(&own, Err("boom".into()), 100).unwrap();
        let contact_line = warned.check(&contact, Err("boom".into()), 100).unwrap();
        let unknown = Warned::default()
            .check(&own, Err("boom".into()), 100)
            .unwrap();

        assert!(!own_line.contains("descartadas"), "{own_line}");
        assert!(contact_line.contains("descartadas"), "{contact_line}");
        assert!(unknown.contains("descartadas"), "{unknown}");
    }

    /// P30 4f: o aviso de vencida de um CONTATO diz o que é barrado (descarta o que ele manda, recusa o que se
    /// envia, nada apagado) e o que faz voltar; o da identidade PRÓPRIA continua dizendo que nada foi bloqueado,
    /// porque ela nunca é barrada.
    #[test]
    fn the_expired_notice_of_a_contact_says_what_is_blocked_and_the_own_one_does_not() {
        let contact = expired_notice("IdBase58", 3, true);
        for part in [
            "venceu",
            "descarto",
            "recuso",
            "entregue",
            "não foram apagadas",
            "primário",
            "me aceitando",
            "24 h",
            "relógio deste computador",
        ] {
            assert!(contact.contains(part), "falta {part:?}: {contact}");
        }
        assert!(!contact.contains("nada foi bloqueado"), "{contact}");
        assert!(!contact.contains("/untrust"), "{contact}");
        for part in ["/forget-proof IdBase58", FORGET_PROOF_COST] {
            assert!(contact.contains(part), "falta {part:?}: {contact}");
        }

        let own = expired_notice("IdBase58", 3, false);
        assert!(own.contains("nada foi bloqueado"), "{own}");
        assert!(
            !own.contains("/forget-proof"),
            "recusado para a própria: {own}"
        );
        assert!(
            !own.contains("descarto") && !own.contains("recuso"),
            "{own}"
        );
    }

    /// P30 4f: o `Warned` sabe qual é a identidade própria: a vencida dela sai sem a barra, a de qualquer outra
    /// (e a de um `Warned` que não sabe a própria) sai com ela.
    #[test]
    fn the_warned_says_blocked_for_a_contact_and_not_blocked_for_the_own_identity() {
        let (own, contact) = (primary().id(), primary().id());
        let mut warned = Warned::for_identity(own.clone());

        let own_line = warned.check(&own, expired(), 10 + 3 * 86_400).unwrap();
        let contact_line = warned.check(&contact, expired(), 10 + 3 * 86_400).unwrap();

        assert!(own_line.contains("nada foi bloqueado"), "{own_line}");
        assert!(contact_line.contains("descarto"), "{contact_line}");
        let unknown = Warned::default()
            .check(&own, expired(), 10 + 3 * 86_400)
            .unwrap();
        assert!(unknown.contains("descarto"), "{unknown}");
    }

    /// P30 4f: a linha do descarte diz quem, o que se perde, o que também é recusado e o que faz voltar.
    #[test]
    fn the_message_blocked_notice_says_what_was_lost_and_what_brings_it_back() {
        let notice = message_blocked_notice("PeerX", "IdBase58");
        for part in [
            "PeerX",
            "IdBase58",
            "descartei",
            "venceu",
            "confira se ele está certo",
            "entregue",
            "pode não ser reenviada",
            "recusado",
            "não foi apagada",
            "primário",
            "me aceitando",
            "device pareado",
            "/forget-proof IdBase58",
            FORGET_PROOF_COST,
            "uma vez por conexão",
        ] {
            assert!(notice.contains(part), "falta {part:?}: {notice}");
        }
        assert!(!notice.contains("nada no app resolve"), "{notice}");
    }

    /// P41 a: a resposta do `/forget-proof` diz o que foi apagado (sem afirmar que havia prova), o que ficou e o
    /// custo; a da identidade própria diz por que não há o que levantar.
    #[test]
    fn the_forget_proof_reply_says_what_was_erased_what_stayed_and_the_cost() {
        let done = forget_proof_done("IdBase58");
        for part in [
            "IdBase58",
            "se havia",
            "tombstones ficaram",
            "Se ela estava barrada, o bloqueio caiu",
            "tombstone faltando somem",
            FORGET_PROOF_COST,
            "mesmo recém-emitida",
            "voltar a ganhar da prova nova do primário",
        ] {
            assert!(done.contains(part), "falta {part:?}: {done}");
        }
        assert!(
            FORGET_PROOF_USAGE.contains("/forget-proof <prefixo>")
                && FORGET_PROOF_USAGE.contains("não se desfaz"),
            "{FORGET_PROOF_USAGE}"
        );
        assert!(
            FORGET_PROOF_OWN.contains("nunca é barrada"),
            "{FORGET_PROOF_OWN}"
        );
    }

    // --- `/proofs` (P41): a idade das provas guardadas ---

    /// A duração na tela: dias (com horas se sobrar), horas (com minutos se sobrar), minutos, ou "menos de 1
    /// min". Com dias, os minutos não aparecem. Cada linha: (segundos, esperado). Os limites 59/60,
    /// 3599/3600 e 86399/86400 e um valor com dias e minutos (os minutos somem) estão na tabela.
    #[test]
    fn the_age_is_days_hours_minutes_or_less_than_a_minute() {
        let cases = [
            (0, "menos de 1 min"),
            (59, "menos de 1 min"),
            (60, "1 min"),
            (3_599, "59 min"),
            (3_600, "1 h"),
            (3_660, "1 h 1 min"),
            (86_399, "23 h 59 min"),
            (86_400, "1 d"),
            (90_000, "1 d 1 h"),
            (90_060, "1 d 1 h"),
            (86_460, "1 d"),
            (7 * 86_400, "7 d"),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter(|(secs, want)| format_age(*secs) != *want)
            .map(|(secs, want)| {
                format!("{secs} s: esperado {want:?}, veio {:?}", format_age(*secs))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    const NOW: u64 = 1_800_000_000;

    /// Uma prova com a validade de 7 dias (`TTL_SECS`) emitida `age` segundos antes de `NOW`.
    fn aged(age: u64) -> Result<Option<FreshnessReport>, String> {
        let issued_at = NOW - age;
        let not_after = issued_at + 7 * 86_400;
        Ok(Some(FreshnessReport {
            issued_at,
            not_after,
            expired: NOW >= not_after,
            proof_count: 0,
            local_count: 0,
            matches: true,
        }))
    }

    /// Uma linha por identidade distinta, a própria primeiro e marcada, depois a dos contatos na ordem em que
    /// aparecem; a repetida (`met` tem uma entrada por device) sai uma vez e a própria dentro de `met` também.
    /// Cada caso: válida (idade e quanto falta), vencida (há quanto tempo e a idade), sem prova ou não aceita,
    /// e erro de leitura. Valores: 1 d 2 h = 93 600 s; vence em 7 d − 1 d 2 h = 5 d 22 h; vencida há 2 d 1 h
    /// quando a idade é 9 d 1 h = 781 200 s.
    #[test]
    fn the_proofs_report_has_one_line_per_distinct_identity_with_the_age_of_the_stored_proof() {
        let (own, fresh, stale, none, broken) = (
            primary().id(),
            primary().id(),
            primary().id(),
            primary().id(),
            primary().id(),
        );
        let seen = [
            fresh.clone(),
            stale.clone(),
            fresh.clone(),
            own.clone(),
            none.clone(),
            broken.clone(),
        ];
        let mut reads = 0;
        let lines = proofs_report(seen.iter(), &own, NOW, |id| {
            reads += 1;
            if *id == own {
                aged(3 * 3_600)
            } else if *id == fresh {
                aged(93_600)
            } else if *id == stale {
                aged(781_200)
            } else if *id == none {
                Ok(None)
            } else {
                Err("boom".into())
            }
        });

        assert_eq!(reads, 5, "uma leitura por identidade distinta");
        assert_eq!(
            lines[1..],
            [
                format!(
                    "{} (a sua): emitida há 3 h, vence em 6 d 21 h",
                    own.to_base58()
                ),
                format!(
                    "{}: emitida há 1 d 2 h, vence em 5 d 22 h",
                    fresh.to_base58()
                ),
                format!(
                    "{}: venceu há 2 d 1 h (emitida há 9 d 1 h)",
                    stale.to_base58()
                ),
                format!(
                    "{}: sem prova guardada (ou identidade não aceita)",
                    none.to_base58()
                ),
                format!(
                    "{}: não consegui ler a prova de frescor ou os tombstones: boom",
                    broken.to_base58()
                ),
            ]
        );
        assert!(
            lines[0]
                .contains("idade bem maior que isso quer dizer que não guardei prova mais nova")
                && lines[0].contains("device pareado, que não entrega prova")
                && lines[0].contains("ele não me aceitar")
                && lines[0].contains("perder no rank")
                && lines[0].contains("cada 24 h (conferido a cada 10 min)")
                && lines[0].contains("a linha \"a sua\" é a prova que ele mesmo emitiu"),
            "{}",
            lines[0]
        );
    }

    /// Só a **formatação** nos dois lados do limite (o `>=` do `expired` está em `FreshnessReport::of`, coberto
    /// no `chat`): com `expired` dado, `not_after == agora` sai "venceu há menos de 1 min" e um segundo antes
    /// "vence em menos de 1 min"; `issued_at` no futuro
    /// (relógio atrasado, até o teto de 5 min do `verify_at`) não estoura a conta. A própria sem prova não
    /// diz "identidade não aceita": ela é sempre aceita.
    #[test]
    fn the_proofs_report_formats_the_boundary_a_future_issue_and_an_own_identity_without_proof() {
        let (own, other) = (primary().id(), primary().id());
        let at = |issued_at: u64, not_after: u64, expired: bool| {
            Ok(Some(FreshnessReport {
                issued_at,
                not_after,
                expired,
                proof_count: 0,
                local_count: 0,
                matches: true,
            }))
        };
        let lines = proofs_report([&other], &own, NOW, |id| {
            if *id == own {
                Ok(None)
            } else {
                at(NOW + 120, NOW + 120 + 7 * 86_400, false)
            }
        });
        assert_eq!(
            lines[1..],
            [
                format!("{} (a sua): sem prova guardada", own.to_base58()),
                format!(
                    "{}: emitida há menos de 1 min, vence em 7 d",
                    other.to_base58()
                ),
            ]
        );

        let edge = |not_after: u64, expired: bool| {
            proofs_report([&other], &own, NOW, |id| {
                if *id == own {
                    Ok(None)
                } else {
                    at(not_after - 7 * 86_400, not_after, expired)
                }
            })[2]
                .clone()
        };
        assert_eq!(
            edge(NOW, true),
            format!(
                "{}: venceu há menos de 1 min (emitida há 7 d)",
                other.to_base58()
            )
        );
        assert_eq!(
            edge(NOW + 1, false),
            format!(
                "{}: emitida há 6 d 23 h, vence em menos de 1 min",
                other.to_base58()
            )
        );
    }

    /// Relógio em 0: uma linha só, sem leitura (a idade não existe).
    #[test]
    fn the_proofs_report_with_a_broken_clock_says_so_and_reads_nothing() {
        let own = primary().id();
        let other = primary().id();
        let mut reads = 0;

        let lines = proofs_report([&other], &own, 0, |_| {
            reads += 1;
            Ok(None)
        });

        assert_eq!(reads, 0);
        assert_eq!(
            lines,
            ["(o relógio do sistema devolveu 0: não dá para calcular a idade das provas)"]
        );
    }

    fn expired() -> Result<Option<FreshnessReport>, String> {
        Ok(Some(report(true, false, 2, 2, 10)))
    }

    fn behind() -> Result<Option<FreshnessReport>, String> {
        Ok(Some(report(false, false, 2, 2, 10)))
    }

    fn in_sync() -> Result<Option<FreshnessReport>, String> {
        Ok(Some(report(false, true, 2, 2, 10)))
    }

    fn broken() -> Result<Option<FreshnessReport>, String> {
        Err("leitura falhou".into())
    }

    /// Roda uma sequência de leituras pela mesma identidade e diz, para cada uma, que aviso saiu
    /// (`E` vencida, `B` atrasada, `U` ilegível, `-` nada).
    fn run(readings: Vec<Result<Option<FreshnessReport>, String>>) -> String {
        let id = primary().id();
        let mut warned = Warned::default();
        let mut out = String::new();
        for reading in readings {
            let letter = match warned.check(&id, reading, 10 + 3 * 86_400) {
                None => '-',
                Some(line) if line.contains("venceu") => 'E',
                Some(line) if line.contains("ainda não tem") => 'B',
                Some(line) if line.contains("leitura falhou") => 'U',
                Some(line) => panic!("linha inesperada: {line}"),
            };
            out.push(letter);
        }
        out
    }

    /// A marca é por identidade e por ESTADO: avisa na transição, não repete o mesmo estado, volta a avisar se
    /// a prova sai do estado e piora de novo. Cada linha: (leituras, o que saiu).
    #[test]
    fn a_warning_is_printed_once_per_state_and_again_after_the_state_clears() {
        let cases = [
            (vec![expired(), expired(), expired()], "E--"),
            (vec![behind(), behind()], "B-"),
            (vec![in_sync(), in_sync()], "--"),
            (vec![expired(), in_sync(), expired()], "E-E"),
            (vec![behind(), in_sync(), behind()], "B-B"),
            (vec![expired(), behind()], "EB"),
            (vec![behind(), expired()], "BE"),
            (vec![expired(), behind(), behind(), expired()], "EB-E"),
        ];
        let mut failed = Vec::new();
        for (readings, expected) in cases {
            let label = format!("{readings:?}");
            let got = run(readings);
            if got != expected {
                failed.push(format!("{label}: esperava {expected}, deu {got}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Sem prova (ou identidade não confiável): silêncio, e a marca some, então a prova que aparece e vence
    /// depois avisa de novo.
    #[test]
    fn no_proof_is_silent_and_clears_the_mark() {
        assert_eq!(run(vec![Ok(None), Ok(None)]), "--");
        assert_eq!(run(vec![expired(), Ok(None), expired()]), "E-E");
    }

    /// Erro de leitura NÃO é "tudo certo": mantém a marca (a mesma prova vencida não reavisa depois de um
    /// erro), diz uma vez só que não deu para ler, e uma leitura boa limpa o "ilegível" (um 2º erro avisa de
    /// novo).
    #[test]
    fn a_failed_read_keeps_the_mark_says_so_once_and_a_good_read_clears_it() {
        let cases = [
            (vec![expired(), broken(), expired()], "EU-"),
            (vec![broken(), broken(), broken()], "U--"),
            (vec![broken(), in_sync(), broken()], "U-U"),
            (vec![broken(), Ok(None), broken()], "U-U"),
            (vec![broken(), expired()], "UE"),
        ];
        let mut failed = Vec::new();
        for (readings, expected) in cases {
            let label = format!("{readings:?}");
            let got = run(readings);
            if got != expected {
                failed.push(format!("{label}: esperava {expected}, deu {got}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// Duas identidades não dividem a marca.
    #[test]
    fn each_identity_has_its_own_mark() {
        let (a, b) = (primary().id(), primary().id());
        let mut warned = Warned::default();
        let first = warned.check(&a, expired(), 100);
        let other = warned.check(&b, expired(), 100);
        let again = warned.check(&a, expired(), 100);

        assert!(first.is_some_and(|l| l.contains(&a.to_base58())));
        assert!(other.is_some_and(|l| l.contains(&b.to_base58())));
        assert!(again.is_none());
    }

    /// A varredura passa o relógio dado a cada identidade (os dias saem dele) e devolve uma linha por
    /// identidade com aviso, não só a primeira. Cada leitura traz o `not_after` de 1_000; o relógio é 3 dias
    /// depois.
    #[test]
    fn the_sweep_uses_the_given_clock_for_every_identity() {
        let (a, b, c) = (primary().id(), primary().id(), primary().id());
        let mut warned = Warned::default();
        let now = 1_000 + 3 * 86_400;

        let lines = warned.check_all([&a, &b, &c], now, |id| {
            if *id == c {
                Ok(None)
            } else {
                Ok(Some(report(true, false, 0, 0, 1_000)))
            }
        });

        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(&a.to_base58()), "{lines:?}");
        assert!(lines[1].contains(&b.to_base58()), "{lines:?}");
        assert!(lines.iter().all(|l| l.contains("há 3 dias")), "{lines:?}");
    }

    /// `met` repete a identidade (um peer por device): a varredura lê cada identidade uma vez.
    #[test]
    fn the_sweep_reads_each_identity_once() {
        let (a, b) = (primary().id(), primary().id());
        let mut warned = Warned::default();
        let mut reads = Vec::new();

        warned.check_all([&a, &b, &a, &a, &b], 1_000, |id| {
            reads.push(id.to_base58());
            Ok(None)
        });

        assert_eq!(reads, vec![a.to_base58(), b.to_base58()]);
    }

    /// Relógio em 0: uma linha que diz isso (não "prova inválida" por identidade), nenhuma leitura, e só uma
    /// vez; quando o relógio volta, a varredura lê de novo, e um novo 0 diz outra vez.
    #[test]
    fn a_clock_at_zero_says_so_once_and_reads_nothing() {
        let (a, b) = (primary().id(), primary().id());
        let mut warned = Warned::default();
        let mut reads = 0;
        let mut sweep = |warned: &mut Warned, now: u64| {
            warned.check_all([&a, &b], now, |_| {
                reads += 1;
                Ok(None)
            })
        };

        let first = sweep(&mut warned, 0);
        let second = sweep(&mut warned, 0);

        assert_eq!(first, vec![clock_notice()]);
        assert!(second.is_empty(), "{second:?}");
        assert!(clock_notice().contains("relógio do sistema devolveu 0"));
        assert!(sweep(&mut warned, 1_000).is_empty());
        assert_eq!(sweep(&mut warned, 0), vec![clock_notice()]);
        assert_eq!(
            reads, 2,
            "só a varredura com relógio bom leu (2 identidades)"
        );
    }

    /// Com o relógio em 0 as marcas ficam como estão: a mesma prova vencida não reavisa quando o relógio
    /// volta, e o "ilegível" já dito também não.
    #[test]
    fn a_clock_at_zero_leaves_the_marks_as_they_are() {
        let (a, b) = (primary().id(), primary().id());
        let mut warned = Warned::default();
        let expired_a = |id: &IdentityId| if *id == a { expired() } else { broken() };

        let first = warned.check_all([&a, &b], 1_000, expired_a);
        let zero = warned.check_all([&a, &b], 0, expired_a);
        let third = warned.check_all([&a, &b], 1_000, expired_a);

        assert_eq!(first.len(), 2, "controle: {first:?}");
        assert_eq!(zero, vec![clock_notice()]);
        assert!(third.is_empty(), "as marcas tinham de continuar: {third:?}");
    }

    /// O texto da linha traz os dias contados com o relógio dado.
    #[test]
    fn the_expired_line_counts_the_days_from_the_proofs_not_after() {
        let id = primary().id();
        let mut warned = Warned::default();

        let now = 1_000 + 2 * 86_400 + 7;
        let line = warned
            .check(&id, Ok(Some(report(true, false, 0, 0, 1_000))), now)
            .unwrap();

        assert!(line.contains("há 2 dias"), "{line}");
        assert!(line.contains(&id.to_base58()), "{line}");
    }

    /// Ponta a ponta com um `Chat` de verdade: prova emitida agora, o resumo bate, nada a dizer; e identidade
    /// que o store não conhece, silêncio.
    #[tokio::test]
    async fn a_fresh_proof_and_an_unknown_identity_say_nothing_through_a_real_chat() {
        let identity = primary();
        let stranger = primary().id();
        let mut chat = chat_of(&identity);
        let reply = Emitter::default().emit(&mut chat, &identity, clock(0));
        assert!(
            reply.starts_with("(prova de frescor emitida"),
            "controle: {reply}"
        );
        let mut warned = Warned::default();

        let lines = warned.check_contacts(&chat, [&identity.id(), &stranger], crate::now_secs());

        assert!(lines.is_empty(), "{lines:?}");
    }

    /// Uma prova atrás da minha contagem (a de 2, eu com 3) é ambígua (`LocalAhead`): silêncio.
    #[tokio::test]
    async fn a_proof_that_counts_fewer_tombstones_than_mine_says_nothing_through_a_real_chat() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        for _ in 0..2 {
            chat.broadcast_revocation(&revocation_by(&identity))
                .unwrap();
        }
        Emitter::default().emit(&mut chat, &identity, clock(0));
        chat.broadcast_revocation(&revocation_by(&identity))
            .unwrap();
        let ahead = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert_eq!((ahead.proof_count, ahead.local_count), (2, 3), "premissa");
        assert!(!ahead.matches && !ahead.expired, "premissa");
        let mut warned = Warned::default();

        let lines = warned.check_contacts(&chat, [&identity.id()], crate::now_secs());

        assert!(lines.is_empty(), "{lines:?}");
    }

    /// Uma prova que vence de verdade (emitida há `TTL - 3` s, vence em 3 s; o teste espera 4 s, para o
    /// segundo truncado de `now_secs` e um CI lento não derrubarem o controle "ainda vale") vira a linha
    /// de vencida, e a linha traz o texto, uma vez só. É o único teste que usa tempo real: o relógio de
    /// `freshness_of` não é injetável.
    #[tokio::test]
    async fn a_proof_that_expires_in_a_real_chat_says_so_once() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let reply = Emitter::default().emit(&mut chat, &identity, crate::now_secs() - TTL_SECS + 3);
        assert!(
            reply.starts_with("(prova de frescor emitida"),
            "controle: {reply}"
        );
        let mut warned = Warned::default();
        let before = warned.check_contacts(&chat, [&identity.id()], crate::now_secs());
        assert!(before.is_empty(), "controle: ainda vale: {before:?}");

        tokio::time::sleep(Duration::from_secs(4)).await;
        let lines = warned.check_contacts(&chat, [&identity.id()], crate::now_secs());
        let again = warned.check_contacts(&chat, [&identity.id()], crate::now_secs());

        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("venceu há menos de 1 dia"), "{lines:?}");
        assert!(lines[0].contains(&identity.id().to_base58()), "{lines:?}");
        assert!(again.is_empty(), "{again:?}");
    }

    /// `check_contacts` repassa o `now` que recebe: os dias do texto saem dele, não do relógio do `Chat`
    /// (que só decide SE venceu). Com a prova vencida de verdade, `now = not_after + 3 dias` dá "há 3 dias";
    /// um `check_contacts` que ignorasse o `now` (passasse `1`, por exemplo) daria "há menos de 1 dia".
    #[tokio::test]
    async fn check_contacts_counts_the_days_from_the_clock_it_is_given() {
        let identity = primary();
        let mut chat = chat_of(&identity);
        let reply = Emitter::default().emit(&mut chat, &identity, crate::now_secs() - TTL_SECS + 3);
        assert!(
            reply.starts_with("(prova de frescor emitida"),
            "controle: {reply}"
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        let report = chat.freshness_of(&identity.id()).unwrap().unwrap();
        assert!(report.expired, "controle: a prova venceu: {report:?}");
        let mut warned = Warned::default();

        let lines = warned.check_contacts(&chat, [&identity.id()], report.not_after + 3 * 86_400);
        let again = warned.check_contacts(&chat, [&identity.id()], report.not_after + 3 * 86_400);

        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("venceu há 3 dias"), "{lines:?}");
        assert!(again.is_empty(), "{again:?}");
    }
}
