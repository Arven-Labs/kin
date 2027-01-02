use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kin_crypto::{Conversation, CryptoDevice, Decrypted, Error as CryptoError, Expected};
use kin_identity::{
    DbKey, DeviceCertificate, DeviceKey, DeviceRevocation, Freshness, IdentityId, IdentityProvider,
    InviteSigner, RevocationSummary,
};
use kin_transport::{Multiaddr, NatStatus, Node, NodeConfig, NodeEvent, PeerId, SendId};

use futures::StreamExt as _;
use futures::channel::mpsc::UnboundedReceiver;
use futures::future::{self, Either};
use futures::pin_mut;

use crate::invite::MAX_INVITE_TTL;
use crate::nostr::validate_peer_relays;
use crate::outbox::{EntryKind, Outbox, SeenKind};
use crate::payload::{HISTORY_CHUNK_BUDGET, HistoryItem, MAX_DECODED_HISTORY, Payload};
use crate::wire::{Envelope, Presence};
use crate::{DepositId, Mailbox, MailboxEvent};
use crate::{Error, HistoryEntry, Invite, LiveInvite, Message, MessageId};

/// O que o [`Chat`] avisa à aplicação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEvent {
    Listening(Multiaddr),
    /// Conexão de rede aberta; o handshake E2EE começa sozinho.
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    /// Uma tentativa de conexão falhou (endereço fora do ar, Peer ID diferente do esperado, relay
    /// sem reserva do destino, etc.).
    DialFailed {
        peer: Option<PeerId>,
        reason: String,
    },
    /// Por onde a conexão com o peer passa: direta ou via relay. Chega de novo quando o hole punching
    /// troca o relay por uma conexão direta (a conversa não precisa de novo handshake).
    Route {
        peer: PeerId,
        relayed: bool,
    },
    /// O AutoNAT mudou a avaliação de alcançabilidade deste nó.
    Nat(NatStatus),
    /// O relay aceitou a reserva: este nó é alcançável pelo endereço de circuito.
    RelayReserved {
        relay: PeerId,
    },
    /// A reserva num relay acabou; o nó já tenta o próximo candidato.
    RelayLost {
        relay: PeerId,
    },
    /// Resultado de uma tentativa de hole punching com o peer.
    HolePunch {
        peer: PeerId,
        result: Result<(), String>,
    },
    /// Chegou uma página do histórico de um irmão (P10a): `imported` linhas novas gravadas (as que já
    /// existiam não contam); `done` = não há mais nada a pedir a ele. Leia com `Chat::history`.
    HistorySynced {
        peer: PeerId,
        imported: usize,
        done: bool,
    },
    /// O teto do histórico começou a apagar linhas antigas da conversa com `contact` (P26a). Sai uma
    /// vez por contato desde que este `Chat` subiu: com o teto cheio, cada mensagem nova poda 1 linha, e
    /// um aviso por poda seria um por mensagem. Não diz quantas: depois deste aviso a poda segue
    /// calada. `limit` é o teto em vigor.
    HistoryPruned {
        contact: IdentityId,
        limit: usize,
    },
    /// Conversa E2EE pronta: já dá para enviar mensagens a este peer.
    ConversationReady {
        peer: PeerId,
        identity: IdentityId,
    },
    /// O outro lado perdeu o estado da conversa (P16) e ela foi **refeita** com ele: o grupo antigo foi
    /// descartado e um novo, com a mesma identidade, o substituiu. Chega antes do `ConversationReady` da
    /// conversa nova. O que eu enviei e deu `Delivered` antes de eu perceber a perda ficou perdido, **exceto**
    /// (ADR 0044) o que recebeu o ack com uma conexão extra do peer aberta: até 8 mensagens dos últimos 120 s são
    /// reenviadas pela conversa nova, sem um segundo `Delivered`.
    ConversationReset {
        peer: PeerId,
        /// A identidade do outro lado (a mesma da conversa antiga): quem a aplicação mostra ao usuário.
        identity: IdentityId,
    },
    /// P34: `peer` conectou, se apresentou (`Hello`) e o portão fechado ([`Chat::set_require_invite`]) **não
    /// o admitiu**: sem conversa, sem convite meu, sem `dial` com Peer ID, sem identidade aceita. Uma vez por
    /// conexão. É só local: nada é dito ao peer recusado (não vira oráculo do estado dos convites).
    NotAdmitted {
        peer: PeerId,
    },
    /// P41 (a): `peer` mandou uma prova de frescor de `identity` e eu **a ignorei** porque já guardo uma de rank
    /// **estritamente melhor** (rank `(created_at da autoridade, issued_at)` maior: autoridade com `created_at`
    /// maior, ou emitida depois). Não é a mesma prova de novo (o reenvio normal do primário não avisa nada).
    /// Uma vez por conexão e por peer (a marca é por peer, não por identidade, e só some ao desconectar), com
    /// teto; só local. **Limites:** um contato que reenvia uma prova antiga e ainda válida também o dispara
    /// (até ~4 por minuto por peer, a cota de `FRESHNESS_PER_WINDOW`); com a admissão aberta, 64 peers com
    /// prova antiga válida enchem o teto. O aviso só para quando a guardada some (`forget_freshness`): a de
    /// rank menor passa a gravar e o evento não sai mais, até uma de rank maior voltar a ser entregue.
    FreshnessNotKept {
        peer: PeerId,
        identity: IdentityId,
    },
    /// P41 (s): a prova de `identity` recebida de `peer` foi gravada **por cima de uma linha inválida ou
    /// ilegível** do banco (corrompida, de formato que este binário não lê, ou que decodifica mas não passa
    /// em `verify()`/no dono — P31 bb). Não diz se a prova que havia era melhor ou pior: não deu para
    /// confiar no que ela dizia. Só local.
    FreshnessRowReplaced {
        peer: PeerId,
        identity: IdentityId,
    },
    /// P30 4f: `peer` mandou uma **mensagem** de `identity` e eu **a descartei** porque a prova de frescor que
    /// guardo dessa identidade venceu pelo relógio deste computador. (A lista de devices dela também é
    /// descartada, mas em silêncio: o kin a manda sozinho a cada conexão. `Sent` e histórico só valem do meu
    /// irmão, que nunca é barrado.) Pelo envio direto o transporte já confirmou a entrega (`Delivered` do outro
    /// lado), então quem escreveu vê "entregue" e não reenvia; pela caixa postal a mensagem segue na outbox dele
    /// e pode chegar depois de uma prova nova. A conversa e a fila continuam; o que a faz voltar é uma prova
    /// nova **gravada**: uma prova de rank menor que a guardada (P41 a) não vale, e quem só alcança um device
    /// pareado (P41 n) não recebe prova. Uma vez por conexão e por peer, com teto; só local. Nada diz que a
    /// identidade foi comprometida.
    MessageBlockedByFreshness {
        peer: PeerId,
        identity: IdentityId,
    },
    /// P18 (d): `peer` chegou com um token vivo de um convite meu e a aprovação
    /// ([`Chat::set_require_approval`]) está ligada: a conversa **não** abre até [`Chat::approve`] (ou
    /// morre em [`Chat::deny`]). `identity` é a do certificado que o peer apresentou no `Hello`. Uma vez
    /// por conexão; só local (nada é dito ao peer).
    AdmissionRequested {
        peer: PeerId,
        identity: IdentityId,
    },
    /// Mensagem recebida e decifrada.
    Received {
        peer: PeerId,
        sender: IdentityId,
        message: Message,
    },
    /// Outro device meu enviou `message` a `to` (espelho multi-device, 3.5). Não é uma mensagem
    /// recebida: é uma mensagem **minha**, para mostrar na conversa com `to`. `peer` é o device irmão.
    SentElsewhere {
        peer: PeerId,
        to: IdentityId,
        message: Message,
    },
    /// A mensagem está na outbox esperando o peer: ele está offline ou o envio falhou. Sai sozinha
    /// quando ele conectar.
    Queued {
        peer: PeerId,
        message: MessageId,
    },
    /// A caixa postal aceitou a mensagem para o peer buscar depois. Não é entrega: a mensagem segue
    /// na outbox e também sai direto quando o peer conectar (ele deduplica).
    Deposited {
        peer: PeerId,
        message: MessageId,
    },
    /// Diagnóstico: um relay da caixa postal aceitou ou recusou um depósito (e por quê). Vem além de
    /// `Deposited`/`DepositFailed`, um por relay, e pode chegar depois do `Deposited`.
    MailboxRelay {
        relay: String,
        accepted: bool,
        reason: String,
    },
    /// Diagnóstico: um relay da caixa postal demorou a responder ao depósito. Não é falha: uma
    /// resposta tardia ainda conta, e o resultado final vem em `MailboxRelay`.
    MailboxRelaySlow {
        relay: String,
    },
    /// A caixa postal recusou o depósito; a mensagem continua na outbox e será depositada de novo
    /// no próximo envio ou conexão.
    DepositFailed {
        peer: PeerId,
        message: MessageId,
        reason: String,
    },
    /// O peer confirmou o recebimento.
    Delivered {
        peer: PeerId,
        message: MessageId,
    },
    /// O envio falhou; a aplicação decide se reenvia.
    SendFailed {
        peer: PeerId,
        message: Option<MessageId>,
        reason: String,
    },
    /// Chegaram mensagens demais de uma época que este device não alcança: o commit que falta
    /// provavelmente não virá e a conversa divergiu. O buffer foi descartado e, fora da janela de
    /// [`STALE_RECOVERY_WINDOW`], este lado abandonou a conversa e reconecta para o P16 refazê-la (P9 c).
    /// `recovering` diz o que este lado fez: `true` = abandonou a conversa e reconecta; `false` = só
    /// avisou (janela, caixa postal, irmão, sem conexão) e a conversa segue como estava.
    Stale {
        peer: PeerId,
        recovering: bool,
    },
    /// O peer anunciou onde recebe (lista já validada); os depósitos para ele passam a ir para lá.
    PeerRelays {
        peer: PeerId,
        relays: Vec<String>,
    },
    /// O device `peer` (da `identity`) foi revogado por um tombstone e a conversa com ele foi apagada, com
    /// a fila e o que a caixa postal sabia dele (P30, 3d-ii-b2). Chega uma vez por device derrubado; cada
    /// mensagem que estava na fila para ele chega antes como [`ChatEvent::SendFailed`].
    PeerRevoked {
        peer: PeerId,
        identity: IdentityId,
    },
    /// O device `peer` usa certificado v3 (da mestra), mas a `identity` dele já foi aceita em regime v4: a
    /// conversa foi apagada, com a fila e o que a caixa postal sabia dele (P30, 3e-ii-b, ADR 0032). Não há
    /// tombstone: é a regra local do trinco por identidade. Cada mensagem que estava na fila para ele chega
    /// antes como [`ChatEvent::SendFailed`].
    PeerDowngraded {
        peer: PeerId,
        identity: IdentityId,
    },
    /// Algo do peer foi descartado (malformado, de outra conversa, etc.).
    Dropped {
        peer: PeerId,
        reason: String,
    },
}

/// Onde o reenvio de tombstones a um peer continua (P41 l): `next` itens da lista ordenada daquele peer (os da
/// minha identidade primeiro, cada grupo do mais novo ao mais velho) já saíram, e `head` era o primeiro dela.
/// Se o primeiro mudou (entrou um tombstone novo no topo, ou o filtro do peer mudou), o cursor não vale mais e
/// o reenvio recomeça do início: é o que impede um tombstone novo da minha identidade de esperar uma volta
/// inteira atrás do cursor.
struct ResendCursor {
    next: usize,
    head: DeviceRevocation,
}

/// O cursor depois de um lote que começou em `skip`, tinha `batch_len` itens e dos quais `sent` saíram, numa
/// lista de `list_len` itens (P41 l). `next` anda pelo número de itens **enviados** (uma falha no meio do lote
/// o deixa menor que um lote cheio); `None` só se o lote esgotou a lista E saiu inteiro (a lista recomeça).
/// Quem chama já tratou `sent == 0` (nada saiu: o cursor fica como estava).
fn cursor_after(
    skip: usize,
    sent: usize,
    batch_len: usize,
    list_len: usize,
    head: &DeviceRevocation,
) -> Option<ResendCursor> {
    if sent == batch_len && list_len <= skip + REVOCATIONS_RESEND_MAX {
        return None;
    }
    Some(ResendCursor {
        next: skip + sent,
        head: head.clone(),
    })
}

/// Por que uma conversa é derrubada (P30 3e-ii-b, ADR 0032): decide o texto do `SendFailed` e o evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// O device tem tombstone gravado (3d).
    Revoked,
    /// O device é v3 e a identidade dele já foi aceita em v4 (trinco por identidade, 3e).
    Downgraded,
}

/// O resultado de consultar o store (tombstones e trinco) para cada conversa (`Chat::scan_revoked`).
struct Scan {
    /// Peers a derrubar (certificado revogado, ou v3 de identidade já em v4), com a identidade e o motivo.
    to_drop: Vec<(PeerId, IdentityId, Reason)>,
    /// Peers que não consegui consultar, com o erro.
    failures: Vec<(PeerId, Error)>,
}

/// Quantas mensagens de época futura se guardam por peer à espera do commit (P9).
const FUTURE_LIMIT: usize = 32;
/// P9 (c, ADR 0041): intervalo mínimo entre duas recuperações automáticas da conversa com o mesmo peer
/// depois de `Stale`. Dentro dele o `Stale` só avisa (quem força 32 mensagens de época futura não faz
/// o nó refazer a conversa em laço).
const STALE_RECOVERY_WINDOW: Duration = Duration::from_secs(600);

/// Quanto tempo um peer fica "em recuperação" (conhecido, com o endereço guardado e rediscado) esperando a
/// conversa voltar. Passado isso a marca e a identidade esperada saem: um peer que nunca volta não fica
/// conhecido para sempre.
const RECOVERING_TTL: Duration = Duration::from_secs(24 * 3600);

/// P31 (furo da fila): o texto do `SendFailed` quando a mensagem da fila foi escrita para uma identidade e a
/// conversa com o device agora não é só com ela (hoje, só a troca por outra identidade é alcançável; mais de uma
/// identidade ou nenhum outro membro são defesa em profundidade, cobertos pelo mesmo texto). A fila
/// guarda "sem ack", não "não enviada": uma mensagem depositada na caixa postal, ou transmitida com o ack perdido,
/// também chega aqui, então o texto não afirma que ela não foi entregue.
const QUEUE_DESTINATION_CHANGED: &str = "A conversa com este device não é mais só com o destinatário original; a mensagem saiu da fila e pode já ter sido entregue";

/// Quantas mensagens da outbox podem estar em voo (sem ack) por peer. É 1 de propósito: envios em
/// paralelo seguem por substreams diferentes e a rede não garante qual chega primeiro, então o
/// destinatário veria "dois" antes de "um". Um por vez garante a ordem (custo: uma ida e volta por
/// mensagem ao esvaziar a fila). Pode subir quando a mensagem tiver número de sequência. Qualquer
/// valor deve ficar abaixo das 10 gerações fora de ordem que o MLS tolera, ou a rajada embaralhada
/// viraria `TooOld`, ignorado em silêncio.
const SEND_WINDOW: usize = 1;

/// Quantas mensagens por peer podem estar depositadas na caixa postal sem terem sido confirmadas
/// (ainda na outbox). Sem ack do destinatário, o backend pode devolvê-las fora de ordem; o MLS só
/// tolera 10 gerações fora de ordem (e o `chat` ignora `TooOld` em silêncio), então fica abaixo disso.
const MAILBOX_WINDOW: usize = 8;

/// Quantos endereços de cada device listado por um contato se tentam. Irmão (a minha identidade) não
/// tem este limite. Limita a amplificação de uma lista hostil (auditoria I1).
const CONTACT_DIAL_ADDRS: usize = 4;
/// O mesmo limite para um irmão, bem mais folgado: ele é a minha identidade, mas o `identify` aceita dezenas
/// de endereços e a rediscagem por timer os multiplicaria (auditoria P32, I4).
const SIBLING_DIAL_ADDRS: usize = 16;

/// Quantos devices conhecidos se guardam em cada mapa só-memória (`household`, `contact_devices`,
/// `expected`). É o mesmo teto da lista do codec: a lista que sai já corta nesse número, então guardar
/// mais não serviria a nada. `household` e `contact_devices` despejam ao encher ([`insert_bounded`]);
/// em `expected`, cheio, o Peer ID novo é ignorado (o já conhecido ainda se atualiza).
const MAX_KNOWN_DEVICES: usize = crate::payload::MAX_DECODED_DEVICES;

/// Quantas vezes se reenvia cada mensagem de handshake (`Hello`, `KeyPackage`, `Welcome`) a um peer
/// por conexão quando o envio falha (P25). A conta é por tipo.
const MAX_HANDSHAKE_RETRIES: u8 = 3;

/// Intervalo mínimo entre dois re-anúncios da lista de devices ao mesmo irmão. Um irmão que alterna o
/// endereço de um Peer ID sem parar não vira uma torrente de mensagens cifradas.
const SIBLING_ANNOUNCE_MIN: Duration = Duration::from_secs(5);
/// Espera antes do primeiro reenvio direto de uma mensagem de chat que falhou com o peer conectado (P19). Cada
/// falha seguida dobra a espera, até [`RETRY_CAP`]; um ack ou a desconexão zera.
const RETRY_BASE: Duration = Duration::from_secs(2);
/// Falhas seguidas de envio direto a um peer depois das quais o timer de reenvio para de armar (P19, auditoria
/// I1). Cada falha equivale a uma geração de chave MLS gasta, por qualquer gatilho (timer, `send`, ack), e o
/// receptor tolera um salto de 2000 (`MAX_FORWARD_DISTANCE`): 500 deixa folga para o `Hello` e os anúncios. A
/// mensagem segue na outbox e sai quando o peer reconectar (que zera a conta) ou com um ack.
const RETRY_BUDGET: u32 = 500;
/// Rodadas de varredura por idade por peer depois das quais ela para (P21, auditoria I1). Cada rodada pode
/// re-cifrar até [`MAILBOX_WINDOW`] mensagens (uma geração MLS cada): 8 x 8 = 64 gerações por peer, longe do
/// salto de 2000 que o receptor tolera. Com retenção de 7 dias e varredura a cada quarto dela, são ~2 retenções.
const SWEEP_BUDGET: u32 = 8;
/// Espera antes da primeira rediscagem a um peer que caiu com mensagem na fila (P32). Cada falha seguida dobra
/// a espera, até [`REDIAL_CAP`]; conectar zera.
const REDIAL_BASE: Duration = Duration::from_secs(2);
/// Teto da espera entre rediscagens (P32).
const REDIAL_CAP: Duration = Duration::from_secs(300);
/// Rediscagens seguidas, sem conectar, depois das quais o timer para de armar (P32). Não gasta geração MLS
/// (o dial só abre transporte): o orçamento protege rede e bateria. Com o teto de 5 min são ~8 h.
const REDIAL_BUDGET: u32 = 100;
/// Quanto esperar o resultado de um dial pedido pela rediscagem antes de contá-lo como falha (P32,auditoria
/// I2): cobre o evento perdido e o dial que o nó engole (`DialPeerConditionFalse`) sem avisar.
const REDIAL_INFLIGHT: Duration = Duration::from_secs(60);
/// Teto da espera entre reenvios diretos (P19). Cada tentativa re-cifra e gasta uma geração de chave MLS (ADR
/// 0002); quem limita o total é [`RETRY_BUDGET`], não este teto (outros gatilhos também reenviam na hora).
const RETRY_CAP: Duration = Duration::from_secs(60);

/// Em que pé está a rediscagem de um peer (P32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedialState {
    /// Esperando o prazo (`due`) para discar.
    Waiting,
    /// O dial foi pedido ao nó; `due` é o prazo para contá-lo como falha se não vier `DialFailed` nem conexão
    /// ([`REDIAL_INFLIGHT`]).
    InFlight,
    /// O orçamento acabou: sem timer. Só uma mensagem nova rearma uma tentativa.
    Exhausted,
}

/// Rediscagem agendada para um peer que caiu com mensagem na fila (P32).
struct Redial {
    /// Tentativas seguidas sem conectar; decide a espera ([`Chat::redial_backoff`]).
    attempts: u32,
    /// Prazo do estado atual (discar, ou dar o dial por perdido). Sem efeito em `Exhausted`.
    due: Instant,
    state: RedialState,
}

/// O peer vale uma rediscagem agora? (ver [`Chat::redial_want`])
enum Want {
    Yes,
    No,
    /// A outbox não respondeu: não dá para dizer que a fila está vazia.
    Unknown,
}

/// Reenvio direto agendado para um peer depois de um `SendFailed` de mensagem de chat (P19).
struct Retry {
    /// Falhas seguidas sem ack; decide a espera ([`Chat::retry_delay`]).
    attempts: u32,
    /// Quando o reenvio pode sair.
    due: Instant,
    /// Há um reenvio esperando o prazo. Depois que ele dispara, o registro fica (para contar a próxima
    /// falha seguida), mas sem acordar o relógio: senão o prazo vencido manteria o laço girando à toa.
    armed: bool,
}

/// Folga abaixo do teto de validade ao emitir um link, para o leitor com relógio um pouco atrasado.
const INVITE_CLOCK_SLACK: Duration = Duration::from_secs(300);

/// Tombstones aceitos por peer em cada janela (P30, 3c; ADR 0024). Conta toda tentativa recebida, não só as
/// gravadas: conferir a assinatura custa CPU, e repetir um tombstone já gravado também é inundar.
const REVOCATIONS_PER_WINDOW: u32 = 16;
/// Teto de todos os peers somados na mesma janela (auditoria 3c-i: só o limite por peer não segura quem
/// abre várias conexões).
const REVOCATIONS_GLOBAL_PER_WINDOW: u32 = 64;
/// Teto de devoluções de cota por janela (auditoria 3c-ii, I2): com o armazenamento falhando para sempre, a
/// devolução ilimitada deixaria o limite sem efeito justamente quando cada tentativa já pagou a assinatura.
const REVOCATION_REFUNDS_PER_WINDOW: u32 = 16;
/// Tombstones reenviados a um peer por conexão (3c-ii-b): abaixo da cota de 16 por peer do receptor, para
/// sobrar espaço para repasses novos e para outros remetentes. Quem tem mais recebe o resto nos reenvios
/// seguintes, 4 por vez, pelo cursor em memória (P41 l).
const REVOCATIONS_RESEND_MAX: usize = 4;
/// Intervalo mínimo entre reenvios ao mesmo peer: maior que `REVOCATION_WINDOW` (a janela de cota do
/// receptor), para que dois lotes nunca caiam na mesma janela dele (auditoria 3c-ii-b, I2).
const REVOCATION_RESEND_GAP: Duration = Duration::from_secs(120);
const REVOCATION_WINDOW: Duration = Duration::from_secs(60);
/// Provas de frescor aceitas por peer em cada janela (P30, 4c; ADR 0048), a mesma janela do tombstone.
/// Conta toda tentativa recebida: conferir a cadeia e a assinatura custa 2 verificações Ed25519 (a da mestra
/// sobre a autoridade e a da autoridade sobre a prova). Valor
/// **escolhido, não medido**: a emissão é de 1 por dia por identidade.
const FRESHNESS_PER_WINDOW: u32 = 4;

/// O que `Chat::broadcast_freshness` fez com a prova (P30, 4d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessBroadcast {
    /// O store aceitou a prova como a guardada e ela foi oferecida aos destinos conectados (pode não haver
    /// nenhum: então nada saiu, e quem conectar depois a recebe pelo reenvio ao conectar).
    Stored,
    /// O store já guarda uma prova igual ou melhor (mesmo `issued_at`, `issued_at` menor ou autoridade mais
    /// velha): nada foi gravado nem enviado.
    NotKept,
}

/// O que o store diz da prova de frescor de uma identidade (P30, 4c): a validade e se o resumo dela bate
/// com os tombstones que **este** device tem. A aplicação decide o que fazer (o aviso é da 4e).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessReport {
    pub issued_at: u64,
    pub not_after: u64,
    /// `now >= not_after`: a prova venceu (continua guardada).
    pub expired: bool,
    /// Quantos tombstones a prova diz que a identidade tem.
    pub proof_count: u32,
    /// Quantos este device tem (por tripla de chaves).
    pub local_count: u32,
    /// O resumo da prova é igual ao dos tombstones daqui. `false` não diz a direção: tanto faltar um
    /// tombstone aqui quanto ter recebido um **depois** da emissão da prova, e esta segunda situação dura
    /// enquanto o primário não reemitir e esta prova não for substituída: a prova vencida continua guardada
    /// (`expired`), então com o primário parado `matches` pode ficar `false` para sempre. O kin do primário
    /// reemite a cada 24 h (`REISSUE_SECS`, em `crates/cli`) com ele aberto, e logo depois de um `/revoke`;
    /// a validade é de até 7 dias (`MAX_TTL_SECS`). Não há repasse (só o device que emitiu envia), então um
    /// receptor offline pode passar de 24 h sem a prova nova. O que as contagens permitem afirmar vem de
    /// [`FreshnessReport::divergence`].
    pub matches: bool,
}

/// Para que lado o resumo da prova e os tombstones daqui divergem (P41 g). Só diz o que as **contagens**
/// permitem dizer, e as duas divergências não têm o mesmo grau de certeza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Divergence {
    /// O resumo bate: nada a dizer.
    InSync,
    /// **Certo:** falta ao menos um tombstone aqui. Vale quando o resumo difere e a prova conta tantos
    /// tombstones quanto eu, ou mais. O resumo deduplica por tripla de chaves, então com a mesma
    /// cardinalidade e conjuntos diferentes cada lado tem algo que o outro não tem; com a prova contando
    /// mais, ela tem algo que eu não tenho. Assume que `count` e `digest` da prova são do mesmo conjunto
    /// assinado pela autoridade: `Freshness::verify` confere a assinatura, não essa consistência (o ADR 0048
    /// já confia na autoridade).
    LocalBehind,
    /// A prova conta **menos** tombstones do que tenho. É ambíguo: pode ser só a prova velha (recebi um
    /// tombstone depois da emissão dela) ou um tombstone ter chegado a este device antes de o primário o
    /// conhecer, mas **não exclui** que eu também esteja atrasado (prova {X} e local {A, B}: falta X aqui).
    /// Quem avisar não pode tratar isto como "só a prova está velha".
    LocalAhead,
}

impl FreshnessReport {
    /// Direção da divergência, derivada de `matches`, `proof_count` e `local_count` (pura: não lê o store).
    pub fn divergence(&self) -> Divergence {
        if self.matches {
            Divergence::InSync
        } else if self.proof_count >= self.local_count {
            Divergence::LocalBehind
        } else {
            Divergence::LocalAhead
        }
    }

    /// Compara `proof` com os tombstones `local` (**já verificados e da mesma identidade**, como no
    /// `RevocationSummary::of`) e com o relógio `now` (segundos Unix).
    pub(crate) fn of(proof: &Freshness, local: &[DeviceRevocation], now: u64) -> Self {
        let summary = RevocationSummary::of(local);
        Self {
            issued_at: proof.issued_at,
            not_after: proof.not_after,
            expired: now >= proof.not_after,
            proof_count: proof.revocations.count,
            local_count: summary.count,
            matches: summary == proof.revocations,
        }
    }
}

/// Teto de linhas de histórico importadas de um irmão por sessão de sincronização (P10a). Um irmão
/// comprometido (chave mestra vazada) não pode encher o disco sem limite.
const MAX_SYNC_ENTRIES: usize = 100_000;

/// Maior `KeyPackage` guardado à espera do token de convite (P18): um MLS KeyPackage real tem poucos KiB.
const MAX_HELD_KEY_PACKAGE: usize = 16 * 1024;
/// Quantos peers podem ter um `KeyPackage` guardado ao mesmo tempo (no pior caso, 1 MiB). Maior que o dos
/// devices conhecidos de propósito: quem enche as vagas precisa de uma conexão por vaga (auditoria, médio 2).
const MAX_HELD_KEY_PACKAGES: usize = 64;
/// Quantas vezes por conexão um peer pode marcar `lost_state` pelo caminho do `state_id` (P36, auditoria,
/// baixo 1): o `reset_done` só vale para a troca que dá certo, e uma tentativa que falha limpa a suspeita.
const MAX_STATE_ID_MARKS: u8 = 2;
/// Quantos `KeyPackage` novos (cada um grava no banco do MLS) respondo a `Hello`s de um mesmo peer numa
/// conexão (P31 au). Caso típico legítimo: 1 a 3 (o `Hello` da conexão, até 3 reenvios por falha de envio
/// e 1 por `accept` com o peer conectado, que só conta se o peer é admitido); 8 deixa folga e ainda limita.
const MAX_HELLO_KEY_PACKAGES: u8 = 8;
/// Teto de identidades rebaixadas recusadas por peer (P31 dg1): o teto global é [`MAX_HELD_KEY_PACKAGES`]
/// peers; um único peer não enche o próprio conjunto com identidades v3 diferentes.
const MAX_REFUSED_DOWNGRADE_IDENTITIES: usize = 8;
/// Quantas mensagens com ack na janela da conexão extra se guardam por peer para o reenvio (P36, ADR 0044): o
/// mesmo teto de [`MAILBOX_WINDOW`], que já limita o quanto fica sem confirmação.
const MAX_REPLAY: usize = MAILBOX_WINDOW;
/// Depois disto uma mensagem guardada para o reenvio vale nada (P36, ADR 0044): a janela é de segundos.
const REPLAY_MAX_AGE: Duration = Duration::from_secs(120);
/// Quantos peers recusados podem estar avisados ao mesmo tempo (P34). Acima disso, recusa sem aviso: o teto
/// só limita a visibilidade, nunca a admissão (auditoria do PR #257, baixo 2).
const MAX_NOT_ADMITTED_NOTIFIED: usize = 64;
/// Quantos peers podem estar avisados de uma prova de frescor ignorada ao mesmo tempo (P41 a). Acima disso,
/// ignora sem aviso: o teto só limita a visibilidade, nunca a gravação.
const MAX_FRESHNESS_IGNORED_NOTIFIED: usize = 64;
/// Quantos peers podem estar avisados de mensagem barrada por prova de frescor vencida ao mesmo tempo (P30
/// 4f). Acima disso, barra sem aviso: o teto só limita a visibilidade, nunca a barra.
const MAX_FRESHNESS_BLOCKED_NOTIFIED: usize = 64;

/// Quantos pedidos de entrada (P18 d) podem esperar `approve`/`deny` ao mesmo tempo. Acima disso o peer cai
/// no `NotAdmitted` de sempre: o teto limita a fila de decisões, não a admissão (que segue fechada).
const MAX_PENDING_APPROVALS: usize = 16;

/// Cabe `key` em `map` sem passar de [`MAX_KNOWN_DEVICES`]? Quem já está sempre cabe (atualiza).
/// O Peer ID fixado num endereço discado: só vale o `/p2p/<id>` que **termina** o endereço (em circuito,
/// o destino depois de `/p2p-circuit`). Circuito sem destino ou Peer ID no meio não fixam ninguém, e a
/// conexão que o libp2p fizer não é a esse peer (auditoria, baixo 4).
fn pinned_peer(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last() {
        Some(kin_transport::Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

fn has_room<V>(map: &HashMap<PeerId, V>, key: &PeerId) -> bool {
    map.contains_key(key) || map.len() < MAX_KNOWN_DEVICES
}

/// Resultado de [`insert_bounded`].
#[derive(Debug, PartialEq, Eq)]
enum Inserted {
    /// Peer ID novo com o mapa cheio e nada a despejar: nem guardado, nem discado.
    Ignored,
    /// Já estava com o mesmo convite.
    Unchanged,
    /// Entrou, ou o convite mudou (um despejo também conta).
    Changed,
}

/// Guarda `invite` em `map` respeitando [`MAX_KNOWN_DEVICES`]. Quem já está só se atualiza. Cheio, sai
/// a entrada de **menor Peer ID** entre as não protegidas (`protected`: com conversa ou conexão, ou
/// seja, alcançáveis), se ela for menor que o Peer ID novo ou se o novo for protegido; senão o novo é
/// ignorado. Sem relógio não há "o mais velho", e uma ordem total faz todos os devices
/// convergirem para o mesmo conjunto: irmãos que trocam listas não despejam as entradas uns dos outros
/// sem parar.
fn insert_bounded(
    map: &mut HashMap<PeerId, Invite>,
    protected: &std::collections::HashSet<PeerId>,
    key: PeerId,
    invite: Invite,
) -> Inserted {
    if let Some(known) = map.get_mut(&key) {
        if *known == invite {
            return Inserted::Unchanged;
        }
        *known = invite;
        return Inserted::Changed;
    }
    if map.len() < MAX_KNOWN_DEVICES {
        map.insert(key, invite);
        return Inserted::Changed;
    }
    let victim = map.keys().filter(|k| !protected.contains(k)).min().copied();
    match victim {
        Some(victim) if protected.contains(&key) || victim < key => {
            map.remove(&victim);
            map.insert(key, invite);
            Inserted::Changed
        }
        _ => Inserted::Ignored,
    }
}

/// Endereços a tentar para um device listado: só os que passam em [`dialable`], todos se o remetente
/// é irmão e poucos se é contato.
fn dial_addrs(addrs: &[Multiaddr], from_sibling: bool) -> Vec<Multiaddr> {
    let limit = if from_sibling {
        SIBLING_DIAL_ADDRS
    } else {
        CONTACT_DIAL_ADDRS
    };
    addrs
        .iter()
        .filter(|addr| dialable(addr, from_sibling))
        .take(limit)
        .cloned()
        .collect()
}

/// IPv4 público? Nega as faixas que não são destino de um contato: loopback, "esta rede" (`0/8`),
/// privadas, link-local, CGNAT, multicast, reservadas (`240/4`), broadcast, protocolo IETF (`192.0.0.0/24`)
/// e teste de desempenho (`198.18.0.0/15`). As de documentação (`203.0.113.0/24`) passam: os testes as usam.
fn global_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && b & 0xc0 == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && b & 0xfe == 18))
}

/// IPv6 unicast global? Lista de permissão, não de negação: só `2000::/3`. Isso barra de uma vez o
/// IPv4 embutido (`::ffff:10.0.0.1`, `::10.0.0.1`), NAT64 (`64:ff9b::/96`), loopback, `fc00::/7`, `fe80::/10`,
/// site-local e multicast, que um contato usaria para me fazer discar a minha rede (auditoria P32, I1). Dentro
/// de `2000::/3` ainda nega 6to4 (`2002::/16`, embute IPv4 arbitrário) e Teredo (`2001:0::/32`).
fn global_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    first & 0xe000 == 0x2000 && first != 0x2002 && !(first == 0x2001 && second == 0)
}

/// Um endereço vindo de um terceiro vale discar? `/dnsaddr` nunca (resolve TXT escolhido por ele, vaza o
/// resolvedor e permite rebinding). De irmão (a minha identidade) o resto vale. De contato, só IP global
/// por tcp ou quic, ou circuito de relay de IP global: recusa loopback, rede privada, link-local, CGNAT e
/// nomes DNS, para a lista de um contato não me fazer varrer a minha rede nem revelar o meu IP (auditoria I2).
fn dialable(addr: &Multiaddr, from_sibling: bool) -> bool {
    use kin_transport::Protocol::{Dnsaddr, Ip4, Ip6, P2p, P2pCircuit, QuicV1, Tcp, Udp};
    if addr.iter().any(|part| matches!(part, Dnsaddr(_))) {
        return false;
    }
    if from_sibling {
        // Irmão é a minha identidade, então o resto vale (inclusive loopback, nos testes e no lab), mas
        // "qualquer endereço" e multicast nunca são um destino (auditoria P32, I4).
        return match addr.iter().next() {
            Some(Ip4(ip)) => !(ip.is_unspecified() || ip.is_multicast()),
            Some(Ip6(ip)) => !(ip.is_unspecified() || ip.is_multicast()),
            _ => true,
        };
    }
    let mut parts = addr.iter();
    let global = match parts.next() {
        Some(Ip4(ip)) => global_ipv4(ip),
        Some(Ip6(ip)) => global_ipv6(ip),
        _ => false,
    };
    global && parts.all(|part| matches!(part, Tcp(_) | Udp(_) | QuicV1 | P2p(_) | P2pCircuit))
}

/// De onde veio o próximo evento do laço de [`Chat::next_event`].
enum Next {
    Node(NodeEvent),
    Mailbox(Option<MailboxEvent>),
    /// O prazo de um re-anúncio pendente a irmão chegou (sem evento de rede).
    Tick,
}

/// Um envio em voo: o peer de destino (para `drop_peer` filtrar pelo peer, não só pelo id) e o
/// `MessageId` quando é mensagem de chat (controle fica `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingSend {
    peer: PeerId,
    message: Option<MessageId>,
}

/// Chat 1:1: liga o transporte (`kin-transport`) à conversa cifrada (`kin-crypto`).
///
/// Uma conversa por peer; persistente com [`Chat::open`], em memória com [`Chat::new`]. O
/// certificado do device cobre a chave MLS e a chave de rede (P15): o KeyPackage e o Welcome só são
/// aceitos se o Peer ID da conexão for o certificado nele, então `identity` é de quem está na linha.
pub struct Chat {
    node: Node,
    device: CryptoDevice,
    /// Só a chave de rede do device, para assinar links de convite (`invite_link`); sem a chave Nostr.
    signer: InviteSigner,
    conversations: HashMap<PeerId, Conversation>,
    /// P31 (as): identidades dos outros membros de cada conversa, lidas uma vez quando ela entra (carga em
    /// `open_with_device` e `ready`). `None` = não deu para ler os certificados: a varredura escopada inclui o
    /// peer (falha fechada). Ausente = conversa inserida sem passar por `ready` (testes): cai em
    /// `Conversation::peers()`. O cache pressupõe membros imutáveis na conversa (hoje `MAX_MEMBERS = 2` e
    /// `verify_continuity`/`Add` barrado); quando grupos mudarem de membros, invalidar no ponto que os aceita.
    conversation_identities: HashMap<PeerId, Option<Vec<IdentityId>>>,
    pending: HashMap<SendId, PendingSend>,
    /// Envios em voo que são handshake (`Hello`, `KeyPackage`, `Welcome`), com o envelope: só estes são
    /// reenviados quando falham, com os mesmos bytes (P25). Em memória: reiniciar refaz pelo `Hello`.
    handshake: HashMap<SendId, Envelope>,
    /// Quantas vezes reenviei cada tipo de handshake a cada peer nesta conexão (zera ao desconectar).
    handshake_retries: HashMap<(PeerId, std::mem::Discriminant<Envelope>), u8>,
    /// Identidade exigida de cada peer discado por convite (`accept`), até a conversa ficar pronta.
    expected: HashMap<PeerId, IdentityId>,
    /// Com `true`, quem não é conhecido só abre conversa se apresentar um token vivo de convite meu
    /// (P18, ADR 0039). Padrão `false`: a biblioteca segue aberta.
    require_invite: bool,
    /// Token do link v3 que apresento no `Hello` a cada peer discado por `accept`, até a conversa ficar pronta.
    hello_tokens: HashMap<PeerId, [u8; 16]>,
    /// Peers que apresentaram, no `Hello`, um token vivo de convite meu. O token só é gasto em `ready`.
    /// Em memória: cai com a conexão, e o `Hello` seguinte o apresenta de novo.
    admitted: HashMap<PeerId, [u8; 16]>,
    /// Certificado que o `Hello` desta conexão apresentou, com a cadeia conferida e o Peer ID de rede igual
    /// ao da conexão (P18 PR 3, ADR 0039). É pela identidade dele que o portão admite a minha identidade e as
    /// aceitas por `trust`, sem token. Guarda o certificado inteiro porque o tombstone ou o trinco v4 podem
    /// chegar depois (P31 au5 b): `presented_refused` o reconfere a cada uso. Em memória: cai com a conexão,
    /// com a conversa pronta e no `accept` de um convite com outro certificado.
    hello_certificate: HashMap<PeerId, DeviceCertificate>,
    /// Certificado vivo já aceito de `peer` pelo `Hello` ou pela conversa (P31 au5 a), com teto e em
    /// memória. Serve para reconhecer depois um tombstone daquele device quando o peer voltar sem
    /// certificado: só um tombstone que revogue ESTE certificado (identidade + três chaves) o recusa; um
    /// tombstone de outra identidade com a mesma chave de rede não envenena o `Hello` de terceiro.
    known_peer_certificates: HashMap<PeerId, DeviceCertificate>,
    /// Peers que disseram no `Hello` que **não** têm a conversa que eu tenho com eles (P16): o `KeyPackage`
    /// ou o `Welcome` deles pode, então, substituir a conversa antiga (só com a mesma identidade). Em
    /// memória: cai com a conexão e a conversa pronta.
    lost_state: HashSet<PeerId>,
    /// Peers com conversa que acabaram de conectar e cujo `Hello` ainda não chegou (P16, auditoria, médio 1):
    /// a fila deles espera, porque o `Hello` pode dizer que eles perderam a conversa e o que eu despejasse
    /// no grupo antigo seria confirmado pelo transporte (`Delivered`) e descartado por eles.
    hello_pending: HashSet<PeerId>,
    /// Peers com quem já refiz a conversa nesta conexão: um reset por conexão (auditoria, médio 2).
    reset_done: HashSet<PeerId>,
    /// `state_id` (P36, ADR 0043) que o `Hello` de um peer apresentou e que ainda **não** está gravado: o de antes
    /// de a conversa existir, ou o do peer que acabou de provar que perdeu o banco. O `ready` o grava como a
    /// referência da conversa nova. Em memória, com teto, e some com a conexão.
    pending_state_ids: HashMap<PeerId, [u8; 16]>,
    /// Quantas vezes cada peer marcou `lost_state` pelo `state_id` nesta conexão, até [`MAX_STATE_ID_MARKS`].
    /// Em memória; zera ao desconectar.
    state_id_marks: HashMap<PeerId, u8>,
    /// Peers cuja 1ª `PeerRoute` (a da 1ª conexão, que o `Node` emite logo depois do `PeerConnected`) ainda não
    /// chegou (P36, ADR 0044): essa rota não é conexão extra. Em memória; some com a conexão.
    first_route_pending: HashSet<PeerId>,
    /// Peers com uma conexão **extra** aberta (P36, ADR 0044): a janela em que um ack de transporte pode vir de
    /// um `b` trocado. Em memória; some com a conexão.
    extra_connection: HashSet<PeerId>,
    /// Mensagens com ack recebido **dentro** da janela (`extra_connection`), por peer, com a hora do ack (P36,
    /// ADR 0044): se a conversa for refeita, voltam à outbox. Teto [`MAX_REPLAY`] por peer e [`REPLAY_MAX_AGE`].
    /// Cada item leva o destino que a linha tinha (`dest_identity`), para a recolocada continuar conferível (P31).
    replay: HashMap<PeerId, VecDeque<(Message, Option<IdentityId>, Instant)>>,
    /// Mensagens recolocadas na outbox pelo reenvio: o ack delas não emite `Delivered` de novo (a aplicação já viu).
    replayed: HashSet<(PeerId, MessageId)>,
    /// Mensagens que estavam em voo para o peer quando a conversa foi refeita (P36, auditoria, médio 2): o ack
    /// delas ainda pode vir de um `b` trocado. Quando vier, voltam à outbox como as demais. Em memória.
    late_ack: HashSet<(PeerId, MessageId)>,
    /// Peers que o portão recusou e que já avisei nesta conexão (P34): um `NotAdmitted` por conexão, com
    /// teto. Em memória; some com a conexão.
    not_admitted_notified: HashSet<PeerId>,
    /// Peers de quem já avisei nesta conexão que ignorei uma prova de frescor de rank menor (P41 a): um
    /// `FreshnessNotKept` por conexão, com teto. Em memória; some com a conexão.
    freshness_ignored_notified: HashSet<PeerId>,
    /// Peers de quem já avisei nesta conexão que barrei mensagem por prova de frescor vencida (P30 4f): um
    /// `MessageBlockedByFreshness` por conexão e por peer, com teto. Em memória; some com a conexão.
    freshness_blocked_notified: HashSet<PeerId>,
    /// P18 (d): com a aprovação ligada, o token vivo não basta: o convidante confirma cada entrada.
    require_approval: bool,
    /// Pedidos aguardando `approve`/`deny` (peer e identidade do `Hello`), com teto. Em memória; some com a
    /// conexão ou com a revogação do certificado apresentado.
    pending_approval: HashMap<PeerId, IdentityId>,
    /// Peers cujo pedido eu aprovei nesta conexão: o token deles passa pelo portão.
    approved: HashSet<PeerId>,
    /// Peers cujo pedido eu neguei nesta conexão: não geram outro pedido nem `NotAdmitted`.
    denied: HashSet<PeerId>,
    /// Peers que eu disquei por `dial` com o Peer ID fixado no endereço (`/p2p/<id>`): discar é um ato meu,
    /// então o portão os admite sem token. Em memória, com teto; some quando a conversa fica pronta.
    dialed: HashSet<PeerId>,
    /// `KeyPackage` recusado só por falta de token: o `Hello` com o token e o `KeyPackage` vão por
    /// substreams diferentes, sem ordem garantida. Guardado até o token chegar (ou a conexão cair).
    held_key_packages: HashMap<PeerId, Vec<u8>>,
    /// P31 (au): peers cujo `KeyPackage` já foi recusado por **revogação** nesta conexão. Os seguintes são
    /// ignorados antes de criar o grupo (sem `create` + `invite` + `delete` nem `Dropped`). Em memória, com
    /// teto ([`MAX_HELD_KEY_PACKAGES`], cheio = reprocessa, como antes); sai em `PeerDisconnected` e no
    /// `accept` de um convite dele. Limites (auditoria): vale por Peer ID, não por certificado (sem `accept`,
    /// um certificado novo do mesmo `device.key` só é avaliado depois da queda de todas as conexões); e o
    /// retorno mudo não limpa o `lost_state`, que a recusa comum limpava (só o próprio peer o remarca, e a
    /// fila vai à caixa postal na desconexão).
    refused_key_packages: HashSet<PeerId>,
    /// P31 (dg1): identidades cujo `KeyPackage` v3 foi recusado por **rebaixamento** (`Downgrade`) nesta conexão,
    /// por Peer ID. A extração do certificado do `KeyPackage` confirma que ele é v3 (`Issuer::Master`): um v4
    /// novo do mesmo device não herda a recusa do v3, e nenhum `Hello` (nem o vivo) apaga a recusa; ela só sai
    /// em `PeerDisconnected`. Em memória, com teto global ([`MAX_HELD_KEY_PACKAGES`]) e por peer
    /// ([`MAX_REFUSED_DOWNGRADE_IDENTITIES`]), cheio = reprocessa.
    refused_downgrade_packages: HashMap<PeerId, Vec<IdentityId>>,
    /// P31 (au, lado `Hello`): quantos `KeyPackage` gerei em resposta a `Hello` de cada peer nesta conexão, até
    /// [`MAX_HELLO_KEY_PACKAGES`]; o excedente é ignorado em silêncio. Em memória, com teto de
    /// [`MAX_HELD_KEY_PACKAGES`] peers (não `has_room`: o `MAX_KNOWN_DEVICES` é 8 e enche no uso normal); com o
    /// mapa cheio, um peer ausente não é contado (falha aberta, como antes do P31 au). Sai em `PeerDisconnected`
    /// (não em `drop_peer`: a conexão segue aberta) e **não** em `ready`/`replace_conversation`: a troca de
    /// estado do P36, com a conexão antiga ainda de pé, divide o contador com o handshake inicial (limite
    /// aceito, auditoria). O incremento vem depois de `key_package()` dar certo: erro de storage não gasta o
    /// teto de 8 e não cria a entrada no mapa (P31 au4). Com o store quebrado, `Hello` repetido refaz a
    /// tentativa sem limite por conexão (e gera um `Dropped` por `Hello` em `on_envelope`), limite aceito.
    key_packages_sent: HashMap<PeerId, u8>,
    /// Mensagens MLS de época futura por peer, à espera do commit que falta (P9). Só em memória.
    future: HashMap<PeerId, Vec<Vec<u8>>>,
    /// P9 (c, ADR 0041): quando (segundos Unix) a conversa com o peer foi abandonada por `Stale` pela última
    /// vez. Dentro de [`STALE_RECOVERY_WINDOW`] o `Stale` só avisa. Só em memória.
    stale_recovered: HashMap<PeerId, u64>,
    /// `true` só enquanto uma mensagem da caixa postal é processada: o `Stale` vindo dela não recupera (entrega
    /// fora de ordem; o commit atrasado ainda salvaria a conversa).
    from_mailbox: bool,
    /// P9 (c, ADR 0041): peers cuja conversa foi abandonada por `Stale` e ainda não voltou, com a
    /// **identidade da conversa antiga** e o instante do abandono. A identidade também vai para `expected`
    /// (o portão admite o peer, o `Hello` leva o certificado, o endereço fica e o `invite`/`join` exigem
    /// essa identidade); aqui ela serve ao `ConversationReset` e ao `redial_want`, que quer rediscar o peer
    /// mesmo sem conversa e sem fila. Sai em `ready`, ao vencer [`RECOVERING_TTL`] ou no `untrust`. Só em memória.
    recovering: HashMap<PeerId, (IdentityId, u64)>,
    /// Fila de saída e ids já vistos (3.2); persistente em `open`, em memória em `new`.
    outbox: Outbox,
    /// Peers com ao menos uma conexão de rede aberta (`PeerConnected` até `PeerDisconnected`).
    connected: std::collections::HashSet<PeerId>,
    /// Peers a quem já anunciamos nossos relays nesta conexão (zera ao desconectar).
    announced: std::collections::HashSet<PeerId>,
    /// Peers a quem já anunciamos nossa lista de devices nesta conexão (3.5; zera ao desconectar).
    devices_announced: std::collections::HashSet<PeerId>,
    /// Contatos cuja lista de devices já disparou discagens nesta conexão (zera ao desconectar).
    lists_acted: std::collections::HashSet<PeerId>,
    /// Convites dos meus outros devices, como eles mesmos anunciaram (3.5). Só em memória: o endereço
    /// envelhece, e cada irmão reanuncia ao conectar. É o que repasso aos irmãos na `DeviceList`.
    household: HashMap<PeerId, Invite>,
    /// Identidades que aceitei (convite aceito ou `trust`), além da minha. Só destas se processa a lista
    /// de devices e a elas se anuncia o meu convite. Só em memória. Pequena: busca linear.
    trusted: Vec<IdentityId>,
    /// Identidades de que desconfio (`untrust`): a confiança que um irmão repassa não as aceita de volta;
    /// só `trust`/`accept` explícitos as tiram daqui. Gravadas no banco (`kin_distrusted`).
    distrusted: Vec<IdentityId>,
    /// Convites de devices de contatos aceitos, como eles mesmos anunciaram ou como um irmão repassou.
    /// Só em memória. Vão para os meus irmãos, para que eles também achem o contato.
    contact_devices: HashMap<PeerId, Invite>,
    /// Quando anunciei a lista de devices a cada irmão por causa de algo aprendido (limite de taxa).
    last_sibling_announce: HashMap<PeerId, Instant>,
    /// Limite de taxa dos tombstones (P30, 3c): por peer, o início da janela e quantos chegaram nela.
    /// Só em memória. **Não** zera ao desconectar (senão reconectar devolveria a cota); expira pela janela.
    revocations_seen: HashMap<PeerId, (Instant, u32)>,
    /// Teto global dos tombstones, de todos os peers somados: início da janela e contagem.
    revocations_global: (Instant, u32),
    /// Duração da janela do limite de tombstones (campo, para o teste não esperar 60 s).
    revocation_window: Duration,
    /// Devoluções de cota já feitas na janela (teto `REVOCATION_REFUNDS_PER_WINDOW`): início e contagem.
    revocation_refunds: (Instant, u32),
    /// Quando reenviei tombstones a cada peer (3c-ii-b): no máximo um reenvio por janela por peer.
    revocations_sent: HashMap<PeerId, Instant>,
    /// Intervalo mínimo entre reenvios ao mesmo peer (campo, para o teste não esperar 120 s). **Maior** que
    /// `revocation_window` do receptor, para dois lotes nunca caírem na mesma janela de cota dele.
    revocation_resend_gap: Duration,
    /// Peers cujo reenvio já foi avaliado **nesta conexão** (mesmo vazio ou com erro): a consulta ao store
    /// roda uma vez por conexão, não a cada mensagem. Zera ao desconectar. O que entrar no store depois sai
    /// pelo repasse de `on_revocation`.
    revocations_checked: std::collections::HashSet<PeerId>,
    /// Onde o próximo reenvio de tombstones a cada peer continua (P41 l). Só em memória: zera ao reiniciar o
    /// kin. **Sobrevive** à desconexão (é o reenvio da conexão seguinte que o usa); sai com a conversa, em
    /// `drop_peer` e `forget_conversation_state`. Normalmente só há entrada para quem tem mais de
    /// `REVOCATIONS_RESEND_MAX` (4) tombstones a receber; uma falha parcial no meio do lote também deixa uma
    /// entrada. No máximo uma por conversa.
    revocations_cursor: HashMap<PeerId, ResendCursor>,
    /// Provas de frescor recebidas de cada peer na janela (P30, 4c; teto `FRESHNESS_PER_WINDOW`): início e
    /// contagem. A janela é `revocation_window`.
    freshness_seen: HashMap<PeerId, (Instant, u32)>,
    /// A última prova que **este** device emitiu e o store aceitou (P30, 4d; `broadcast_freshness`). Só em
    /// memória, de propósito: é a única que `announce_freshness` reenvia. Uma prova recebida de outro device
    /// fica no store, mas não sai daqui (sem repasse, decisão do dono, ADR 0048). **Limite:** não sobrevive a
    /// um reinício; a CLI emite ao subir e isso a refaz, mas se o relógio voltou para antes do `issued_at`
    /// guardado, o store devolve `NotKept` e esta fica vazia (nada é reenviado) até uma emissão aceita.
    emitted_freshness: Option<Freshness>,
    /// Quando reenviei a prova a cada peer (4d): no máximo um reenvio por `revocation_resend_gap` por peer.
    /// Separado de `revocations_sent`: a cota do receptor para prova é própria (`FRESHNESS_PER_WINDOW`).
    /// Só entra quem **recebeu**: uma cifra que falhou não marca (P41 m).
    freshness_sent: HashMap<PeerId, Instant>,
    /// Peers cujo reenvio da prova já foi avaliado **nesta conexão** (mesmo sem prova a enviar). Zera ao
    /// desconectar. Separado de `revocations_checked`, que o `announce_revocations` insere antes.
    freshness_checked: std::collections::HashSet<PeerId>,
    /// Só nos testes: cada envio cifrado (`transmit`) com o destino e os bytes do envelope, para o teste
    /// conferir QUEM recebeu e O QUE, e não só quantos envios saíram.
    #[cfg(test)]
    transmitted: Vec<(PeerId, Vec<u8>)>,
    /// Só nos testes (P41 v): quantos `send_revocation` ainda cifram; com `Some(0)` o seguinte falha como uma
    /// cifra recusada (`Dropped`). `None` = sempre cifra. Serve para falhar no MEIO de um lote, o que a
    /// proposta pendente do openmls não faz (ela falha sempre, desde o 1º item).
    #[cfg(test)]
    revocation_encrypt_budget: Option<usize>,
    /// Só nos testes: com `true`, a cifra recusada falha UMA vez e volta (o orçamento vira `None`), como uma
    /// falha transitória. Com `false` ela falha para sempre. Limite: a costura troca a cifra inteira, então
    /// não exercita o `Err` real de `Conversation::encrypt` no meio do lote (o teste I-1 o cobre no 1º item).
    #[cfg(test)]
    revocation_encrypt_recovers: bool,
    /// Irmãos cujo re-anúncio caiu dentro do intervalo mínimo; saem no próximo evento depois do prazo.
    sibling_pending: std::collections::HashSet<PeerId>,
    /// Intervalo mínimo entre re-anúncios ao mesmo irmão (campo, para o teste não esperar 5 s).
    sibling_announce_gap: Duration,
    /// Reenvio direto agendado por peer depois de um `SendFailed` de mensagem de chat (P19). Só existe para
    /// peer conectado; sai no ack, ao desconectar ou quando o reenvio é tentado de novo.
    retry: HashMap<PeerId, Retry>,
    /// Espera inicial e teto do reenvio (campos, para o teste não esperar 2 s a 60 s).
    retry_base: Duration,
    retry_cap: Duration,
    /// Falhas seguidas depois das quais o timer para de armar (campo, para o teste não falhar 500 vezes).
    retry_budget: u32,
    /// Novo depósito agendado por peer depois de um `DepositFailed` (P21). Mesma estrutura e mesma espera
    /// do reenvio direto, mas conta à parte: sai no `Deposited`, ao reconectar ou ao esquecer o peer.
    deposit_retry: HashMap<PeerId, Retry>,
    /// Falhas seguidas de depósito depois das quais o timer para de armar (campo, para o teste não falhar 500 vezes).
    deposit_budget: u32,
    /// Quando a varredura por idade dos depósitos roda (P21): metade da retenção do backend depois do último
    /// depósito confirmado. `None` = nada a varrer (sem retenção declarada ou sem depósito pendente).
    sweep_due: Option<Instant>,
    /// Recusas de depósito por peer desde o último aceite (P21, auditoria I4): uma geração MLS gasta cada, e
    /// é isto que o `deposit_budget` limita. O backoff (`deposit_retry`) conta por rodada, não por recusa.
    deposit_spent: HashMap<PeerId, u32>,
    /// Rodadas de varredura por idade já feitas por peer (P21, auditoria I1): cada rodada pode re-cifrar até
    /// `MAILBOX_WINDOW` mensagens, e `sweep_budget` impõe o teto. Zera ao conectar, no ack e ao esquecer o peer.
    sweep_rounds: HashMap<PeerId, u32>,
    /// Teto de rodadas da varredura por peer (campo, para o teste não rodar 8 vezes).
    sweep_budget: u32,
    /// Endereços de escuta que cada peer informou ao conectar (`PeerIdentified`) (P32). Só memória; peer sem
    /// conversa só fica enquanto conectado (sai em `PeerDisconnected`), então o mapa é limitado pelo teto
    /// [`MAX_KNOWN_DEVICES`] e, fora de conexões vivas, pelo número de contatos.
    peer_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// Rediscagem agendada por peer que caiu com mensagem na fila (P32). Só existe com o peer desconectado e
    /// a fila não vazia; sai ao conectar, ao esvaziar a fila e ao esquecer o peer.
    redial: HashMap<PeerId, Redial>,
    /// Endereços do convite que eu aceitei (`accept`), já filtrados: último recurso da rediscagem, antes de o
    /// peer ter informado os dele. Só memória, limitado por [`MAX_KNOWN_DEVICES`], esquecido com o peer.
    invite_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// Espera inicial, teto e orçamento da rediscagem (campos, para o teste não esperar 2 s a 5 min nem 100 vezes).
    redial_base: Duration,
    redial_cap: Duration,
    redial_budget: u32,
    /// Só nos testes: cada rediscagem pedida ao nó, para o teste ver para quem e com quais endereços.
    #[cfg(test)]
    dial_log: Vec<(PeerId, Vec<Multiaddr>)>,
    /// Teto de linhas importadas por sessão de sincronização de histórico (campo, para o teste não
    /// alimentar 100 000 linhas).
    history_cap: usize,
    /// Irmãos a quem já pedi o histórico nesta conexão (zera ao desconectar).
    history_requested: std::collections::HashSet<PeerId>,
    /// Sessões de sincronização em curso (um pedido em voo por irmão): quantas linhas já recebi nela.
    history_sessions: HashMap<PeerId, usize>,
    /// Contatos cuja poda do histórico já foi avisada nesta execução (`IdentityId` não tem `Hash`).
    history_pruned_notified: Vec<IdentityId>,
    /// Envios de `HistoryRequest` em voo (id → peer); falhar um deles libera o pedido (P27a).
    history_requests: HashMap<SendId, PeerId>,
    /// Endereços que este device anuncia; vazio = os do nó (`Node::shareable_addresses`).
    advertised: Vec<Multiaddr>,
    /// Mensagens da outbox enviadas e ainda sem ack, por peer (limitadas por [`SEND_WINDOW`]).
    in_flight: HashMap<PeerId, std::collections::HashSet<MessageId>>,
    /// Caixa postal opcional (3.1) e o canal por onde ela avisa o que acontece.
    mailbox: Option<Box<dyn Mailbox>>,
    mailbox_events: Option<UnboundedReceiver<MailboxEvent>>,
    /// Depósitos pedidos e ainda sem resposta da caixa postal.
    depositing: HashMap<DepositId, (PeerId, MessageId)>,
    /// Eventos já produzidos mas ainda não entregues, em ordem.
    queue: std::collections::VecDeque<ChatEvent>,
}

impl Chat {
    /// Chat só em memória: `device_key` fornece o Peer ID da rede; a chave MLS do device é gerada
    /// e certificada por `identity`. Nada sobrevive ao processo.
    pub fn new(
        identity: &dyn IdentityProvider,
        device_key: &DeviceKey,
        config: NodeConfig,
    ) -> Result<Self, Error> {
        let device = CryptoDevice::new(
            identity,
            &device_key.public_key(),
            &device_key.nostr_public_key(),
            now_secs(),
        )?;
        Self::with_device(device, device_key, config, Outbox::memory()?)
    }

    /// Chat persistente: o estado MLS e a lista de conversas ficam no banco SQLite `db`. Ao
    /// reabrir, as conversas voltam sozinhas e já aceitam mensagens, sem novo handshake. Com `key`, os dois
    /// bancos (`db` e `db.outbox.db`) são cifrados com ela (SQLCipher, P13, ADR 0045); a política de abertura
    /// (chave errada, ausente, banco em claro) é a de `kin_crypto::open_db`.
    pub fn open(
        identity: &dyn IdentityProvider,
        device_key: &DeviceKey,
        config: NodeConfig,
        db: &Path,
        key: Option<&DbKey>,
    ) -> Result<Self, Error> {
        Self::check_databases(db, key)?;
        let device = CryptoDevice::open(
            identity,
            &device_key.public_key(),
            &device_key.nostr_public_key(),
            db,
            now_secs(),
            key,
        )?;
        Self::open_with_device(device, device_key, config, db, key)
    }

    /// Chat persistente de um device **pareado** (P30 fatia 2d-i): sem mestra nem autoridade, só com o
    /// certificado v4 que o primário emitiu e que já está no banco `db` (ver `PendingDevice`).
    /// `expected` é a identidade do primário, recebida fora de banda e guardada **fora** do banco: o
    /// certificado é conferido contra ela a cada abertura (ADR 0017). O emissor tem de ser uma autoridade:
    /// um banco criado pela mestra (certificado v3) é recusado (trinco v4, P30 3e-i).
    pub fn open_paired(
        expected: &IdentityId,
        device_key: &DeviceKey,
        config: NodeConfig,
        db: &Path,
        key: Option<&DbKey>,
    ) -> Result<Self, Error> {
        Self::check_databases(db, key)?;
        let device = CryptoDevice::open_paired(
            expected,
            &device_key.public_key(),
            &device_key.nostr_public_key(),
            db,
            key,
        )?;
        Self::open_with_device(device, device_key, config, db, key)
    }

    /// Confere a política de chave dos **dois** arquivos (`db` e a outbox ao lado) antes de abrir qualquer um:
    /// se a outbox for recusada, o banco MLS não pode já ter sido criado (e, em claro, travar a abertura
    /// seguinte com a chave certa).
    fn check_databases(db: &Path, key: Option<&DbKey>) -> Result<(), Error> {
        kin_crypto::check_db(db, key)?;
        kin_crypto::check_db(&db.with_extension("outbox.db"), key)?;
        Ok(())
    }

    /// O que `open` e `open_paired` têm em comum: outbox, confiança e conversas recarregadas do banco.
    fn open_with_device(
        device: CryptoDevice,
        device_key: &DeviceKey,
        config: NodeConfig,
        db: &Path,
        key: Option<&DbKey>,
    ) -> Result<Self, Error> {
        // A outbox fica num arquivo ao lado do banco do `crypto` (`a.db` → `a.outbox.db`), com a mesma chave.
        let outbox = Outbox::open(&db.with_extension("outbox.db"), key)?;
        let mut chat = Self::with_device(device, device_key, config, outbox)?;
        chat.trusted = chat.outbox.trusted_identities()?;
        chat.distrusted = chat.outbox.distrusted_identities()?;
        // A desconfiança vence: se um `untrust` caiu no meio (gravou a lista negra e não apagou a
        // confiança), a identidade não volta a ser confiada ao reabrir.
        chat.trusted.retain(|t| !chat.distrusted.contains(t));
        for (label, id) in chat.device.remembered()? {
            // Rótulo que não é Peer ID continua ignorado; o que não carrega é esquecido (P31 ax): o
            // handshake refaz a conversa.
            let Ok(peer) = label.parse::<PeerId>() else {
                continue;
            };
            let Some(conversation) =
                Conversation::load(&chat.device, &id).map_err(Error::while_opening(peer))?
            else {
                chat.device
                    .forget_conversation(&label)
                    .map_err(Error::while_opening(peer))?;
                continue;
            };
            // O rótulo salvo tem de bater com o Peer ID certificado do outro membro.
            if conversation
                .peer_ids()
                .map_err(Error::while_opening(peer))?
                != [peer]
            {
                chat.device
                    .forget_conversation(&label)
                    .map_err(Error::while_opening(peer))?;
                continue;
            }
            chat.conversations.insert(peer, conversation);
        }
        // Backfill do trinco por identidade (P30 3e-ii-b, ADR 0032): quem aceitou um v4 antes de o trinco
        // existir não tem a marca; as conversas v4 já gravadas a refazem. **Antes** da varredura: sem marcar
        // primeiro, um banco antigo responderia "não" e a conversa v3 sobreviveria. Erro falha a abertura.
        // P31 (as): a mesma leitura preenche o cache de identidades por conversa.
        let mut identities_by_peer = HashMap::new();
        let mut known_certificates = Vec::new();
        for (peer, conversation) in &chat.conversations {
            let certificates = conversation
                .peer_certificates()
                .map_err(Error::while_opening(*peer))?;
            let mut identities: Vec<IdentityId> = Vec::new();
            for certificate in certificates {
                if certificate.network_peer_id() == *peer {
                    known_certificates.push((*peer, certificate.clone()));
                }
                if !identities.contains(certificate.identity()) {
                    identities.push(certificate.identity().clone());
                }
                chat.device
                    .learn_regime(&certificate)
                    .map_err(Error::while_opening(*peer))?;
            }
            identities_by_peer.insert(*peer, Some(identities));
        }
        chat.conversation_identities = identities_by_peer;
        for (peer, certificate) in known_certificates {
            chat.remember_known_certificate(peer, certificate);
        }
        // Um device revogado com o processo fechado (ou cuja derrubada parou no meio) não volta vivo (P30,
        // 3d-ii-c). Antes de qualquer `set_mailbox`: a caixa postal nunca aprende o revogado. Se não consigo
        // consultar o store, não sei quem está revogado: a abertura falha (falha fechada), sem abrir "vivo".
        let Scan {
            to_drop,
            mut failures,
        } = chat.scan_revoked(None);
        if !failures.is_empty() {
            let (peer, error) = failures.swap_remove(0);
            return Err(Error::while_opening(peer)(error));
        }
        for (peer, identity, reason) in to_drop {
            chat.drop_peer(peer, identity, reason)
                .map_err(Error::while_opening(peer))?;
        }
        // Depois da varredura de revogados: quem foi derrubado não tem mais conversa e não é rediscado.
        chat.restore_peer_addrs();
        Ok(chat)
    }

    fn with_device(
        device: CryptoDevice,
        device_key: &DeviceKey,
        config: NodeConfig,
        outbox: Outbox,
    ) -> Result<Self, Error> {
        Ok(Self {
            node: Node::new(device_key.keypair().clone(), config)?,
            device,
            signer: device_key.invite_signer(),
            conversations: HashMap::new(),
            conversation_identities: HashMap::new(),
            pending: HashMap::new(),
            handshake: HashMap::new(),
            handshake_retries: HashMap::new(),
            expected: HashMap::new(),
            require_invite: false,
            hello_tokens: HashMap::new(),
            admitted: HashMap::new(),
            hello_certificate: HashMap::new(),
            known_peer_certificates: HashMap::new(),
            lost_state: HashSet::new(),
            hello_pending: HashSet::new(),
            reset_done: HashSet::new(),
            pending_state_ids: HashMap::new(),
            state_id_marks: HashMap::new(),
            first_route_pending: HashSet::new(),
            extra_connection: HashSet::new(),
            replay: HashMap::new(),
            replayed: HashSet::new(),
            late_ack: HashSet::new(),
            not_admitted_notified: HashSet::new(),
            freshness_ignored_notified: HashSet::new(),
            freshness_blocked_notified: HashSet::new(),
            require_approval: false,
            pending_approval: HashMap::new(),
            approved: HashSet::new(),
            denied: HashSet::new(),
            dialed: HashSet::new(),
            held_key_packages: HashMap::new(),
            refused_key_packages: HashSet::new(),
            refused_downgrade_packages: HashMap::new(),
            key_packages_sent: HashMap::new(),
            future: HashMap::new(),
            stale_recovered: HashMap::new(),
            from_mailbox: false,
            recovering: HashMap::new(),
            outbox,
            connected: Default::default(),
            announced: Default::default(),
            devices_announced: Default::default(),
            lists_acted: Default::default(),
            household: HashMap::new(),
            trusted: Vec::new(),
            distrusted: Vec::new(),
            contact_devices: HashMap::new(),
            last_sibling_announce: HashMap::new(),
            revocations_seen: HashMap::new(),
            revocations_global: (Instant::now(), 0),
            revocation_window: REVOCATION_WINDOW,
            revocation_refunds: (Instant::now(), 0),
            revocations_sent: HashMap::new(),
            revocation_resend_gap: REVOCATION_RESEND_GAP,
            revocations_checked: Default::default(),
            revocations_cursor: HashMap::new(),
            freshness_seen: HashMap::new(),
            emitted_freshness: None,
            freshness_sent: HashMap::new(),
            freshness_checked: Default::default(),
            #[cfg(test)]
            transmitted: Vec::new(),
            #[cfg(test)]
            revocation_encrypt_budget: None,
            #[cfg(test)]
            revocation_encrypt_recovers: false,
            sibling_pending: Default::default(),
            sibling_announce_gap: SIBLING_ANNOUNCE_MIN,
            retry: HashMap::new(),
            retry_base: RETRY_BASE,
            retry_cap: RETRY_CAP,
            retry_budget: RETRY_BUDGET,
            deposit_retry: HashMap::new(),
            deposit_budget: RETRY_BUDGET,
            sweep_due: None,
            deposit_spent: HashMap::new(),
            sweep_rounds: HashMap::new(),
            sweep_budget: SWEEP_BUDGET,
            peer_addrs: HashMap::new(),
            redial: HashMap::new(),
            invite_addrs: HashMap::new(),
            redial_base: REDIAL_BASE,
            redial_cap: REDIAL_CAP,
            redial_budget: REDIAL_BUDGET,
            #[cfg(test)]
            dial_log: Vec::new(),
            history_cap: MAX_SYNC_ENTRIES,
            history_requested: Default::default(),
            history_requests: HashMap::new(),
            history_sessions: HashMap::new(),
            history_pruned_notified: Vec::new(),
            advertised: Vec::new(),
            in_flight: HashMap::new(),
            mailbox: None,
            mailbox_events: None,
            depositing: HashMap::new(),
            queue: Default::default(),
        })
    }

    /// Peers com conversa pronta (inclusive as recarregadas do banco).
    pub fn ready_peers(&self) -> Vec<PeerId> {
        self.conversations.keys().copied().collect()
    }

    pub fn peer_id(&self) -> PeerId {
        self.node.peer_id()
    }

    /// O certificado em uso por este device (o guardado no banco, se já existia).
    pub fn certificate(&self) -> &kin_identity::DeviceCertificate {
        self.device.certificate()
    }

    pub fn listen(&mut self) -> Result<(), Error> {
        Ok(self.node.listen()?)
    }

    pub fn listen_on(&mut self, addr: Multiaddr) -> Result<(), Error> {
        Ok(self.node.listen_on(addr)?)
    }

    /// Conecta direto ou, se `addr` for um endereço de circuito (`.../p2p-circuit/p2p/<peer>`), por
    /// um relay.
    ///
    /// Com o portão ([`Chat::set_require_invite`]) ligado, discar com o Peer ID fixado (`/p2p/<id>`, o
    /// último do endereço) admite esse peer sem token: o ato é seu, e o outro lado prova o Peer ID no
    /// handshake. Sem `/p2p/<id>` não há quem admitir e o portão segue valendo (ADR 0039).
    pub fn dial(&mut self, addr: Multiaddr) -> Result<(), Error> {
        let pinned = pinned_peer(&addr);
        self.node.dial(addr)?;
        if let Some(peer) = pinned
            && (self.dialed.contains(&peer) || self.dialed.len() < MAX_KNOWN_DEVICES)
        {
            self.dialed.insert(peer);
        }
        Ok(())
    }

    /// Endereço pelo qual outros discam este nó através do relay `relay_addr`.
    pub fn circuit_address(&self, relay_addr: &Multiaddr) -> Multiaddr {
        self.node.circuit_address(relay_addr)
    }

    /// Convite para este device com os endereços `addrs`. Quem o aceitar só conversa se do outro lado
    /// estiver exatamente esta identidade, neste Peer ID.
    pub fn invite(&self, addrs: Vec<Multiaddr>) -> Invite {
        Invite::new(self.device.certificate().clone(), addrs)
    }

    /// Link de convite deste device com os endereços `addrs`, válido por `ttl` a partir de agora e
    /// assinado pela chave de rede do device (P18). `ttl` passa de [`MAX_INVITE_TTL`] menos 5 minutos
    /// vira esse teto (folga para relógios desencontrados): quem lê recusa validade além de 7 dias.
    ///
    /// O link é o v3 e leva um **token de uso único** (16 bytes aleatórios, na parte assinada): fica no
    /// banco até vencer, ser usado (conversa pronta) ou revogado ([`Chat::revoke_invite`]). Com
    /// [`Chat::set_require_invite`] ligado, só quem o apresenta abre conversa. Falha com
    /// `Error::TooManyInvites` se já há 16 convites vivos (ADR 0039).
    pub fn invite_link(&mut self, addrs: Vec<Multiaddr>, ttl: Duration) -> Result<String, Error> {
        let ttl = ttl.min(MAX_INVITE_TTL - INVITE_CLOCK_SLACK);
        let now = now_secs();
        let expires_at = now.saturating_add(ttl.as_secs());
        let token: [u8; 16] = rand::random();
        self.outbox.add_invite_token(&token, expires_at, now)?;
        Ok(self
            .invite(addrs)
            .to_link_with_token(&self.signer, expires_at, token))
    }

    /// Convites emitidos por este device que ainda não foram usados nem venceram (P18, ADR 0039). Um erro
    /// de leitura do banco aparece como lista vazia.
    pub fn invites(&self) -> Vec<LiveInvite> {
        self.outbox
            .live_invite_tokens(now_secs())
            .unwrap_or_default()
            .into_iter()
            .map(|(token, expires_at)| LiveInvite {
                id: invite_id(&token),
                expires_at,
            })
            .collect()
    }

    /// Revoga o convite vivo cujo `id` começa por `prefix` (maiúsculas valem). `Ok(false)` se nenhum bate;
    /// prefixo com menos de 4 caracteres ou que bate em mais de um é `Error::InvalidInvite` (nada é
    /// revogado por engano).
    pub fn revoke_invite(&mut self, prefix: &str) -> Result<bool, Error> {
        // Mínimo de 4 caracteres: um prefixo curto demais revoga "o único que bate" por engano.
        if prefix.len() < 4 {
            return Err(Error::InvalidInvite);
        }
        let prefix = prefix.to_ascii_lowercase();
        let prefix = prefix.as_str();
        let now = now_secs();
        let mut matches = self
            .outbox
            .live_invite_tokens(now)?
            .into_iter()
            .filter(|(token, _)| invite_id(token).starts_with(prefix));
        let Some((token, _)) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            return Err(Error::InvalidInvite);
        }
        // Quem já apresentou o token no `Hello`, mas ainda não virou conversa, perde a vaga também.
        self.admitted.retain(|_, admitted| *admitted != token);
        // O mesmo vale para os pedidos de entrada (P18 d): sem token apresentado não há o que aprovar.
        let admitted = &self.admitted;
        self.pending_approval
            .retain(|peer, _| admitted.contains_key(peer));
        self.approved.retain(|peer| admitted.contains_key(peer));
        self.outbox.take_invite_token(&token, now)
    }

    /// Com `true`, quem não é conhecido só abre conversa se apresentar um token vivo de um convite meu
    /// (P18, ADR 0039). Conhecido é quem já tem conversa, quem eu discei por convite (`accept`) e os
    /// devices de uma identidade confiável. Padrão `false`: a biblioteca segue aberta; o aplicativo liga
    /// a exigência.
    pub fn set_require_invite(&mut self, require: bool) {
        self.require_invite = require;
    }

    /// P18 (d): com `true` (e o portão de [`Chat::set_require_invite`] ligado), quem chega com um token vivo
    /// **não** abre conversa sozinho: vira pedido pendente (`ChatEvent::AdmissionRequested`, com a identidade
    /// que ele apresentou) até [`Chat::approve`]; [`Chat::deny`] o dispensa. O token só é gasto quando a
    /// conversa nasce, então um pedido pendente ou negado não queima o link. Padrão `false`.
    pub fn set_require_approval(&mut self, require: bool) {
        self.require_approval = require;
    }

    /// Aprova o pedido pendente de `peer` e retoma o handshake: com o `KeyPackage` dele guardado (eu de menor
    /// Peer ID) a conversa nasce agora; sendo eu o de maior Peer ID, mando o meu `KeyPackage`, que não saiu
    /// enquanto o pedido esperava. `Ok(false)` se `peer` não tem pedido pendente ou o token dele já não vale
    /// (gasto por outro, revogado) ou o certificado apresentado é recusado (revogado, ou v3 de identidade já em
    /// v4): nada é aprovado.
    pub fn approve(&mut self, peer: PeerId) -> Result<bool, Error> {
        // P31 (au5 b): recusado não é aprovado; a pergunta vem antes de consumir o pedido (erro de leitura).
        if !self.pending_approval.contains_key(&peer) || self.presented_refused(&peer)? {
            return Ok(false);
        }
        let live = match self.admitted.get(&peer) {
            Some(token) => self.outbox.invite_token_is_live(token, now_secs())?,
            None => false,
        };
        self.pending_approval.remove(&peer);
        if !live {
            return Ok(false);
        }
        self.approved.insert(peer);
        if let Some(key_package) = self.held_key_packages.remove(&peer) {
            self.on_key_package(peer, &key_package)?;
        } else if self.connected.contains(&peer)
            && self.peer_id() > peer
            && !self.conversations.contains_key(&peer)
        {
            let key_package = self.device.key_package()?;
            self.transmit(peer, &Envelope::KeyPackage(key_package));
        }
        Ok(true)
    }

    /// Nega o pedido pendente de `peer`: descarta o `KeyPackage` guardado e não pergunta de novo nesta conexão.
    /// O token **segue vivo** (revogá-lo é [`Chat::revoke_invite`]). `false` se não havia pedido.
    pub fn deny(&mut self, peer: PeerId) -> bool {
        if self.pending_approval.remove(&peer).is_none() {
            return false;
        }
        self.held_key_packages.remove(&peer);
        self.denied.insert(peer);
        true
    }

    /// Pedidos de entrada esperando `approve` ou `deny`: peer e identidade apresentada.
    pub fn pending_approvals(&self) -> Vec<(PeerId, IdentityId)> {
        self.pending_approval
            .iter()
            .map(|(peer, identity)| (*peer, identity.clone()))
            .collect()
    }

    /// Convite com os endereços que o nó considera compartilháveis (circuito de relay, externos e
    /// escuta de IP global; ver `Node::shareable_addresses`). Vazio se ainda não há nenhum.
    pub fn shareable_invite(&self) -> Invite {
        self.invite(self.node.shareable_addresses())
    }

    /// Como [`Chat::shareable_invite`], mas só com endereços de circuito de relay: o link não revela o IP
    /// de quem o gera (P18 b). Vazio se ainda não há reserva num relay.
    pub fn shareable_invite_via_relay(&self) -> Invite {
        self.invite(self.node.shareable_circuit_addresses())
    }

    /// Fixa os endereços que este device anuncia na lista de devices (IP fixo, port-forward, testes).
    /// Vazio (o padrão) usa os do nó, os mesmos de [`Chat::shareable_invite`].
    pub fn set_advertised_addrs(&mut self, addrs: Vec<Multiaddr>) {
        self.advertised = addrs;
    }

    /// O convite deste device como vai na `DeviceList`.
    fn own_invite(&self) -> Invite {
        let addrs = if self.advertised.is_empty() {
            self.node.shareable_addresses()
        } else {
            self.advertised.clone()
        };
        self.invite(addrs)
    }

    /// Passa a confiar em `identity`: processo a lista de devices dela e anuncio a ela o meu convite
    /// (inclusive aos devices dela que já estão conectados: a lista só saía quando a conversa ficava
    /// pronta). A confiança é gravada no banco e sobrevive a reiniciar. `accept` já faz isto para o
    /// dono do convite aceito. Quem só conectou a mim não é aceito: o aplicativo chama isto quando o
    /// usuário confirma o contato (ex.: ao ver `ConversationReady`).
    pub fn trust(&mut self, identity: IdentityId) -> Result<(), Error> {
        if self.is_trusted(&identity) {
            return Ok(());
        }
        // Confiar de propósito tira a identidade da lista negra do `untrust`.
        if self.is_distrusted(&identity) {
            self.outbox.remove_distrusted(&identity)?;
            self.distrusted.retain(|distrusted| *distrusted != identity);
        }
        self.outbox.add_trusted(&identity)?;
        self.trusted.push(identity.clone());
        let to_announce: Vec<PeerId> = self
            .connected
            .iter()
            .copied()
            .filter(|peer| {
                self.conversations
                    .get(peer)
                    .and_then(|conversation| conversation.peers().ok())
                    .is_some_and(|peers| peers.as_slice() == std::slice::from_ref(&identity))
            })
            .collect();
        for peer in to_announce {
            self.announce_devices(peer);
        }
        Ok(())
    }

    /// Deixa de confiar em `identity`: para de processar a lista de devices dela e de anunciar-lhe o meu
    /// convite, esquece os devices dela em `contact_devices` e `expected`, e a põe numa lista negra
    /// gravada no banco, para que a confiança que um irmão repassa não a aceite de volta. Só `trust`
    /// ou `accept` explícitos a tiram dela. **Não** bloqueia mensagens: a conversa existente continua, e
    /// o que a identidade já sabe de mim (endereços anunciados antes) continua sabido. A minha própria
    /// identidade é recusada: os meus devices são família, não contatos.
    pub fn untrust(&mut self, identity: &IdentityId) -> Result<(), Error> {
        if identity == self.device.identity() {
            return Err(Error::OwnIdentity);
        }
        // Lista negra primeiro: se o passo seguinte falhar, o lado seguro (desconfiar) já está gravado.
        self.outbox.add_distrusted(identity)?;
        self.outbox.remove_trusted(identity)?;
        if !self.distrusted.contains(identity) {
            self.distrusted.push(identity.clone());
        }
        self.trusted.retain(|trusted| trusted != identity);
        self.contact_devices
            .retain(|_, invite| invite.identity() != identity);
        self.expected.retain(|_, owner| owner != identity);
        self.recovering.retain(|_, (owner, _)| owner != identity);
        Ok(())
    }

    /// Esqueço a prova de frescor que guardo de `identity` (P41 a, `/forget-proof`), só por ato da pessoa:
    /// nenhum caminho remoto chama. Sem a prova, a identidade deixa de ser barrada (`identity_proof_expired` lê
    /// só a prova), o aviso da 4e some (`freshness_of` dá `None`) e o que estava parado na fila dela sai. **Custo
    /// aceito (ADR 0048):** sem linha guardada não há rank a vencer, então a próxima prova válida grava, inclusive
    /// uma de uma autoridade que a identidade já trocou, mesmo recém-emitida por quem ainda tenha a chave antiga
    /// (só um device da própria identidade a entrega, #606). **Limite:** as marcas "já avisei nesta conexão"
    /// (`freshness_ignored_notified`, `freshness_blocked_notified`) não são limpas: depois do forget, na mesma
    /// conexão, um novo `FreshnessNotKept` ou um novo descarte não reaviso (só `PeerDisconnected` as zera). Os
    /// tombstones ficam. Idempotente (sem prova é
    /// `Ok`). A minha identidade é recusada (`OwnIdentity`): ela nunca é barrada, e apagar a prova dela só
    /// reabriria esse furo sem destravar nada.
    pub fn forget_freshness(&mut self, identity: &IdentityId) -> Result<(), Error> {
        if identity == self.device.identity() {
            return Err(Error::OwnIdentity);
        }
        self.device.forget_freshness(identity)?;
        self.resume_sending_to(identity);
        Ok(())
    }

    /// Desconfio de `identity` (`untrust`)?
    fn is_distrusted(&self, identity: &IdentityId) -> bool {
        self.distrusted.contains(identity)
    }

    /// `identity` é a minha ou foi aceita?
    fn is_trusted(&self, identity: &IdentityId) -> bool {
        identity == self.device.identity() || self.trusted.contains(identity)
    }

    /// Lista completa, só para irmãos: o meu convite, os dos irmãos e os dos devices de contatos que
    /// conheço (cada grupo em ordem de Peer ID), até o teto do codec.
    fn device_list(&self) -> Vec<Invite> {
        let sorted = |map: &HashMap<PeerId, Invite>| {
            let mut invites: Vec<Invite> = map.values().cloned().collect();
            invites.sort_by_key(|invite| invite.peer_id());
            invites
        };
        std::iter::once(self.own_invite())
            .chain(sorted(&self.household))
            .chain(sorted(&self.contact_devices))
            .take(crate::payload::MAX_DECODED_DEVICES)
            .collect()
    }

    /// O que anunciar a `peer`: irmão recebe a lista completa; contato aceito, só o meu convite (os
    /// meus outros devices o acham pelos irmãos, sem eu entregar o endereço de todos a ele); quem não
    /// aceitei, nada (privacidade, auditoria I4).
    fn device_list_for(&self, peer: &PeerId) -> Option<Vec<Invite>> {
        let identity = match self.conversations.get(peer)?.peers().ok()?.as_slice() {
            [identity] => identity.clone(),
            _ => return None,
        };
        if identity == *self.device.identity() {
            Some(self.device_list())
        } else if self.is_trusted(&identity) {
            Some(vec![self.own_invite()])
        } else {
            None
        }
    }

    fn is_sibling(&self, peer: &PeerId) -> bool {
        self.conversations
            .get(peer)
            .and_then(|c| c.peers().ok())
            .is_some_and(|peers| peers.as_slice() == std::slice::from_ref(self.device.identity()))
    }

    /// Aceita um convite: disca o dono dele e, no handshake, **exige** a identidade do convite.
    /// Identidade errada vira `ChatEvent::Dropped` e nunca uma conversa.
    ///
    /// **Não confere validade**: ela vive só no link, e quem confere é `Invite::from_link`. Quem
    /// guardar um `Invite` e chamar `accept` depois aceita um convite que já pode ter vencido (ADR 0033).
    ///
    /// Confere o certificado (`Invite::new` não o confere) e recusa com `Error::RevokedInvite`, antes de
    /// gravar qualquer coisa, o convite de um device que tem tombstone neste device (P31 B1). Erro de
    /// leitura do store também recusa (falha fechado): nada foi gravado e a pessoa pode repetir. Do mesmo
    /// jeito, recusa com `Error::Crypto(Downgrade)` o convite v3 de uma identidade já em v4.
    pub fn accept(&mut self, invite: &Invite) -> Result<(), Error> {
        let peer = invite.peer_id();
        if peer == self.peer_id() {
            return Err(Error::InvalidInvite);
        }
        invite
            .certificate()
            .verify()
            .map_err(|_| Error::InvalidInvite)?;
        if self.device.is_revoked(invite.certificate())? {
            return Err(Error::RevokedInvite);
        }
        // P31: o v3 de uma identidade já em v4 nunca viraria conversa (ADR 0031); aceito, o link não daria
        // sinal nenhum, e o outro lado poderia formar uma conversa só dele.
        if self.device.is_downgraded(invite.certificate())? {
            return Err(CryptoError::Downgrade.into());
        }
        self.trust(invite.identity().clone())?;
        // P31 (au5 b): outro certificado lembrado nesta conexão, já recusado ou que venha a ser, recusaria o
        // `KeyPackage` ou o `Welcome` de quem convidou, e a recusa anterior de um `KeyPackage` também. O do
        // próprio convite fica, para o tombstone que chegar depois. O pedido e o `KeyPackage` que esperavam
        // pelo certificado esquecido saem com ele: a varredura já não os alcançaria.
        if self
            .hello_certificate
            .get(&peer)
            .is_some_and(|certificate| certificate != invite.certificate())
        {
            self.hello_certificate.remove(&peer);
            self.held_key_packages.remove(&peer);
            self.forget_approval(&peer);
        }
        self.refused_key_packages.remove(&peer);
        self.expected.insert(peer, invite.identity().clone());
        // O token do link v3 vai no `Hello` a este peer (e só a ele) até a conversa ficar pronta.
        match invite.token() {
            Some(token) => {
                // Cheio, sai uma entrada qualquer: quem enche isto é o usuário aceitando links, e uma
                // aceitação nova não pode perder o token em silêncio (auditoria, médio 2).
                if !has_room(&self.hello_tokens, &peer) {
                    let evict = self.hello_tokens.keys().next().copied();
                    if let Some(evict) = evict {
                        self.hello_tokens.remove(&evict);
                    }
                }
                self.hello_tokens.insert(peer, token);
            }
            None => {
                self.hello_tokens.remove(&peer);
            }
        }
        // Guarda onde o convite diz que o peer está, para a rediscagem ter por onde começar (P32,I3).
        let addrs = dial_addrs(invite.addrs(), false);
        if !addrs.is_empty() && has_room(&self.invite_addrs, &peer) {
            self.invite_addrs.insert(peer, addrs);
        }
        // Já conectado e sem conversa: o `Hello` desta conexão saiu antes do link, sem o token (e o do outro
        // lado foi recusado pelo portão), e o `dial_peer` abaixo não faz nada com a conexão existente.
        // Reapresento o `Hello` com o token; o de maior Peer ID só manda o `KeyPackage` ao receber o `Hello`
        // do outro, que já passou, então o mando junto (achado do lab, PR 3b).
        if self.connected.contains(&peer) && !self.conversations.contains_key(&peer) {
            self.send_hello(peer);
            if self.peer_id() > peer {
                // Sem `?`: o estado do aceite já foi gravado acima, e um erro de storage aqui não pode
                // devolver `Err` com o convite meio aceito (auditoria do PR 3b, baixo 2).
                match self.device.key_package() {
                    Ok(key_package) => {
                        self.transmit(peer, &Envelope::KeyPackage(key_package));
                    }
                    Err(e) => self.drop_message(peer, e.into()),
                }
            }
        }
        Ok(self.node.dial_peer(peer, invite.addrs().to_vec())?)
    }

    /// Liga uma caixa postal (3.1): com o peer offline, as mensagens da outbox são cifradas e
    /// depositadas nela, e o que ela entregar a este device entra como se tivesse vindo direto.
    pub fn set_mailbox(&mut self, mailbox: impl Mailbox + 'static) {
        let (events, receiver) = futures::channel::mpsc::unbounded();
        let mut mailbox = Box::new(mailbox);
        // Ensinar ANTES de ligar: um backend assíncrono começa a entregar assim que `attach` roda, e o
        // que chegar de um par ainda desconhecido seria descartado. Conversas recarregadas do banco
        // entram aqui; as novas são ensinadas em `ready`.
        for (peer, conversation) in &self.conversations {
            if let Some(nostr) = conversation
                .peer_nostr_keys()
                .ok()
                .and_then(|keys| keys.into_iter().next())
            {
                mailbox.learn_peer(*peer, nostr);
            }
            // Onde o contato recebe, guardado de uma sessão anterior.
            if let Ok(Some(relays)) = self.outbox.peer_relays(peer) {
                mailbox.learn_relays(*peer, relays);
            }
        }
        mailbox.attach(events);
        self.mailbox = Some(mailbox);
        self.mailbox_events = Some(receiver);
        // Varredura inicial (P21): o que já estava na fila sai agora, não no próximo envio ou queda. Peer
        // conectado fica de fora: a fila dele sai pelo caminho direto.
        let offline: Vec<PeerId> = self
            .conversations
            .keys()
            .filter(|peer| !self.connected.contains(peer))
            .copied()
            .collect();
        for peer in offline {
            self.deposit(peer);
        }
        // Depois de reiniciar, o que já estava depositado envelhece sem ninguém para re-depositar: só o
        // `Deposited` armava a varredura, e talvez nenhum aconteça (auditoria I2).
        if self.conversations.keys().any(|peer| self.queued(peer) > 0) {
            self.arm_sweep();
        }
    }

    /// Diz à caixa postal a chave Nostr do `peer`, lida do certificado dele (já validado pelo MLS).
    fn teach_mailbox(&mut self, peer: PeerId) {
        let Some(mailbox) = self.mailbox.as_mut() else {
            return;
        };
        let nostr = self
            .conversations
            .get(&peer)
            .and_then(|c| c.peer_nostr_keys().ok())
            .and_then(|keys| keys.into_iter().next());
        if let Some(nostr) = nostr {
            mailbox.learn_peer(peer, nostr);
        }
    }

    /// Quantas mensagens esperam na outbox por este peer (ainda sem confirmação de entrega).
    pub fn queued(&self, peer: &PeerId) -> usize {
        self.outbox.entries(peer).map_or(0, |entries| entries.len())
    }

    /// Há conversa E2EE pronta com o peer?
    pub fn is_ready(&self, peer: &PeerId) -> bool {
        self.conversations.contains_key(peer)
    }

    /// **Só para testes de integração** (P9 c, ADR 0041): gira a chave da conversa com `peer` e **descarta o
    /// commit** em vez de enviá-lo. Daí em diante o que este lado cifra está numa época que o outro não
    /// alcança, que é o que faz o `Stale` nascer. Em produção o commit sempre sai; não use fora de teste.
    #[doc(hidden)]
    pub fn rotate_keys_dropping_commit(&mut self, peer: PeerId) -> Result<(), Error> {
        let conversation = self
            .conversations
            .get_mut(&peer)
            .ok_or(Error::NoConversation(peer))?;
        conversation.rotate_keys()?;
        Ok(())
    }

    /// Põe `text` na outbox do peer e tenta enviar; `parent` faz a mensagem responder a outra
    /// (thread). A mensagem só é cifrada na hora de sair. Se o peer está offline, a janela está cheia
    /// ou o envio falha, chega [`ChatEvent::Queued`] e ela sai sozinha quando der; a entrega chega
    /// depois como [`ChatEvent::Delivered`]. Se, enquanto ela espera na fila (sem ack, mesmo depositada), a
    /// conversa com o device deixar de ser só com o destinatário (P31), ela é descartada e chega
    /// [`ChatEvent::SendFailed`].
    pub fn send(
        &mut self,
        peer: PeerId,
        text: impl Into<String>,
        parent: Option<MessageId>,
    ) -> Result<MessageId, Error> {
        if !self.conversations.contains_key(&peer) {
            return Err(Error::NoConversation(peer));
        }
        // P30 4f: antes de gravar qualquer coisa.
        if let Some(contact) = self.sole_identity(&peer)
            && self.identity_proof_expired(&contact, now_secs())
        {
            return Err(Error::FreshnessExpired(contact.to_base58()));
        }
        let message = Message::new(text.into(), parent);
        // Histórico (P10a), antes de enfileirar: uma queda no meio não perde a linha. Só se a conversa
        // tem exatamente uma identidade do outro lado (a mesma regra de `device_list_for`).
        if let Some(contact) = self.sole_identity(&peer) {
            self.record_history(&contact, true, &message)?;
        }
        self.queue_and_flush(&[(peer, None)], &message)?;
        Ok(message.id)
    }

    /// A identidade do outro lado da conversa com `peer`, se for exatamente uma.
    fn sole_identity(&self, peer: &PeerId) -> Option<IdentityId> {
        match self.conversations.get(peer)?.peers().ok()?.as_slice() {
            [identity] => Some(identity.clone()),
            _ => None,
        }
    }

    /// Histórico local da conversa com `contact` (a minha própria identidade para "notas para mim"),
    /// do mais antigo ao mais novo, até `limit` linhas depois do cursor `after` (o `seq` da última
    /// linha já lida; `None` = do começo). Cada mensagem lógica aparece uma vez, venha de contato,
    /// de mim ou do espelho de um irmão.
    pub fn history(
        &self,
        contact: &IdentityId,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, Error> {
        self.outbox.history(contact, after, limit)
    }

    /// As últimas `limit` linhas gravadas da conversa com `contact`, na ordem de gravação, sem ler o
    /// que vem antes: uma linha ilegível dentro do trecho é erro; antes dele, não é vista.
    pub fn history_tail(
        &self,
        contact: &IdentityId,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, Error> {
        self.outbox.history_tail(contact, limit)
    }

    /// Teto de linhas do histórico **por contato** (padrão 10 000; `None` = sem teto). Passando do
    /// teto, as linhas mais antigas daquela conversa são apagadas, sem volta, na próxima gravação;
    /// baixar o teto não apaga na hora.
    pub fn set_history_limit(&mut self, limit: Option<std::num::NonZeroUsize>) {
        self.outbox.set_history_limit(limit);
    }

    /// Grava no histórico pelo `Outbox` e avisa a 1ª poda de cada contato nesta execução (P26a).
    /// Devolve se a linha entrou (a 1ª gravação de um id vence).
    fn record_history(
        &mut self,
        contact: &IdentityId,
        outgoing: bool,
        message: &Message,
    ) -> Result<bool, Error> {
        let recorded = self.outbox.record_history(contact, outgoing, message)?;
        if recorded.pruned > 0 && !self.history_pruned_notified.contains(contact) {
            self.history_pruned_notified.push(contact.clone());
            if let Some(limit) = self.outbox.history_limit() {
                self.queue.push_back(ChatEvent::HistoryPruned {
                    contact: contact.clone(),
                    limit: limit.get(),
                });
            }
        }
        Ok(recorded.inserted)
    }

    /// Teto de linhas do histórico **por contato** em vigor: o que [`Chat::set_history_limit`]
    /// configurou ou, se ninguém chamou, o padrão (`DEFAULT_HISTORY_LIMIT`, em `outbox.rs`);
    /// `None` = sem teto.
    pub fn history_limit(&self) -> Option<std::num::NonZeroUsize> {
        self.outbox.history_limit()
    }

    /// Devices da `identity` com conversa pronta, em ordem de Peer ID. Sai dos certificados das
    /// conversas (a identidade do outro membro), então não há lista separada para ficar velha.
    pub fn devices_of(&self, identity: &IdentityId) -> Vec<PeerId> {
        let mut devices: Vec<PeerId> = self
            .conversations
            .iter()
            .filter(|(_, conversation)| {
                // Exatamente um outro membro. Um commit de membro pode ter levado outros ao grupo
                // (o `crypto` aceita `Add` de credencial válida), e esse grupo não é "um device de
                // `identity`": mandar texto em claro para ele vazaria para quem entrou.
                conversation
                    .peers()
                    .is_ok_and(|peers| peers.as_slice() == std::slice::from_ref(identity))
            })
            .map(|(peer, _)| *peer)
            .collect();
        devices.sort();
        devices
    }

    /// Como [`Chat::send`], mas para uma identidade: a MESMA mensagem (mesmo `MessageId`, para
    /// `parent` e deduplicação valerem entre devices) entra na fila de cada device dela que tem
    /// conversa pronta, cada um cifrado na sua própria conversa. Cada device tem a sua entrega
    /// (`Delivered`, `Queued`, depósito). Se gravar na outbox falhar no meio, as cópias já gravadas
    /// continuam e saem no próximo gatilho; o erro é devolvido.
    pub fn send_to(
        &mut self,
        identity: &IdentityId,
        text: impl Into<String>,
        parent: Option<MessageId>,
    ) -> Result<MessageId, Error> {
        let devices = self.devices_of(identity);
        if devices.is_empty() {
            return Err(Error::UnknownIdentity(identity.to_base58()));
        }
        // P30 4f: antes de gravar qualquer coisa.
        if self.identity_proof_expired(identity, now_secs()) {
            return Err(Error::FreshnessExpired(identity.to_base58()));
        }
        let message = Message::new(text.into(), parent);
        // Histórico (P10a): a mensagem lógica, uma vez; as cópias por device são detalhe de entrega.
        self.record_history(identity, true, &message)?;
        let mut targets: Vec<(PeerId, Option<IdentityId>)> =
            devices.into_iter().map(|peer| (peer, None)).collect();
        // Espelho: meus outros devices recebem "enviei isto a `identity`" para mostrar na conversa.
        // Para mim mesma não: o irmão já recebe a mensagem comum, e o espelho a duplicaria.
        let own = self.device.identity().clone();
        if *identity != own {
            targets.extend(
                self.devices_of(&own)
                    .into_iter()
                    .map(|peer| (peer, Some(identity.clone()))),
            );
        }
        self.queue_and_flush(&targets, &message)?;
        Ok(message.id)
    }

    /// Grava `message` na outbox de cada alvo e só então tenta enviar; quem não saiu direto avisa
    /// `Queued`. O alvo com `Some(to)` é um espelho (ver [`Outbox::enqueue_mirror`]).
    fn queue_and_flush(
        &mut self,
        targets: &[(PeerId, Option<IdentityId>)],
        message: &Message,
    ) -> Result<(), Error> {
        for (peer, mirror_to) in targets {
            match mirror_to {
                Some(to) => self.outbox.enqueue_mirror(peer, message, to)?,
                None => match self.sole_identity(peer) {
                    Some(identity) => self.outbox.enqueue_for(peer, message, &identity)?,
                    None => self.outbox.enqueue(peer, message)?,
                },
            }
        }
        for &(peer, _) in targets {
            self.flush(peer);
            if !self.is_in_flight(&peer, &message.id) {
                self.queue.push_back(ChatEvent::Queued {
                    peer,
                    message: message.id,
                });
            }
        }
        Ok(())
    }

    /// P36 (ADR 0044): guarda a mensagem que acabou de receber ack **dentro da janela da conexão extra**, antes
    /// de a outbox a apagar. Teto [`MAX_REPLAY`] por peer (sai a mais velha). Erro de leitura do banco: não guarda
    /// (o reenvio é um reforço, nunca bloqueia o ack).
    fn keep_for_replay(&mut self, peer: PeerId, id: &MessageId) {
        let Ok(entries) = self.outbox.entries(&peer) else {
            return;
        };
        let Some(message) = entries.into_iter().find(|m| m.id == *id) else {
            return;
        };
        // O destino também é lido do banco: erro de leitura não guarda (um destino ilegível não pode virar "sem destino").
        let Ok(destination) = self.outbox.destination(&peer, id) else {
            return;
        };
        let kept = self.replay.entry(peer).or_default();
        // Poda por idade a cada entrada: numa conexão longa com a janela aberta o buffer não guarda texto velho.
        kept.retain(|(_, _, acked_at)| acked_at.elapsed() <= REPLAY_MAX_AGE);
        kept.push_back((message, destination, Instant::now()));
        while kept.len() > MAX_REPLAY {
            kept.pop_front();
        }
    }

    /// P36 (ADR 0044): a conversa com `peer` foi refeita porque ele perdeu o banco. O que recebeu ack na janela da
    /// conexão extra (e não passou de [`REPLAY_MAX_AGE`]) volta à outbox com o mesmo `MessageId` e sai cifrado na
    /// conversa nova; o ack dele não emite `Delivered` de novo. A janela fecha: a conversa nova é a de agora. O que
    /// estava **em voo** agora (cifrado na conversa antiga, sem ack) ainda pode ser confirmado por um `b` trocado:
    /// o ack tardio dele também volta à outbox (`late_ack`).
    fn replay_after_reset(&mut self, peer: PeerId) {
        self.extra_connection.remove(&peer);
        if let Some(flying) = self.in_flight.get(&peer) {
            self.late_ack.extend(flying.iter().map(|id| (peer, *id)));
        }
        self.requeue_kept(peer, true);
    }

    /// Recoloca na outbox, com o mesmo `MessageId`, o que `keep_for_replay` guardou e ainda não envelheceu.
    /// `silent`: a aplicação já viu o `Delivered` dessas mensagens, então o ack do reenvio não o emite de novo
    /// (o ack tardio de uma mensagem que estava em voo **não** é silencioso: ela nunca foi dada por entregue).
    fn requeue_kept(&mut self, peer: PeerId, silent: bool) {
        let Some(kept) = self.replay.remove(&peer) else {
            return;
        };
        for (message, destination, acked_at) in kept {
            if acked_at.elapsed() > REPLAY_MAX_AGE {
                continue;
            }
            let requeued = match &destination {
                Some(identity) => self.outbox.enqueue_for(&peer, &message, identity),
                None => self.outbox.enqueue(&peer, &message),
            };
            if let Err(e) = requeued {
                self.drop_message(peer, e);
                continue;
            }
            if silent {
                self.replayed.insert((peer, message.id));
            }
        }
    }

    fn leave_flight(&mut self, peer: PeerId, message: &MessageId) {
        if let Some(flying) = self.in_flight.get_mut(&peer) {
            flying.remove(message);
        }
    }

    fn is_in_flight(&self, peer: &PeerId, message: &MessageId) -> bool {
        self.in_flight
            .get(peer)
            .is_some_and(|flying| flying.contains(message))
    }

    /// Com o peer conectado, envia o que está na outbox direto; sem conexão, deposita na caixa
    /// postal (se houver uma ligada).
    fn flush(&mut self, peer: PeerId) {
        if self.connected.contains(&peer) {
            self.send_direct(peer);
        } else {
            self.deposit(peer);
            self.start_redial(peer);
        }
    }

    /// Deposita na caixa postal as mensagens da outbox do peer que ainda não foram depositadas, da
    /// mais antiga à mais nova, até [`MAILBOX_WINDOW`] (contando as depositadas e as pedidas). A
    /// mensagem continua na outbox: só o ack do envio direto a tira.
    fn deposit(&mut self, peer: PeerId) {
        let Some(mailbox) = self.mailbox.as_ref() else {
            return;
        };
        // P30 4f: não deposita para quem tem a prova guardada vencida (a mensagem segue na outbox).
        if self.peer_blocked_by_freshness(&peer) {
            return;
        }
        // O relay guarda por `retention`: o que foi depositado há mais da metade disso e segue sem ack
        // volta para a fila de depósito, antes de o relay esquecê-lo.
        if let Some(retention) = mailbox.retention()
            && let Err(e) = self
                .outbox
                .expire_deposits(&peer, now_secs().saturating_sub(retention.as_secs() / 2))
        {
            return self.drop_message(peer, e);
        }
        let waiting = match self.outbox.undeposited(&peer) {
            Ok(waiting) => waiting,
            Err(e) => return self.drop_message(peer, e),
        };
        for message in waiting {
            if self
                .depositing
                .values()
                .any(|(p, m)| *p == peer && *m == message.id)
            {
                continue;
            }
            let asked = self.depositing.values().filter(|(p, _)| *p == peer).count();
            let done = match self.outbox.deposited_count(&peer) {
                Ok(done) => done,
                Err(e) => return self.drop_message(peer, e),
            };
            if asked + done >= MAILBOX_WINDOW {
                break;
            }
            let plaintext = match self.outgoing_plaintext(&peer, &message) {
                Ok(Some(plaintext)) => plaintext,
                Ok(None) => continue,
                Err(e) => return self.drop_message(peer, e),
            };
            let Some(conversation) = self.conversations.get_mut(&peer) else {
                return;
            };
            let wire = match conversation.encrypt(&plaintext) {
                Ok(wire) => wire,
                Err(e) => return self.drop_message(peer, e.into()),
            };
            if let Some(mailbox) = self.mailbox.as_mut() {
                let id = mailbox.deposit(peer, Envelope::Mls(wire).encode());
                self.depositing.insert(id, (peer, message.id));
            }
        }
    }

    /// O que se cifra para `peer` por esta entrada da outbox: a mensagem comum ou, se a entrada for
    /// um espelho (3.5), o `Payload::Sent` com a identidade de destino. `Ok(None)` = não há o que
    /// enviar e quem chama segue para a próxima entrada: a entrada já sumiu; o destino gravado está
    /// corrompido (nunca será enviável: é apagada e avisada com `Dropped`, para não travar a fila
    /// inteira do peer); ou a mensagem foi escrita para uma identidade e a conversa de agora não é só com ela
    /// (P31: descartada com `SendFailed`); ou o espelho é de um peer cuja conversa agora não é de um device da
    /// minha identidade (P43: descartado em silêncio). `Err` é falha do banco ou da leitura dos membros da
    /// conversa (`peers()`): falha fechada, a fila do peer não anda até o erro passar e a entrada não é apagada.
    fn outgoing_plaintext(
        &mut self,
        peer: &PeerId,
        message: &Message,
    ) -> Result<Option<Vec<u8>>, Error> {
        match self.plaintext_of(peer, message) {
            Err(Error::Malformed) => {
                self.discard_queued(peer, &message.id)?;
                self.drop_message(*peer, Error::Malformed);
                Ok(None)
            }
            other => other,
        }
    }

    /// O miolo de [`Self::outgoing_plaintext`]: `Err(Malformed)` é a entrada (tipo ou destino) ilegível, que quem
    /// chama apaga.
    fn plaintext_of(&mut self, peer: &PeerId, message: &Message) -> Result<Option<Vec<u8>>, Error> {
        match self.outbox.entry_kind(peer, &message.id)? {
            EntryKind::Plain => {
                // P31: a mensagem foi escrita para uma identidade e a conversa de agora é de outra: não sai.
                if self.queued_for_another_identity(peer, &message.id)? {
                    self.discard_queued(peer, &message.id)?;
                    self.queue.push_back(ChatEvent::SendFailed {
                        peer: *peer,
                        message: Some(message.id),
                        reason: QUEUE_DESTINATION_CHANGED.into(),
                    });
                    return Ok(None);
                }
                Ok(Some(message.encode()))
            }
            EntryKind::Mirror(to) => {
                // P43: o espelho é só para um device da minha identidade; se a conversa com `peer`
                // agora é de outra identidade (ou de um grupo), não sai. Sem conversa a fila fica (o
                // P16 a refaz; o Stale não abandona irmão). Descartado em silêncio: espelho não é
                // mensagem do usuário.
                // Não trocar a comparação por `is_sibling`/`.ok()`/`unwrap_or_default()`: o `?`
                // abaixo é fail-closed (erro de leitura não descarta nem cifra; a fila espera).
                let destination_changed = match self.conversations.get(peer) {
                    None => false,
                    Some(conversation) => {
                        conversation.peers()?.as_slice()
                            != std::slice::from_ref(self.device.identity())
                    }
                };
                if destination_changed {
                    self.discard_queued(peer, &message.id)?;
                    return Ok(None);
                }
                Ok(Some(
                    Payload::Sent {
                        to,
                        message: message.clone(),
                    }
                    .encode(),
                ))
            }
            EntryKind::Missing => Ok(None),
        }
    }

    /// P31 (furo da fila): a entrada comum `id` foi escrita para uma identidade e a conversa que existe agora com
    /// `peer` não é só com ela. **Só confere com conversa**: sem ela (o `recover_from_stale` a tira e mantém a fila
    /// de propósito, e o P16 a refaz) não há divergência, e a fila fica como está. Entrada sem destino (anterior ao
    /// esquema 11) não é conferida.
    fn queued_for_another_identity(&self, peer: &PeerId, id: &MessageId) -> Result<bool, Error> {
        let Some(conversation) = self.conversations.get(peer) else {
            return Ok(false);
        };
        let Some(written_for) = self.outbox.destination(peer, id)? else {
            return Ok(false);
        };
        Ok(conversation.peers()?.as_slice() != std::slice::from_ref(&written_for))
    }

    /// Tira a entrada `(peer, id)` da fila e do estado por peer que a referencia (voo, depósito pedido, ack
    /// tardio, reenvio do P36), para um depósito tardio não a reviver. **Não toca `pending`** (decisão do P31):
    /// o voo deste peer já sai de `leave_flight`, e o `send_to` põe o mesmo `MessageId` na fila de cada device;
    /// limpar por id apagaria o envio em voo de outro device, e o ack de um envio que ficou emite `Delivered`
    /// (verdadeiro). Pelo envio direto a mensagem nunca está em voo
    /// para este peer (o envio a pula antes). **Pelo depósito pode estar** (`undeposited` não filtra o voo): com o
    /// peer recém-desconectado, o `SendFailed` do transporte que chega depois emite `Queued` de uma linha que já
    /// saiu da fila. Não é alcançável pela troca de identidade (a conversa que muda tem de passar por uma
    /// desconexão, e sem conversa a conferência não descarta), só por entrada corrompida com a mensagem em voo, e
    /// o ramo `Malformed` já fazia o mesmo antes do P31. Um ack que chegasse emitiria `Delivered` (verdadeiro).
    fn discard_queued(&mut self, peer: &PeerId, id: &MessageId) -> Result<(), Error> {
        self.outbox.remove(peer, id)?;
        self.leave_flight(*peer, id);
        self.depositing
            .retain(|_, (p, m)| !(*p == *peer && *m == *id));
        self.late_ack.remove(&(*peer, *id));
        self.replayed.remove(&(*peer, *id));
        Ok(())
    }

    /// Envia o que está na outbox do peer, do mais antigo ao mais novo, até encher a janela
    /// ([`SEND_WINDOW`]). Cada mensagem é cifrada agora, então uma nova tentativa sai com bytes
    /// diferentes; quem recebe deduplica pelo `MessageId`.
    fn send_direct(&mut self, peer: PeerId) {
        // A fila espera o `Hello` do peer (e a troca da conversa, se ele a perdeu): ver `hello_pending`.
        if self.hello_pending.contains(&peer) || self.lost_state.contains(&peer) {
            return;
        }
        // P30 4f: a prova guardada venceu; o que está na fila fica nela até chegar uma prova nova ou a pessoa
        // apagar a guardada (`forget_freshness`, que chama `resume_sending_to`).
        if self.peer_blocked_by_freshness(&peer) {
            return;
        }
        let entries = match self.outbox.entries(&peer) {
            Ok(entries) => entries,
            Err(e) => return self.drop_message(peer, e),
        };
        for message in entries {
            let flying = self.in_flight.entry(peer).or_default();
            if flying.len() >= SEND_WINDOW {
                break;
            }
            if flying.contains(&message.id) {
                continue;
            }
            let plaintext = match self.outgoing_plaintext(&peer, &message) {
                Ok(Some(plaintext)) => plaintext,
                Ok(None) => continue,
                Err(e) => return self.drop_message(peer, e),
            };
            let Some(conversation) = self.conversations.get_mut(&peer) else {
                return;
            };
            let wire = match conversation.encrypt(&plaintext) {
                Ok(wire) => wire,
                Err(e) => return self.drop_message(peer, e.into()),
            };
            let id = self.node.send(peer, Envelope::Mls(wire).encode());
            self.pending.insert(
                id,
                PendingSend {
                    peer,
                    message: Some(message.id),
                },
            );
            self.in_flight.entry(peer).or_default().insert(message.id);
        }
    }

    /// Avança o chat até o próximo evento relevante para a aplicação.
    pub async fn next_event(&mut self) -> ChatEvent {
        loop {
            if let Some(event) = self.queue.pop_front() {
                return event;
            }
            // O que a caixa postal já avisou vem antes de esperar a rede, para um nó ocupado não
            // atrasá-la indefinidamente.
            if let Some(Ok(event)) = self.mailbox_events.as_mut().map(|rx| rx.try_recv()) {
                self.handle_mailbox(event);
                continue;
            }
            // Com re-anúncio pendente (P24) ou reenvio agendado (P19), acorda no prazo mesmo sem tráfego:
            // sem isto a lista ficaria parada numa rede quieta e a mensagem que falhou esperaria a próxima
            // conexão.
            let wake = self.wake_in();
            let node = &mut self.node;
            let mailbox_events = self.mailbox_events.as_mut();
            let waiting = async {
                let node = node.next_event();
                match mailbox_events {
                    Some(events) => {
                        let mail = events.next();
                        pin_mut!(node, mail);
                        match future::select(node, mail).await {
                            Either::Left((event, _)) => Next::Node(event),
                            Either::Right((event, _)) => Next::Mailbox(event),
                        }
                    }
                    None => Next::Node(node.await),
                }
            };
            let next = match wake {
                Some(delay) => match tokio::time::timeout(delay, waiting).await {
                    Ok(next) => next,
                    Err(_) => Next::Tick,
                },
                None => waiting.await,
            };
            match next {
                Next::Tick => {
                    self.flush_sibling_pending();
                    self.flush_due_retries();
                    self.flush_due_deposits();
                    self.expire_recovering();
                    self.flush_due_redials();
                    self.sweep_stale_deposits();
                }
                Next::Node(event) => self.handle(event),
                Next::Mailbox(Some(event)) => self.handle_mailbox(event),
                // O backend largou o canal: sem ele não há mais o que escutar.
                Next::Mailbox(None) => self.mailbox_events = None,
            }
        }
    }

    fn handle_mailbox(&mut self, event: MailboxEvent) {
        match event {
            MailboxEvent::Deposited { id } => {
                if let Some((peer, message)) = self.depositing.remove(&id) {
                    // Aceito: garante que a varredura por idade está armada.
                    self.arm_sweep();
                    if let Err(e) = self.outbox.mark_deposited(&peer, &message, now_secs()) {
                        self.drop_message(peer, e);
                    }
                    // E zera a conta de recusas, mas só se nada mais do peer ficou sem depósito (auditoria I3):
                    // o aceite de uma mensagem não pode apagar o agendamento de outra, recusada.
                    if self
                        .outbox
                        .undeposited(&peer)
                        .is_ok_and(|waiting| waiting.is_empty())
                    {
                        self.forget_deposit_retry(&peer);
                    }
                    self.queue.push_back(ChatEvent::Deposited { peer, message });
                }
            }
            MailboxEvent::RelayOutcome {
                relay,
                accepted,
                reason,
                ..
            } => self.queue.push_back(ChatEvent::MailboxRelay {
                relay,
                accepted,
                reason,
            }),
            MailboxEvent::RelaySlow { relay, .. } => {
                self.queue.push_back(ChatEvent::MailboxRelaySlow { relay })
            }
            MailboxEvent::DepositFailed { id, reason } => {
                if let Some((peer, message)) = self.depositing.remove(&id) {
                    self.schedule_deposit_retry(peer);
                    self.queue.push_back(ChatEvent::DepositFailed {
                        peer,
                        message,
                        reason,
                    });
                }
            }
            // Só mensagem MLS vem pela caixa postal. O handshake exige o Peer ID da conexão (P15),
            // que aqui seria apenas o que o backend afirma, então nunca entra por este caminho.
            MailboxEvent::Retrieved { from, blob } => match Envelope::decode(&blob) {
                Ok(Envelope::Mls(wire)) => {
                    self.from_mailbox = true;
                    self.on_envelope(from, Envelope::Mls(wire));
                    self.from_mailbox = false;
                }
                Ok(_) => self.drop_message(from, Error::Malformed),
                Err(e) => self.drop_message(from, e),
            },
        }
    }

    fn handle(&mut self, event: NodeEvent) {
        // O que venceu o prazo sai no primeiro evento depois dele (o `next_event` também acorda no prazo, sem
        // tráfego): o re-anúncio a irmão que caiu no intervalo mínimo e o reenvio da outbox.
        self.flush_sibling_pending();
        self.flush_due_retries();
        self.flush_due_deposits();
        self.expire_recovering();
        self.flush_due_redials();
        self.sweep_stale_deposits();
        match event {
            NodeEvent::Listening(addr) => self.queue.push_back(ChatEvent::Listening(addr)),
            NodeEvent::PeerConnected(peer) => {
                self.connected.insert(peer);
                // A rota que o `Node` emite logo depois é a desta 1ª conexão, não uma conexão extra (P36).
                self.first_route_pending.insert(peer);
                // Conectado, a fila sai direto (`flush` abaixo): o novo depósito agendado não faz mais sentido.
                self.forget_deposit_retry(&peer);
                self.forget_redial(&peer);
                self.sweep_rounds.remove(&peer);
                self.queue.push_back(ChatEvent::PeerConnected(peer));
                self.announce_if_ready(peer);
                // Conversa recarregada do banco: os dois lados já a têm, então dá para anunciar já.
                self.announce_relays(peer);
                self.announce_devices(peer);
                self.announce_revocations(peer);
                self.announce_freshness(peer);
                // Com conversa, a fila só sai depois do `Hello` do peer (P16): ele pode ter perdido o estado.
                if self.conversations.contains_key(&peer) {
                    self.hello_pending.insert(peer);
                }
                self.send_hello(peer);
                self.flush(peer);
            }
            NodeEvent::PeerDisconnected(peer) => {
                self.connected.remove(&peer);
                self.hello_pending.remove(&peer);
                self.reset_done.remove(&peer);
                self.pending_state_ids.remove(&peer);
                self.state_id_marks.remove(&peer);
                self.first_route_pending.remove(&peer);
                self.extra_connection.remove(&peer);
                self.replay.remove(&peer);
                self.late_ack.retain(|(p, _)| *p != peer);
                self.not_admitted_notified.remove(&peer);
                self.freshness_ignored_notified.remove(&peer);
                self.freshness_blocked_notified.remove(&peer);
                self.forget_approval(&peer);
                self.retry.remove(&peer);
                // O token apresentado vale por conexão: o `Hello` seguinte o apresenta de novo.
                self.admitted.remove(&peer);
                self.hello_certificate.remove(&peer);
                self.lost_state.remove(&peer);
                // Discar vale para esta conexão: se não virou conversa, a permissão não fica aberta
                // para o peer me discar depois (auditoria, baixo 3). Com conversa, `admits` já passa.
                self.dialed.remove(&peer);
                self.held_key_packages.remove(&peer);
                self.refused_key_packages.remove(&peer);
                self.refused_downgrade_packages.remove(&peer);
                self.key_packages_sent.remove(&peer);
                self.handshake_retries.retain(|(p, _), _| *p != peer);
                self.announced.remove(&peer);
                self.devices_announced.remove(&peer);
                self.lists_acted.remove(&peer);
                self.last_sibling_announce.remove(&peer);
                // `revocations_cursor` fica: é o reenvio da conexão seguinte que continua dele (P41 l).
                self.revocations_checked.remove(&peer);
                self.freshness_checked.remove(&peer);
                self.sibling_pending.remove(&peer);
                self.history_requested.remove(&peer);
                self.history_sessions.remove(&peer);
                self.history_requests
                    .retain(|_, requested| *requested != peer);
                // Sem conversa nem handshake esperado, o endereço informado não tem dono a rediscar: não
                // ocupa vaga do teto.
                // Em recuperação (P9 c) o peer está em `expected`: o endereço fica, é por ele que a conversa volta.
                if !self.conversations.contains_key(&peer) && !self.expected.contains_key(&peer) {
                    self.peer_addrs.remove(&peer);
                }
                self.queue.push_back(ChatEvent::PeerDisconnected(peer));
                // O que ficou na fila sem poder sair direto vai para a caixa postal.
                self.flush(peer);
            }
            NodeEvent::MessageReceived { peer, data } => match Envelope::decode(&data) {
                Ok(envelope) => self.on_envelope(peer, envelope),
                Err(e) => self.drop_message(peer, e),
            },
            NodeEvent::MessageDelivered { peer, id } => {
                self.handshake.remove(&id);
                self.history_requests.remove(&id);
                if let Some(message) = self.pending.remove(&id).and_then(|p| p.message) {
                    // O ack fecha o ciclo: sai da fila e libera uma vaga na janela. Só o ack de um
                    // device do destinatário é "entregue": o de um irmão (espelho) só libera a fila.
                    // O tipo tem de ser lido ANTES do `remove`, que apaga a linha.
                    let mirror = matches!(
                        self.outbox.entry_kind(&peer, &message),
                        Ok(EntryKind::Mirror(_))
                    );
                    self.leave_flight(peer, &message);
                    // O ack prova que o caminho voltou: o próximo reenvio recomeça da espera base (P19).
                    self.retry.remove(&peer);
                    // E à varredura por idade: com ack o peer está de volta, as rodadas gastas não valem mais.
                    self.sweep_rounds.remove(&peer);
                    // P36 (ADR 0044): com uma conexão extra aberta (ou com a mensagem em voo no reset) o ack pode
                    // vir de um `b` trocado, cujo chat ainda vai recusar a mensagem. Guarda-a antes de a linha
                    // sumir, para o reenvio. Falha fechada: só entrada comum (um erro de leitura não vira `Plain`).
                    let late = self.late_ack.remove(&(peer, message));
                    let plain = matches!(
                        self.outbox.entry_kind(&peer, &message),
                        Ok(EntryKind::Plain)
                    );
                    if plain && (late || self.extra_connection.contains(&peer)) {
                        self.keep_for_replay(peer, &message);
                    }
                    if let Err(e) = self.outbox.remove(&peer, &message) {
                        self.drop_message(peer, e);
                    }
                    // Ack tardio de uma mensagem que estava em voo no reset: a conversa já é a nova, volta já.
                    if late {
                        self.requeue_kept(peer, false);
                    }
                    // Reenviada pelo reset: a aplicação já viu o `Delivered` da 1ª vez (ADR 0044).
                    if !mirror && !self.replayed.remove(&(peer, message)) && !late {
                        self.queue.push_back(ChatEvent::Delivered { peer, message });
                    }
                    self.flush(peer);
                }
            }
            NodeEvent::SendFailed { peer, id, reason } => {
                let handshake = self.handshake.remove(&id);
                // O pedido de histórico se perdeu com a conexão de pé: libera o estado dele, e o próximo
                // `announce_devices` (já liberado abaixo, e com o seu limite de taxa) pede de novo do
                // cursor salvo. Sem reenvio aqui, para não virar laço (P27a).
                if let Some(requested) = self.history_requests.remove(&id) {
                    self.history_requested.remove(&requested);
                    self.history_sessions.remove(&requested);
                }
                match self.pending.remove(&id).and_then(|p| p.message) {
                    // Mensagem de chat: continua na outbox. Com o peer conectado, o reenvio é agendado com
                    // espera crescente (P19) e só a primeira falha seguida avisa; sem conexão, sai ao
                    // reconectar.
                    Some(message) => {
                        self.leave_flight(peer, &message);
                        self.late_ack.remove(&(peer, message));
                        let first = !self.connected.contains(&peer) || self.schedule_retry(peer);
                        if first {
                            self.queue.push_back(ChatEvent::Queued { peer, message });
                        }
                    }
                    // Handshake ou anúncio (controle): sem outbox, quem decide é a aplicação. Os
                    // anúncios podem ter se perdido, então liberam o próximo gatilho (`on_mls`, algo
                    // aprendido). Sem reenvio imediato: se o envio seguir falhando, não vira laço.
                    None => {
                        if let Some(envelope) = handshake {
                            self.resend_handshake(peer, envelope);
                        }
                        self.announced.remove(&peer);
                        self.devices_announced.remove(&peer);
                        self.queue.push_back(ChatEvent::SendFailed {
                            peer,
                            message: None,
                            reason,
                        });
                    }
                }
            }
            NodeEvent::PeerRoute { peer, relayed } => {
                // A 1ª rota depois do `PeerConnected` é a da própria conexão; as seguintes são conexões extras
                // (hole punching, ou o peer que voltou com a antiga ainda de pé) e abrem a janela do ADR 0044.
                if !self.first_route_pending.remove(&peer) && self.connected.contains(&peer) {
                    self.extra_connection.insert(peer);
                }
                self.queue.push_back(ChatEvent::Route { peer, relayed });
            }
            NodeEvent::NatStatus(status) => self.queue.push_back(ChatEvent::Nat(status)),
            NodeEvent::RelayReserved { relay } => {
                self.queue.push_back(ChatEvent::RelayReserved { relay });
            }
            NodeEvent::RelayLost { relay } => {
                self.queue.push_back(ChatEvent::RelayLost { relay });
            }
            NodeEvent::HolePunch { peer, result } => {
                self.queue.push_back(ChatEvent::HolePunch { peer, result });
            }
            NodeEvent::DialFailed { peer, reason } => {
                // A discagem morreu: libera a vaga em `expected`. Uma lista que repetir o dial refaz.
                if let Some(peer) = peer {
                    // Em recuperação (P9 c) a identidade fixada em `expected` fica: é ela que o handshake exige.
                    self.release_expected(&peer);
                    self.dialed.remove(&peer);
                    self.lost_state.remove(&peer);
                    self.forget_unreachable(&peer);
                    // Falha da rediscagem de fundo é do registro, não da aplicação: um evento por tentativa
                    // (até ~100 por peer e episódio, com os endereços no texto) seria ruído (auditoria S2).
                    if self.redial_failed(peer) {
                        return;
                    }
                }
                self.queue.push_back(ChatEvent::DialFailed { peer, reason });
            }
            NodeEvent::PeerIdentified {
                peer, listen_addrs, ..
            } => self.learn_peer_addrs(peer, listen_addrs),
            NodeEvent::PeerDiscovered(..) => {}
        }
    }

    /// A discagem a `peer` falhou: esquece o convite dele em `household` e `contact_devices`, o que
    /// libera a vaga do teto e o tira da lista que repasso. Só se não há conversa nem conexão com ele:
    /// com qualquer das duas ele é alcançável e a falha é só de um endereço velho. Se um irmão
    /// reanunciar o item, ele volta.
    fn forget_unreachable(&mut self, peer: &PeerId) {
        if self.conversations.contains_key(peer) || self.connected.contains(peer) {
            return;
        }
        self.household.remove(peer);
        self.contact_devices.remove(peer);
    }

    fn on_envelope(&mut self, peer: PeerId, envelope: Envelope) {
        let result = match envelope {
            Envelope::Hello(token, certificate, presence) => {
                self.on_hello(peer, token, certificate, presence)
            }
            Envelope::KeyPackage(kp) => self.on_key_package(peer, &kp),
            Envelope::Welcome(welcome) => self.on_welcome(peer, &welcome),
            Envelope::Mls(wire) => self.on_mls(peer, &wire),
        };
        if let Err(e) = result {
            self.drop_message(peer, e);
        }
    }

    /// Só o de maior Peer ID responde com KeyPackage; o de menor convida (evita convite duplo).
    fn on_hello(
        &mut self,
        peer: PeerId,
        token: Option<[u8; 16]>,
        certificate: Option<Vec<u8>>,
        presence: Option<Presence>,
    ) -> Result<(), Error> {
        let had_certificate = certificate.is_some();
        let has_conversation = presence.map(|p| p.has_conversation);
        // P36: o `state_id` do peer difere do que gravei ao formar a conversa?
        let new_instance = presence
            .and_then(|p| p.state_id)
            .is_some_and(|state_id| self.note_state_id(peer, state_id));
        // P16: `peer` diz que não tem a conversa que eu tenho com ele (perdeu o banco). Só marca: a conversa
        // antiga continua valendo até um `KeyPackage`/`Welcome` novo, da mesma identidade, a substituir.
        // `None` (formatos antigos do `Hello`) não diz nada.
        //
        // P35: só vale se a conversa já existia quando a conexão abriu (`hello_pending`). Numa conversa formada
        // nesta conexão, um `Hello` "não tenho conversa" é velho (montado antes dela, chegou depois: os
        // substreams não têm ordem) e marcar `lost_state` travaria a fila do peer até a conexão cair.
        //
        // P36 (ADR 0043): o `hello_pending` só existe na 1ª conexão. Numa 2ª (a antiga ainda de pé), o `Hello`
        // "não tenho conversa" vale se traz um `state_id` **diferente** do gravado: o velho do P35 vem da mesma
        // instância que formou a conversa, então traz o mesmo.
        let was_pending = self.hello_pending.remove(&peer);
        // O caminho do `state_id` tem limite por conexão: o `reset_done` só vale para a troca que dá certo, e uma
        // tentativa que falha limpa a suspeita (auditoria, baixo 1).
        let by_state_id = new_instance
            && !was_pending
            && self.state_id_marks.get(&peer).copied().unwrap_or(0) < MAX_STATE_ID_MARKS;
        if has_conversation == Some(false)
            && (was_pending || by_state_id)
            && self.lost_state_candidate(&peer)
        {
            let newly_marked = self.lost_state.insert(peer);
            if by_state_id && newly_marked {
                *self.state_id_marks.entry(peer).or_insert(0) += 1;
                // Quem tem o menor Peer ID não responde com `KeyPackage` e, na 2ª conexão, não mandou `Hello` (só
                // sai em `PeerConnected`): sem ele o `b` (maior) nunca manda o `KeyPackage`.
                if self.peer_id() < peer {
                    self.send_hello(peer);
                }
            }
        }
        // O `Hello` chegou: a fila que esperava sai, a não ser que o peer tenha dito que perdeu a conversa
        // (então ela sai pela conversa nova, depois da troca, em `ready`).
        if self.conversations.contains_key(&peer) && !self.lost_state.contains(&peer) {
            self.flush(peer);
        }
        let mut introduced = token.is_some();
        // Um certificado inválido, ou de outro Peer ID, é recusado inteiro (nem o token vale): quem o manda
        // está forjando ou com defeito.
        if let Some(certificate) = certificate {
            // P31 (au3): device com tombstone (em silêncio) ou v3 de identidade já em v4 (com um aviso) é
            // ignorado, sem `KeyPackage`. O certificado só é lembrado para recusar os `Hello` seguintes (au5 b).
            if !self.note_hello_identity(peer, &certificate)? {
                if self.presented_refused(&peer)? {
                    self.held_key_packages.remove(&peer);
                }
                return Ok(());
            }
            introduced = true;
        }
        // P31 (au5 b): o certificado apresentado nesta conexão é recusado; P31 (au5 a): sem certificado, um
        // peer desconhecido cujo device está revogado (certificado conhecido com tombstone, ou chave de rede
        // com tombstone da própria identidade) também é ignorado: nem token, nem pedido, nem `NotAdmitted`,
        // nem `KeyPackage`. O `lost_state` fica: com uma conversa viva, ele é o que segura a fila.
        if self.presented_refused(&peer)?
            || (!had_certificate && self.refused_without_certificate(&peer)?)
        {
            self.held_key_packages.remove(&peer);
            return Ok(());
        }
        if let Some(token) = token {
            self.note_invite_token(peer, token)?;
        }
        // Só aqui a recusa é definitiva para quem ainda não tem conversa: o `Hello` já trouxe o que o peer
        // tinha a apresentar (token, certificado). Antes disso (só o `KeyPackage`), ele ainda pode se apresentar.
        if !self.request_approval(peer) {
            self.notify_not_admitted(peer);
        }
        // O `KeyPackage` pode ter chegado antes deste `Hello` (substreams sem ordem): agora que o token ou
        // a identidade chegou, ele é processado (e guardado de novo se ainda não for admitido).
        if (introduced || self.lost_state.contains(&peer))
            && let Some(key_package) = self.held_key_packages.remove(&peer)
        {
            return self.on_key_package(peer, &key_package);
        }
        let needs_handshake =
            !self.conversations.contains_key(&peer) || self.lost_state.contains(&peer);
        if needs_handshake && self.peer_id() > peer {
            if !self.admits(&peer)? {
                return Ok(());
            }
            // P31 (au): `Hello` repetido não gera um `KeyPackage` (e uma escrita no banco) a cada vez.
            // P31 (au4): a tentativa só é contada depois de `key_package()` dar certo; erro de storage não
            // gasta o teto de 8.
            let tracked = self.key_packages_sent.contains_key(&peer)
                || self.key_packages_sent.len() < MAX_HELD_KEY_PACKAGES;
            if self
                .key_packages_sent
                .get(&peer)
                .is_some_and(|sent| *sent >= MAX_HELLO_KEY_PACKAGES)
            {
                return Ok(());
            }
            let kp = self.device.key_package()?;
            if tracked {
                *self.key_packages_sent.entry(peer).or_insert(0) += 1;
            }
            self.transmit(peer, &Envelope::KeyPackage(kp));
        }
        Ok(())
    }

    /// P36 (ADR 0043): registra o `state_id` que o `Hello` de `peer` apresentou e diz se ele **difere** do que
    /// gravei quando a conversa com `peer` foi formada (`true` = outra instância de estado: o banco foi trocado).
    ///
    /// - Com conversa e referência gravada: só compara; a referência **não** muda aqui (quem a troca é o `ready`
    ///   da conversa nova, com o id que ficou em `pending_state_ids`).
    /// - Com conversa e **sem** referência (conversa de antes do P36, ou linha ilegível): grava este id e devolve
    ///   `false`. Não confia no 1º `Hello` para decidir nada, só passa a tê-lo como referência.
    /// - Sem conversa: guarda em memória, com teto, para o `ready` gravar (o `Hello` do `b` sai antes de a
    ///   conversa existir, e é assim que o `a` aprende a referência).
    ///
    /// Erro de leitura do banco vale como "sem referência": nunca marca `lost_state` por falha de disco.
    fn note_state_id(&mut self, peer: PeerId, state_id: [u8; 16]) -> bool {
        if self.conversations.contains_key(&peer) {
            match self.outbox.peer_state(&peer) {
                Ok(Some(known)) if known != state_id => {
                    self.pending_state_ids.insert(peer, state_id);
                    return true;
                }
                Ok(None) => {
                    let _ = self.outbox.set_peer_state(&peer, state_id);
                }
                Ok(Some(_)) | Err(_) => {}
            }
            return false;
        }
        if self.pending_state_ids.contains_key(&peer)
            || self.pending_state_ids.len() < MAX_HELD_KEY_PACKAGES
        {
            self.pending_state_ids.insert(peer, state_id);
        }
        false
    }

    /// Posso marcar `peer` como "perdeu o estado" (P16)? Só com uma conversa **1:1** com ele (a identidade
    /// da conversa antiga é o que o `KeyPackage` novo tem de repetir) e com vaga (teto de `held`).
    fn lost_state_candidate(&self, peer: &PeerId) -> bool {
        !self.reset_done.contains(peer)
            && (self.lost_state.contains(peer) || self.lost_state.len() < MAX_HELD_KEY_PACKAGES)
            && self.old_identity(peer).is_some()
    }

    /// A identidade da conversa 1:1 que tenho com `peer`, se há uma.
    fn old_identity(&self, peer: &PeerId) -> Option<IdentityId> {
        let peers = self.conversations.get(peer)?.peers().ok()?;
        match peers.as_slice() {
            [identity] => Some(identity.clone()),
            _ => None,
        }
    }

    /// O `Hello` de `peer` trouxe `certificate`. Só vale se a cadeia confere (`verify`) e o Peer ID de rede
    /// certificado é o da conexão, que o libp2p já autenticou: sem isso, qualquer um repetiria o certificado
    /// de uma identidade confiável. Guarda o certificado para o portão (`admits`).
    ///
    /// Devolve `false` se o certificado tem tombstone (P31 au3) ou é v3 de uma identidade já em v4: o chamador
    /// ignora o `Hello`, e o certificado só é lembrado se não havia outro (au5 b), para o `Hello` seguinte,
    /// sem certificado, também ser recusado. Erro de leitura do store falha fechado (`Err`). As duas recusas
    /// são conferidas de novo depois, no `Conversation::invite`/`join`.
    fn note_hello_identity(&mut self, peer: PeerId, certificate: &[u8]) -> Result<bool, Error> {
        let certificate =
            DeviceCertificate::from_bytes(certificate).map_err(|_| Error::Malformed)?;
        if certificate.verify().is_err() || certificate.network_peer_id() != peer {
            return Err(Error::Malformed);
        }
        if self.device.is_revoked(&certificate)? {
            self.remember_certificate(peer, certificate);
            return Ok(false);
        }
        // O `crypto` recusaria a conversa de qualquer jeito (ADR 0031). Diferente do revogado, avisa: o dono
        // pode precisar parear o device de novo. Só avisa quando este `Hello` insere o certificado, então um
        // peer que o repete não repete o aviso.
        if self.device.is_downgraded(&certificate)? {
            if self.remember_certificate(peer, certificate) {
                self.drop_message(peer, CryptoError::Downgrade.into());
            }
            return Ok(false);
        }
        // Com pedido pendente ou aprovado, a identidade que o dono viu é a que vale: um 2º `Hello` com outro
        // certificado do mesmo Peer ID não a troca (P18 d, auditoria, baixo 1).
        if self.pending_approval.contains_key(&peer) || self.approved.contains(&peer) {
            return Ok(true);
        }
        self.remember_known_certificate(peer, certificate.clone());
        if self.hello_certificate.contains_key(&peer)
            || self.hello_certificate.len() < MAX_HELD_KEY_PACKAGES
        {
            self.hello_certificate.insert(peer, certificate);
        }
        Ok(true)
    }

    /// Guarda (com teto) o certificado recusado de `peer`, sem substituir o que já está lá. Devolve se
    /// guardou.
    fn remember_certificate(&mut self, peer: PeerId, certificate: DeviceCertificate) -> bool {
        if !self.hello_certificate.contains_key(&peer)
            && self.hello_certificate.len() < MAX_HELD_KEY_PACKAGES
        {
            self.hello_certificate.insert(peer, certificate);
            return true;
        }
        false
    }

    /// Guarda (com teto) o certificado vivo aceito de `peer` (P31 au5 a). Já existente é atualizado
    /// (re-certificação); novo só entra se houver vaga. Cheio, o `Hello` sem certificado seguinte não tem
    /// este certificado para conferir (limite escrito no PENDING).
    fn remember_known_certificate(&mut self, peer: PeerId, certificate: DeviceCertificate) {
        if self.known_peer_certificates.contains_key(&peer)
            || self.known_peer_certificates.len() < MAX_HELD_KEY_PACKAGES
        {
            self.known_peer_certificates.insert(peer, certificate);
        }
    }

    /// O certificado que `peer` apresentou nesta conexão é recusado: tem tombstone (P31 au5 b) ou é v3 de
    /// uma identidade já em v4 (ADR 0032)? Perguntado a cada uso, porque os dois podem valer depois do
    /// `Hello`. Erro de leitura sobe.
    fn presented_refused(&self, peer: &PeerId) -> Result<bool, Error> {
        match self.hello_certificate.get(peer) {
            Some(certificate) => {
                Ok(self.device.is_revoked(certificate)?
                    || self.device.is_downgraded(certificate)?)
            }
            None => Ok(false),
        }
    }

    /// P31 (au5 a): um `Hello` sem certificado de um peer desconhecido não recebe `KeyPackage` nem gera
    /// pedido/evento quando o device está revogado. Sem certificado só há o Peer ID: confere o tombstone
    /// contra o último certificado vivo aceito daquele peer (pelo `Hello` ou pela conversa), usando a chave
    /// completa (identidade + três chaves) — um tombstone de contato confiável com a `network_key` de um
    /// terceiro não o recusa. Se não há certificado conhecido do peer, só conta tombstone da **própria**
    /// identidade pela chave de rede (um contato não assina a minha; é o que fecha device meu revogado
    /// mesmo desconhecido). Device re-certificado que apresenta certificado vivo, ou é conhecido (`knows`),
    /// segue admitido. Erro de leitura do store sobe (falha fechada). O `on_key_package` não usa esta
    /// recusa: o `KeyPackage` do revogado segue o caminho de sempre (`Revoked`, `refused_key_packages`).
    fn refused_without_certificate(&self, peer: &PeerId) -> Result<bool, Error> {
        if self.hello_certificate.contains_key(peer) || self.knows(peer) {
            return Ok(false);
        }
        if let Some(certificate) = self.known_peer_certificates.get(peer) {
            return Ok(self.device.is_revoked(certificate)?);
        }
        Ok(self.device.is_own_network_key_revoked(peer)?)
    }

    /// O `Hello` de `peer` trouxe `token`. Se é de um convite meu ainda vivo: quem **já é contato** (já tem
    /// conversa) gasta o token na hora, porque `ready` não vai rodar de novo para ele e o link ficaria
    /// vivo (auditoria, baixo 1); quem não é fica admitido até a conversa nascer, quando o token é gasto
    /// (`ready`). Vale com o portão ligado ou não: o uso único não depende dele. Token que não é meu,
    /// vencido, usado ou revogado é ignorado em silêncio (nada de estado, nada de sinal a quem sonda).
    fn note_invite_token(&mut self, peer: PeerId, token: [u8; 16]) -> Result<(), Error> {
        let now = now_secs();
        if !self.outbox.invite_token_is_live(&token, now)? {
            return Ok(());
        }
        if self.conversations.contains_key(&peer) {
            self.outbox.take_invite_token(&token, now)?;
        } else if has_room(&self.admitted, &peer)
            // Pedido pendente ou aprovado fica preso ao token com que foi feito (P18 d, auditoria, baixo 2).
            && !self.pending_approval.contains_key(&peer)
            && !self.approved.contains(&peer)
        {
            self.admitted.insert(peer, token);
        }
        Ok(())
    }

    /// `peer` pode abrir conversa comigo? Nunca, se o certificado que ele apresentou nesta conexão foi
    /// revogado ou é v3 de identidade já em v4 (P31 au5 b; com o mapa de 64 cheio ele não é guardado). Senão:
    /// sem a exigência, sempre. Com ela, só quem já tem conversa, quem
    /// eu discei (por convite ou por `dial` com Peer ID fixado), os devices de uma identidade confiável
    /// (por lista ou pelo certificado autenticado do `Hello`: a minha identidade e as aceitas por `trust`),
    /// ou quem apresentou um token que **ainda** está vivo (outro peer pode tê-lo gastado ou eu o ter
    /// revogado desde o `Hello`).
    fn admits(&self, peer: &PeerId) -> Result<bool, Error> {
        if self.presented_refused(peer)? {
            return Ok(false);
        }
        if !self.require_invite
            || self.knows(peer)
            || self
                .hello_certificate
                .get(peer)
                .is_some_and(|certificate| self.is_trusted(certificate.identity()))
        {
            return Ok(true);
        }
        match self.admitted.get(peer) {
            // Com a aprovação ligada, o token vivo só vale para quem eu aprovei (P18 d).
            Some(token) => Ok((!self.require_approval || self.approved.contains(peer))
                && self.outbox.invite_token_is_live(token, now_secs())?),
            None => Ok(false),
        }
    }

    /// P18 (d): `peer` apresentou um token vivo e a aprovação está ligada: vira pedido pendente e avisa
    /// (`AdmissionRequested`, uma vez por conexão). Devolve `true` se o peer está (ou esteve, nesta conexão)
    /// em pedido, e então o `NotAdmitted` não deve sair por cima. `false` para quem o portão admite, quem
    /// não tem token vivo ou identidade (segue o `NotAdmitted` de sempre) e quando o teto de pendentes
    /// acabou.
    fn request_approval(&mut self, peer: PeerId) -> bool {
        if !self.require_invite
            || !self.require_approval
            || !matches!(self.admits(&peer), Ok(false))
        {
            return false;
        }
        if self.denied.contains(&peer) || self.pending_approval.contains_key(&peer) {
            return true;
        }
        let (Some(token), Some(identity)) = (
            self.admitted.get(&peer).copied(),
            self.hello_certificate
                .get(&peer)
                .map(|certificate| certificate.identity().clone()),
        ) else {
            return false;
        };
        if !matches!(
            self.outbox.invite_token_is_live(&token, now_secs()),
            Ok(true)
        ) || self.pending_approval.len() >= MAX_PENDING_APPROVALS
        {
            return false;
        }
        self.pending_approval.insert(peer, identity.clone());
        self.queue
            .push_back(ChatEvent::AdmissionRequested { peer, identity });
        true
    }

    /// Esquece o que a aprovação guardava sobre `peer` (a conexão caiu ou a conversa nasceu).
    fn forget_approval(&mut self, peer: &PeerId) {
        self.pending_approval.remove(peer);
        self.approved.remove(peer);
        self.denied.remove(peer);
    }

    /// P34: avisa (`NotAdmitted`) que o portão recusou `peer`, uma vez por conexão e com teto. Só quando
    /// `admits` devolveu `Ok(false)`: erro de banco não é recusa. Nada vai ao peer.
    fn notify_not_admitted(&mut self, peer: PeerId) {
        // `contains` antes de `admits`: um `Hello` repetido de quem já avisei não consulta o banco.
        if self.not_admitted_notified.contains(&peer) || !matches!(self.admits(&peer), Ok(false)) {
            return;
        }
        if self.not_admitted_notified.len() < MAX_NOT_ADMITTED_NOTIFIED {
            self.not_admitted_notified.insert(peer);
            self.queue.push_back(ChatEvent::NotAdmitted { peer });
        }
    }

    /// A identidade que o `KeyPackage`/`Welcome` de `peer` tem de ter: a do convite que eu aceitei, ou, na
    /// falta dela, a que o certificado do `Hello` autenticou. Sem esta amarração, quem tem as chaves de um
    /// device de uma identidade confiável passaria pelo portão com o `Hello` dela e abriria a conversa com
    /// um certificado de outra identidade (auditoria, médio 1). A revogação é conferida no `credential::verify`
    /// que o `invite`/`join` fazem sobre esse mesmo certificado.
    fn expected_identity(&self, peer: &PeerId) -> Option<&IdentityId> {
        self.expected.get(peer).or_else(|| {
            self.hello_certificate
                .get(peer)
                .map(DeviceCertificate::identity)
        })
    }

    /// Guarda (com teto) o `KeyPackage` de `peer` até chegar o `Hello` que o torna utilizável: o `Hello` e o
    /// `KeyPackage` vão por substreams sem ordem. Serve ao token (P18), à identidade (PR 3a) e ao "não tenho
    /// conversa" (P16).
    fn hold_key_package(&mut self, peer: PeerId, key_package: &[u8]) {
        if key_package.len() <= MAX_HELD_KEY_PACKAGE
            && (self.held_key_packages.contains_key(&peer)
                || self.held_key_packages.len() < MAX_HELD_KEY_PACKAGES)
        {
            self.held_key_packages.insert(peer, key_package.to_vec());
        }
    }

    fn on_key_package(&mut self, peer: PeerId, key_package: &[u8]) -> Result<(), Error> {
        if self.peer_id() > peer {
            return Ok(());
        }
        // P31 (au): já recusado por revogação nesta conexão: nada de grupo no banco nem de outro `Dropped`.
        if self.refused_key_packages.contains(&peer) {
            return Ok(());
        }
        // P31 (dg1): a recusa por rebaixamento é por identidade **v3** (`Issuer::Master`), não por Peer ID nem
        // pelos bytes do certificado (quem tem a mestra varia o certificado v3); um v4 novo do mesmo device não
        // herda a recusa do v3.
        if self.refused_downgrade_packages.contains_key(&peer)
            && let Ok(certificate) = self.device.key_package_certificate(key_package)
            && matches!(certificate.issuer, kin_identity::Issuer::Master(_))
            && self
                .refused_downgrade_packages
                .get(&peer)
                .is_some_and(|identities| identities.contains(certificate.identity()))
        {
            return Ok(());
        }
        // P31 (au5 b): recusado depois do `Hello`: descarta. Sem poder ler o store, guarda (como o erro de
        // leitura do `admits`, abaixo) e sobe o erro.
        match self.presented_refused(&peer) {
            Ok(false) => {}
            Ok(true) => {
                self.held_key_packages.remove(&peer);
                self.lost_state.remove(&peer);
                return Ok(());
            }
            Err(e) => {
                self.hold_key_package(peer, key_package);
                return Err(e);
            }
        }
        // P16: com a conversa antiga e `peer` dizendo que a perdeu, este `KeyPackage` pode substituí-la.
        let replacing = self.lost_state.contains(&peer) && self.conversations.contains_key(&peer);
        if self.conversations.contains_key(&peer) && !replacing {
            // O `Hello` "não tenho conversa" pode ainda não ter chegado: guarda em vez de perder.
            self.hold_key_package(peer, key_package);
            return Ok(());
        }
        // Erro de leitura do banco conta como "não admitido" (falha fechada) e guarda igual (auditoria, baixo 2).
        if !self.admits(&peer).unwrap_or(false) {
            // Pode ser o `Hello` com o token que ainda não chegou: guarda (com teto) em vez de perder.
            self.hold_key_package(peer, key_package);
            return Ok(());
        }
        // Substituir exige a identidade da conversa antiga; sem ela (a conversa mudou), nada é refeito.
        let old_identity = if replacing {
            let Some(identity) = self.old_identity(&peer) else {
                self.lost_state.remove(&peer);
                return Ok(());
            };
            Some(identity)
        } else {
            None
        };
        let mut conversation = Conversation::create(&self.device)?;
        let invite = match conversation.invite(
            key_package,
            &Expected {
                identity: old_identity
                    .as_ref()
                    .or_else(|| self.expected_identity(&peer)),
                peer: Some(&peer),
            },
        ) {
            Ok(invite) => invite,
            Err(e) => {
                // O grupo já está no banco: sem isto, um `KeyPackage` recusado (revogado, identidade errada)
                // deixaria um grupo órfão por tentativa (P31 am). Provado por `a_refused_key_package_without_a_hello_leaves_no_group_behind` (P31 aw): conta `openmls_group_data`.
                if let Err(delete) = conversation.delete() {
                    self.drop_message(peer, delete.into());
                }
                // Recusado, a conversa antiga fica intacta e a suspeita de perda acaba aqui (uma por vez).
                self.lost_state.remove(&peer);
                // P31 (au): só a revogação silencia as repetições; identidade errada pode ser retentativa.
                if matches!(e, CryptoError::Revoked)
                    && self.refused_key_packages.len() < MAX_HELD_KEY_PACKAGES
                {
                    self.refused_key_packages.insert(peer);
                }
                // P31 (dg1): o rebaixado também silencia, mas por identidade v3: o mesmo v3 (mesmo certificado
                // ou outro emitido pela mestra) não refaz `create` + `invite` + `delete`; um v4 novo do mesmo
                // device segue avaliado.
                if matches!(e, CryptoError::Downgrade)
                    && let Ok(certificate) = self.device.key_package_certificate(key_package)
                    && matches!(certificate.issuer, kin_identity::Issuer::Master(_))
                    && (self.refused_downgrade_packages.contains_key(&peer)
                        || self.refused_downgrade_packages.len() < MAX_HELD_KEY_PACKAGES)
                {
                    let identities = self.refused_downgrade_packages.entry(peer).or_default();
                    if identities.len() < MAX_REFUSED_DOWNGRADE_IDENTITIES
                        && !identities.contains(certificate.identity())
                    {
                        identities.push(certificate.identity().clone());
                    }
                }
                return Err(e.into());
            }
        };
        self.transmit(peer, &Envelope::Welcome(invite.welcome));
        if replacing {
            self.replace_conversation(peer, conversation)
        } else {
            self.ready(peer, conversation)
        }
    }

    /// P16: troca a conversa antiga com `peer` pela nova, **já verificada** (identidade e Peer ID da antiga,
    /// revogação). Descarta o que valia só para o grupo antigo (anúncios, sessões de histórico, mensagens de
    /// época futura), avisa com `ConversationReset` antes do `ConversationReady`, e só no fim apaga o grupo
    /// antigo: se o apagamento falhar a conversa nova já funciona e o erro vira `Dropped`. A fila (`outbox`)
    /// **não** é tocada: o que estava para sair sai pela conversa nova.
    fn replace_conversation(
        &mut self,
        peer: PeerId,
        conversation: Conversation,
    ) -> Result<(), Error> {
        self.lost_state.remove(&peer);
        self.reset_done.insert(peer);
        let identity = self.old_identity(&peer);
        let old = self.conversations.remove(&peer);
        self.forget_conversation_state(peer);
        if let Some(identity) = identity {
            self.queue
                .push_back(ChatEvent::ConversationReset { peer, identity });
        }
        // Antes do `ready`, que faz o `flush`: o que o `Delivered` da janela deu por entregue sai de novo.
        self.replay_after_reset(peer);
        if let Err(e) = self.ready(peer, conversation) {
            // Se a nova não entrou, a antiga volta: sem conversa nenhuma não há cura até a próxima conexão
            // (auditoria, baixo 3). Se entrou e algo depois falhou, a nova fica.
            if let Some(old) = old
                && !self.conversations.contains_key(&peer)
            {
                self.conversations.insert(peer, old);
            }
            return Err(e);
        }
        if let Some(old) = old
            && let Err(e) = old.delete()
        {
            self.drop_message(peer, e.into());
        }
        Ok(())
    }

    fn on_welcome(&mut self, peer: PeerId, welcome: &[u8]) -> Result<(), Error> {
        if self.peer_id() < peer {
            return Ok(());
        }
        let replacing = self.lost_state.contains(&peer) && self.conversations.contains_key(&peer);
        if self.conversations.contains_key(&peer) && !replacing {
            return Ok(());
        }
        // Repetido aqui de propósito: o token pode ter sido gasto por outro peer ou revogado entre o
        // `Hello` e este `Welcome` (dois convidados com o mesmo link).
        if !self.admits(&peer)? {
            return Ok(());
        }
        let old_identity = if replacing {
            let Some(identity) = self.old_identity(&peer) else {
                self.lost_state.remove(&peer);
                return Ok(());
            };
            Some(identity)
        } else {
            None
        };
        let conversation = match Conversation::join(
            &self.device,
            welcome,
            &Expected {
                identity: old_identity
                    .as_ref()
                    .or_else(|| self.expected_identity(&peer)),
                peer: Some(&peer),
            },
        ) {
            Ok(conversation) => conversation,
            Err(e) => {
                // Recusado, a conversa antiga fica intacta e a suspeita de perda acaba aqui.
                self.lost_state.remove(&peer);
                return Err(e.into());
            }
        };
        if replacing {
            self.replace_conversation(peer, conversation)?;
        } else {
            self.ready(peer, conversation)?;
        }
        // Quem entra por Welcome anuncia primeiro: o convidador já tem a conversa. O convidador só
        // anuncia ao receber algo do outro (ver `on_mls`), porque o Welcome e esta mensagem seguem
        // por substreams diferentes e a ordem de chegada não é garantida.
        self.announce_relays(peer);
        self.announce_devices(peer);
        self.announce_revocations(peer);
        self.announce_freshness(peer);
        Ok(())
    }

    /// Anuncia ao `peer` os relays em que este device recebe, uma vez por conexão. Mensagem de
    /// controle dentro do MLS, fora da outbox: se se perder, a próxima conexão repete.
    fn announce_relays(&mut self, peer: PeerId) {
        if !self.connected.contains(&peer) || self.announced.contains(&peer) {
            return;
        }
        let Some(relays) = self.mailbox.as_ref().map(|m| m.relays()) else {
            return;
        };
        if relays.is_empty() {
            return;
        }
        let Some(conversation) = self.conversations.get_mut(&peer) else {
            return;
        };
        match conversation.encrypt(&Payload::RelayList(relays).encode()) {
            Ok(wire) => {
                self.announced.insert(peer);
                self.transmit(peer, &Envelope::Mls(wire));
            }
            Err(e) => self.drop_message(peer, e.into()),
        }
    }

    /// Anuncia ao `peer` os devices desta identidade (o meu e os dos meus irmãos), uma vez por
    /// conexão, como mensagem de controle dentro do MLS, fora da outbox: se se perder, a próxima
    /// conexão repete. Contato e irmão recebem a mesma lista.
    fn announce_devices(&mut self, peer: PeerId) {
        if !self.connected.contains(&peer) || self.devices_announced.contains(&peer) {
            return;
        }
        let Some(list) = self.device_list_for(&peer) else {
            return;
        };
        let Some(conversation) = self.conversations.get_mut(&peer) else {
            return;
        };
        match conversation.encrypt(&Payload::DeviceList(list).encode()) {
            Ok(wire) => {
                self.devices_announced.insert(peer);
                self.transmit(peer, &Envelope::Mls(wire));
                // O outro lado já tem a conversa (mesmo ponto do anúncio): se for irmão, pede o histórico.
                self.request_history(peer);
            }
            Err(e) => self.drop_message(peer, e.into()),
        }
    }

    /// Um device (já em conversa) listou devices. As regras:
    /// - **Consentimento**: de quem não aceitei (nem é irmão), a lista é ignorada em silêncio.
    /// - **Contato aceito**: todo item tem de ser da MESMA identidade de quem enviou (o `sender`
    ///   autenticado pelo MLS), ou a lista inteira é recusada; só a primeira lista por conexão age.
    ///   O item que é o convite do próprio remetente fica em `contact_devices`.
    /// - **Irmão** (a minha identidade): itens da minha identidade viram a "família"; itens de outra
    ///   identidade são devices de contatos que o irmão repassa, e eu passo a confiar nessa identidade.
    ///   O certificado de cada item já foi conferido ao ler, então só devices genuínos passam.
    /// - O que ainda não tem conversa é discado (só endereços que passam em [`dialable`]), exigindo
    ///   no handshake a identidade dona do item.
    fn on_device_list(
        &mut self,
        peer: PeerId,
        sender: &IdentityId,
        invites: Vec<Invite>,
    ) -> Result<(), Error> {
        let from_sibling = sender == self.device.identity();
        if !from_sibling && !self.is_trusted(sender) {
            return Ok(());
        }
        if !from_sibling && invites.iter().any(|invite| invite.identity() != sender) {
            return Err(Error::InvalidDeviceList(
                "item de outra identidade".to_string(),
            ));
        }
        // De um contato, só a primeira lista por conexão age: cada lista pode trazer Peer IDs novos,
        // então sem isto uma conexão geraria discagens sem fim (auditoria I1).
        if !from_sibling && !self.lists_acted.insert(peer) {
            return Ok(());
        }
        let me = self.peer_id();
        let mut learned = false;
        // Quem tem conversa ou conexão é alcançável e nunca é despejado de `household`/`contact_devices`.
        let protected: std::collections::HashSet<PeerId> = self
            .conversations
            .keys()
            .chain(self.connected.iter())
            .copied()
            .collect();
        for invite in invites {
            let device = invite.peer_id();
            if device == me {
                continue;
            }
            // P31 (ar): device com tombstone não é aprendido nem discado. Erro de leitura do store falha
            // fechado: só este item é ignorado (e avisado), o resto da lista segue.
            match self.device.is_revoked(invite.certificate()) {
                Ok(false) => {}
                Ok(true) => continue,
                Err(e) => {
                    self.drop_message(device, Error::from(e));
                    continue;
                }
            }
            let owner = invite.identity().clone();
            // Teto de cada mapa (P24): Peer ID novo com o mapa cheio é ignorado por inteiro (nem
            // guardado, nem discado); quem já está segue sendo atualizado.
            if from_sibling && owner == *self.device.identity() {
                match insert_bounded(&mut self.household, &protected, device, invite.clone()) {
                    Inserted::Ignored => continue,
                    outcome => learned |= outcome == Inserted::Changed,
                }
            } else if from_sibling || device == peer {
                // Device de contato repassado por um irmão, ou o convite que o contato anuncia de si.
                // Identidade que desconfio (`untrust`) não volta pela confiança herdada do irmão.
                if from_sibling && self.is_distrusted(&owner) {
                    continue;
                }
                match insert_bounded(
                    &mut self.contact_devices,
                    &protected,
                    device,
                    invite.clone(),
                ) {
                    Inserted::Ignored => continue,
                    outcome => learned |= outcome == Inserted::Changed,
                }
                if from_sibling {
                    self.trust(owner.clone())?;
                }
            }
            if self.conversations.contains_key(&device) {
                continue;
            }
            let addrs = dial_addrs(invite.addrs(), from_sibling);
            if addrs.is_empty() {
                continue;
            }
            // Não troca uma identidade que eu já exigi para esse Peer ID (por `accept`, por exemplo): o
            // certificado não prova posse do device, então outra identidade poderia reivindicar o Peer
            // ID alheio e travar o handshake dele (auditoria I3).
            if self
                .expected
                .get(&device)
                .is_some_and(|known| *known != owner)
            {
                continue;
            }
            if !has_room(&self.expected, &device) {
                continue;
            }
            // Repetir o dial é inofensivo: o libp2p ignora quando já está discando ou conectado.
            self.expected.insert(device, owner);
            if let Err(e) = self.node.dial_peer(device, addrs) {
                self.release_expected(&device);
                self.forget_unreachable(&device);
                self.queue.push_back(ChatEvent::DialFailed {
                    peer: Some(device),
                    reason: e.to_string(),
                });
            }
        }
        if learned {
            // Algo novo (irmão, ou device de contato): os irmãos conectados precisam saber. O contato
            // só recebe o meu próprio convite, que não mudou.
            let siblings: Vec<PeerId> = self
                .connected
                .iter()
                .copied()
                .filter(|p| self.is_sibling(p))
                .collect();
            for target in siblings {
                self.re_announce_to_sibling(target);
            }
        }
        Ok(())
    }

    /// Re-anuncia a lista a um irmão, no máximo uma vez por `sibling_announce_gap`. Dentro do
    /// intervalo, marca o irmão como pendente (o que se aprendeu já está guardado, só o anúncio espera).
    fn re_announce_to_sibling(&mut self, target: PeerId) {
        let due = self
            .last_sibling_announce
            .get(&target)
            .is_none_or(|last| last.elapsed() >= self.sibling_announce_gap);
        if due {
            self.sibling_pending.remove(&target);
            self.last_sibling_announce.insert(target, Instant::now());
            self.devices_announced.remove(&target);
            self.announce_devices(target);
        } else {
            self.sibling_pending.insert(target);
        }
    }

    /// Quanto falta para o primeiro re-anúncio pendente vencer (`None` sem pendência).
    fn sibling_wake_in(&self) -> Option<Duration> {
        self.sibling_pending
            .iter()
            .filter_map(|target| self.last_sibling_announce.get(target))
            .map(|last| self.sibling_announce_gap.saturating_sub(last.elapsed()))
            .min()
    }

    /// Espera antes do reenvio depois de `attempts` falhas seguidas: a base, dobrando a cada falha, até o
    /// teto. O deslocamento é limitado, então muitas falhas não estouram a conta.
    fn retry_delay(&self, attempts: u32) -> Duration {
        let doublings = attempts.saturating_sub(1).min(16);
        self.retry_base
            .saturating_mul(1 << doublings)
            .min(self.retry_cap)
    }

    /// Registra uma falha de envio direto a `peer` e agenda o reenvio, a não ser que o orçamento de falhas
    /// tenha acabado (`retry_budget`): aí o registro fica, sem armar o timer, e a mensagem espera a próxima
    /// conexão ou um ack. Devolve `true` se é a primeira falha seguida (a única que avisa com `Queued`).
    fn schedule_retry(&mut self, peer: PeerId) -> bool {
        let attempts = self
            .retry
            .get(&peer)
            .map_or(0, |retry| retry.attempts)
            .saturating_add(1);
        let due = Instant::now() + self.retry_delay(attempts);
        self.retry.insert(
            peer,
            Retry {
                attempts,
                due,
                armed: attempts < self.retry_budget,
            },
        );
        attempts == 1
    }

    /// Reenvia aos peers cujo prazo venceu (P19). Peer que desconectou no meio do caminho perde o
    /// agendamento: a fila sai sozinha ao reconectar. O registro de quem disparou fica, desarmado.
    fn flush_due_retries(&mut self) {
        let now = Instant::now();
        let due: Vec<PeerId> = self
            .retry
            .iter()
            .filter(|(_, retry)| retry.armed && retry.due <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            if !self.connected.contains(&peer) {
                self.retry.remove(&peer);
                continue;
            }
            if let Some(retry) = self.retry.get_mut(&peer) {
                retry.armed = false;
            }
            self.send_direct(peer);
            // Nada saiu (a entrada sumiu da outbox, ou a conversa caiu): o registro velho faria a próxima
            // mensagem herdar a contagem, esperar mais e não avisar com `Queued`.
            if self
                .in_flight
                .get(&peer)
                .is_none_or(|flying| flying.is_empty())
            {
                self.retry.remove(&peer);
            }
        }
    }

    /// Guarda os endereços de escuta que `peer` informou ao conectar (P32), passados pelo mesmo filtro dos
    /// endereços de terceiros ([`dial_addrs`]: sem loopback, rede privada nem DNS; no máximo
    /// [`CONTACT_DIAL_ADDRS`] para contato). O que o peer diz é dado dele, não verdade: a conexão só vale se
    /// ele provar o Peer ID, mas o filtro impede que um contato aponte a minha rediscagem para a minha rede.
    /// Só entra peer com conversa, com handshake esperado (`expected`) ou conectado: o `identify` chega com a
    /// conexão, antes de a conversa existir, e quem disca com `dial` não tem `expected`. O conectado sem
    /// conversa sai de `peer_addrs` quando a conexão cai (`PeerDisconnected`), então um estranho só ocupa
    /// vaga enquanto estiver conectado, e com o mapa cheio quem tem conversa ou `expected` despeja um estranho
    /// ([`Self::evict_stranger_for`]). O mapa tem o teto de [`MAX_KNOWN_DEVICES`]. A informação nova vai na frente e a velha
    /// completa até o limite (auditoria I3: mudança de endereço não apaga o que ainda pode valer); uma lista
    /// que o filtro esvazia (um peer na LAN que só anuncia IP privado) não apaga a velha.
    fn learn_peer_addrs(&mut self, peer: PeerId, addrs: Vec<Multiaddr>) {
        if !(self.conversations.contains_key(&peer)
            || self.expected.contains_key(&peer)
            || self.connected.contains(&peer))
        {
            return;
        }
        let sibling = self.is_sibling(&peer);
        let mut merged = dial_addrs(&addrs, sibling);
        if merged.is_empty() {
            return;
        }
        if !has_room(&self.peer_addrs, &peer) && !self.evict_stranger_for(&peer) {
            return;
        }
        for old in self.peer_addrs.get(&peer).into_iter().flatten() {
            if !merged.contains(old) {
                merged.push(old.clone());
            }
        }
        merged.truncate(if sibling {
            SIBLING_DIAL_ADDRS
        } else {
            CONTACT_DIAL_ADDRS
        });
        self.peer_addrs.insert(peer, merged);
        // Sem comparar com o que já estava: a gravação anterior pode ter falhado, e o `identify` (um por
        // conexão) é a chance de refazê-la (auditoria #1).
        self.persist_peer_addrs(&peer);
    }

    /// Grava no banco os endereços de `peer` (P32 a), só se ele tem conversa: estranho conectado fica só em
    /// memória e nunca escreve no disco. Melhor esforço: se a gravação falhar a memória segue valendo e o
    /// próximo `identify` tenta de novo; o custo é perder o endereço num reinício, que é o comportamento de
    /// antes da persistência.
    fn persist_peer_addrs(&self, peer: &PeerId) {
        if !self.conversations.contains_key(peer) {
            return;
        }
        if let Some(addrs) = self.peer_addrs.get(peer) {
            let _ = self.outbox.set_peer_addrs(peer, addrs);
        }
    }

    /// Na abertura (P32 a): devolve à memória os endereços gravados de cada contato com conversa e agenda a
    /// rediscagem de quem tem fila. Sem isto, depois de um reinício nenhum evento (envio, queda, conversa
    /// pronta) chamaria `start_redial` para quem só tem fila no banco. O que está no disco é entrada não
    /// confiável (arquivo adulterado, regra de filtro mais nova): passa de novo pelo [`dial_addrs`] e pelos
    /// mesmos tetos de quando foi aprendido. Erro de leitura de um contato não derruba a abertura: ele só fica
    /// sem endereço, como antes.
    fn restore_peer_addrs(&mut self) {
        let peers: Vec<PeerId> = self.conversations.keys().copied().collect();
        for peer in peers {
            if let Ok(stored) = self.outbox.peer_addrs(&peer) {
                let sibling = self.is_sibling(&peer);
                let mut addrs = dial_addrs(&stored, sibling);
                addrs.truncate(if sibling {
                    SIBLING_DIAL_ADDRS
                } else {
                    CONTACT_DIAL_ADDRS
                });
                if !addrs.is_empty() && has_room(&self.peer_addrs, &peer) {
                    self.peer_addrs.insert(peer, addrs);
                }
            }
            self.start_redial(peer);
        }
    }

    /// Mapa `peer_addrs` cheio: abre vaga para `peer` despejando um peer **sem conversa e sem handshake
    /// esperado** (estranho conectado). Só quem tem conversa ou `expected` despeja; um estranho nunca tira a
    /// vaga de um contato, e o contrário impede que estranhos conectados bloqueiem o endereço de contato real
    /// (auditoria #1). `false` se `peer` não tem prioridade ou não há estranho a despejar.
    fn evict_stranger_for(&mut self, peer: &PeerId) -> bool {
        let known = |chat: &Self, p: &PeerId| {
            chat.conversations.contains_key(p) || chat.expected.contains_key(p)
        };
        if !known(self, peer) {
            return false;
        }
        let victim = self.peer_addrs.keys().find(|p| !known(self, p)).copied();
        victim.is_some_and(|victim| self.peer_addrs.remove(&victim).is_some())
    }

    /// Endereços a discar para rediscar `peer` (P32): os que ele informou; sem eles, os do convite que eu
    /// aceitei (`accept`), os de irmão em `household` e os de contato em `contact_devices`, com o mesmo filtro.
    fn redial_targets(&self, peer: &PeerId) -> Vec<Multiaddr> {
        if let Some(addrs) = self.peer_addrs.get(peer) {
            return addrs.clone();
        }
        if let Some(addrs) = self.invite_addrs.get(peer) {
            return addrs.clone();
        }
        if let Some(invite) = self.household.get(peer) {
            return dial_addrs(invite.addrs(), true);
        }
        self.contact_devices
            .get(peer)
            .map(|invite| dial_addrs(invite.addrs(), false))
            .unwrap_or_default()
    }

    /// Espera depois de `attempts` rediscagens seguidas, sem jitter: a base, dobrando a cada uma, até o teto.
    /// O deslocamento é limitado, então muitas falhas não estouram a conta.
    fn redial_backoff(&self, attempts: u32) -> Duration {
        let doublings = attempts.saturating_sub(1).min(16);
        self.redial_base
            .saturating_mul(1 << doublings)
            .min(self.redial_cap)
    }

    /// Prazo da rediscagem depois de `attempts` tentativas: a espera com jitter de ±20%, para dois peers
    /// que se rediscam não ficarem em sincronia.
    fn redial_due(&self, attempts: u32) -> Instant {
        let jitter = 0.8 + rand::random::<f64>() * 0.4;
        Instant::now() + self.redial_backoff(attempts).mul_f64(jitter)
    }

    /// Vale rediscar `peer`? `No`: sem conversa, já conectado, identidade desconfiada (`untrust`: auditoria I6)
    /// ou fila vazia. `Unknown`: a outbox não respondeu (auditoria I5): não é "fila vazia", o registro fica e
    /// reagenda em vez de morrer num erro transitório de SQLite.
    fn redial_want(&self, peer: &PeerId) -> Want {
        // Em recuperação (P9 c) não há conversa nem, talvez, fila: ainda assim é preciso reconectar para o
        // P16 refazê-la. Identidade desconfiada ou marca vencida: nada a rediscar.
        let recovering = match self.recovering.get(peer) {
            Some((identity, since)) if !self.conversations.contains_key(peer) => {
                if self.is_distrusted(identity)
                    || now_secs().saturating_sub(*since) >= RECOVERING_TTL.as_secs()
                {
                    return Want::No;
                }
                true
            }
            _ => false,
        };
        if (!self.conversations.contains_key(peer) && !recovering)
            || self.connected.contains(peer)
            || self
                .sole_identity(peer)
                .is_some_and(|identity| self.is_distrusted(&identity))
        {
            return Want::No;
        }
        if recovering {
            return Want::Yes;
        }
        match self.outbox.entries(peer) {
            Ok(entries) if entries.is_empty() => Want::No,
            Ok(_) => Want::Yes,
            Err(_) => Want::Unknown,
        }
    }

    /// Registra a tentativa de número `attempts` como falha ou como a próxima a esperar: `Waiting` com o prazo
    /// da espera, ou `Exhausted` (sem timer) quando o orçamento acaba.
    fn redial_next(&mut self, peer: PeerId, attempts: u32) {
        let state = if attempts >= self.redial_budget {
            RedialState::Exhausted
        } else {
            RedialState::Waiting
        };
        self.redial.insert(
            peer,
            Redial {
                attempts,
                due: {
                    let _ = self.redial_due(attempts);
                    Instant::now() + self.redial_backoff(attempts)
                },
                state,
            },
        );
    }

    /// Agenda a rediscagem de `peer` (P32) se vale rediscar. Sem registro, começa pela espera base. `Waiting` e
    /// `InFlight` seguem como estão. `Exhausted` (orçamento acabou, ~8 h offline) rearma **uma** tentativa
    /// quando chega mensagem nova (auditoria I2): a ação do usuário é o sinal de que vale tentar, e o registro só
    /// volta a esgotado depois dela, então não vira laço. Conectar, esquecer o peer ou a fila vazia (conferida no
    /// prazo) apagam o registro.
    fn start_redial(&mut self, peer: PeerId) {
        let state = self.redial.get(&peer).map(|redial| redial.state);
        if matches!(state, Some(RedialState::Waiting | RedialState::InFlight))
            || !matches!(self.redial_want(&peer), Want::Yes)
        {
            return;
        }
        let attempts = match state {
            Some(_) => self.redial_budget.saturating_sub(1).max(1),
            None => 1,
        };
        self.redial_next(peer, attempts);
    }

    /// O nó avisou que um dial a `peer` falhou (P32). Só conta se há uma rediscagem `InFlight` (a espera
    /// dobra): falha de outro dial (mDNS, `/dial` manual) ou atrasada não mexe no registro (auditoria S1).
    /// Devolve `true` se era da rediscagem de fundo, para o `chat` não emitir um `DialFailed` por tentativa
    /// (auditoria S2).
    fn redial_failed(&mut self, peer: PeerId) -> bool {
        let Some(redial) = self
            .redial
            .get(&peer)
            .filter(|redial| redial.state == RedialState::InFlight)
        else {
            return false;
        };
        let attempts = redial.attempts.saturating_add(1);
        if matches!(self.redial_want(&peer), Want::No) {
            self.redial.remove(&peer);
        } else {
            self.redial_next(peer, attempts);
        }
        true
    }

    /// Trata os peers cujo prazo venceu (P32). `Waiting`: se ainda vale, disca (e passa a `InFlight` com prazo
    /// de [`REDIAL_INFLIGHT`]); sem endereço nenhum, ou com a outbox sem responder, conta como tentativa e
    /// reagenda sem discar (rearma sozinho quando um endereço for aprendido: auditoria I2). `InFlight` que
    /// venceu sem `DialFailed` nem conexão (evento perdido, dial que o nó engoliu) conta como falha. O prazo
    /// vencido sempre muda o estado, então não mantém o laço girando.
    fn flush_due_redials(&mut self) {
        let now = Instant::now();
        let due: Vec<PeerId> = self
            .redial
            .iter()
            .filter(|(_, redial)| redial.state != RedialState::Exhausted && redial.due <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            let Some(&Redial {
                attempts, state, ..
            }) = self.redial.get(&peer)
            else {
                continue;
            };
            match self.redial_want(&peer) {
                Want::No => {
                    self.redial.remove(&peer);
                    continue;
                }
                Want::Unknown => {
                    self.redial_next(peer, attempts.saturating_add(1));
                    continue;
                }
                Want::Yes => {}
            }
            if state == RedialState::InFlight {
                self.redial_next(peer, attempts.saturating_add(1));
                continue;
            }
            let addrs = self.redial_targets(&peer);
            if addrs.is_empty() {
                self.redial_next(peer, attempts.saturating_add(1));
                continue;
            }
            self.redial.insert(
                peer,
                Redial {
                    attempts,
                    due: now + REDIAL_INFLIGHT,
                    state: RedialState::InFlight,
                },
            );
            #[cfg(test)]
            self.dial_log.push((peer, addrs.clone()));
            if self.node.dial_peer(peer, addrs).is_err() {
                self.redial_next(peer, attempts.saturating_add(1));
            }
        }
    }

    /// Esquece a rediscagem agendada de `peer`.
    fn forget_redial(&mut self, peer: &PeerId) {
        self.redial.remove(peer);
    }

    /// Esquece o novo depósito agendado de `peer` e a conta de recusas dele.
    fn forget_deposit_retry(&mut self, peer: &PeerId) {
        self.deposit_retry.remove(peer);
        self.deposit_spent.remove(peer);
    }

    /// Registra uma recusa de depósito para `peer` e agenda o novo depósito (P21), com a mesma espera do
    /// reenvio direto. São duas contas (auditoria I4): o backoff conta por **rodada** (várias recusas de uma
    /// janela cheia, enquanto o prazo já agendado não venceu, são um só passo), e o orçamento conta por
    /// **recusa** (`deposit_spent`: cada uma gastou uma geração MLS). Passado o `deposit_budget` o registro
    /// fica, sem armar o timer: a mensagem segue na outbox e sai ao reconectar, na varredura ou no `send`.
    /// Peer conectado não agenda nada: a recusa é de um depósito antigo e a fila sai direto.
    fn schedule_deposit_retry(&mut self, peer: PeerId) {
        if self.connected.contains(&peer) {
            return;
        }
        let spent = self
            .deposit_spent
            .get(&peer)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.deposit_spent.insert(peer, spent);
        let now = Instant::now();
        let (attempts, due) = match self.deposit_retry.get(&peer) {
            Some(waiting) if waiting.armed && waiting.due > now => (waiting.attempts, waiting.due),
            previous => {
                let attempts = previous.map_or(0, |retry| retry.attempts).saturating_add(1);
                (attempts, now + self.retry_delay(attempts))
            }
        };
        self.deposit_retry.insert(
            peer,
            Retry {
                attempts,
                due,
                armed: spent < self.deposit_budget,
            },
        );
    }

    /// Deposita de novo para os peers cujo prazo venceu (P21). Peer que conectou no meio do caminho perde o
    /// agendamento. O registro de quem disparou fica, desarmado, para contar a próxima recusa seguida.
    fn flush_due_deposits(&mut self) {
        let now = Instant::now();
        let due: Vec<PeerId> = self
            .deposit_retry
            .iter()
            .filter(|(_, retry)| retry.armed && retry.due <= now)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            if self.connected.contains(&peer) {
                self.forget_deposit_retry(&peer);
                continue;
            }
            if let Some(retry) = self.deposit_retry.get_mut(&peer) {
                retry.armed = false;
            }
            self.deposit(peer);
            // Nada foi pedido (a entrada sumiu, ou não há mais caixa): o registro velho faria a próxima
            // mensagem herdar a contagem.
            if !self.depositing.values().any(|(p, _)| *p == peer) {
                self.forget_deposit_retry(&peer);
            }
        }
    }

    /// Período da varredura por idade: um quarto da retenção do backend, com piso de 1 s para uma retenção
    /// minúscula não manter o laço girando. O `deposit` re-deposita o que passou de metade da retenção; com a
    /// varredura a cada quarto, um depósito é re-depositado com no máximo 3/4 da retenção de idade, e sobra
    /// margem para atraso do relógio (auditoria I2).
    fn sweep_interval(&self) -> Option<Duration> {
        let retention = self.mailbox.as_ref()?.retention()?;
        Some((retention / 4).max(Duration::from_secs(1)))
    }

    /// Arma a varredura por idade se ainda não está armada (P21). Sem retenção declarada não há o que varrer.
    /// Uma retenção que estoura o `Instant` não arma nada, em vez de entrar em pânico.
    fn arm_sweep(&mut self) {
        if self.sweep_due.is_none()
            && let Some(interval) = self.sweep_interval()
        {
            self.sweep_due = Instant::now().checked_add(interval);
        }
    }

    /// No prazo, re-deposita o que ficou velho sem ack nos peers desconectados (P21): o `expire_deposits`
    /// só roda dentro de `deposit`, e sem nenhum evento ninguém o chamaria antes de o relay esquecer. Rearma
    /// enquanto houver mensagem na fila; o que acabou de ser re-depositado rearma no próprio `Deposited`.
    /// Cada peer tem `sweep_budget` rodadas (auditoria I1): uma rodada é uma passada em que algo foi de fato
    /// pedido à caixa (re-cifrou), então uma varredura que só encontra depósitos novos não gasta rodada.
    /// Esgotado, o peer sai da varredura até conectar, receber um ack ou ser esquecido.
    fn sweep_stale_deposits(&mut self) {
        if self.sweep_due.is_none_or(|due| due > Instant::now()) {
            return;
        }
        self.sweep_due = None;
        let peers: Vec<PeerId> = self.conversations.keys().copied().collect();
        let mut pending = false;
        for peer in peers {
            let rounds = self.sweep_rounds.get(&peer).copied().unwrap_or(0);
            if self.queued(&peer) == 0 || rounds >= self.sweep_budget {
                continue;
            }
            pending = true;
            if self.connected.contains(&peer) {
                continue;
            }
            let asked = |chat: &Self| chat.depositing.values().filter(|(p, _)| *p == peer).count();
            let before = asked(self);
            self.deposit(peer);
            if asked(self) > before {
                self.sweep_rounds.insert(peer, rounds.saturating_add(1));
            }
        }
        if pending {
            self.arm_sweep();
        }
    }

    /// Quanto falta para o próximo prazo que pede o relógio: o do re-anúncio dos irmãos (P24) ou o de um
    /// reenvio armado (P19). `None` = só a rede acorda o `next_event`.
    fn wake_in(&self) -> Option<Duration> {
        let now = Instant::now();
        let retries = self
            .retry
            .values()
            .filter(|retry| retry.armed)
            .map(|retry| retry.due.saturating_duration_since(now));
        let deposits = self
            .deposit_retry
            .values()
            .filter(|retry| retry.armed)
            .map(|retry| retry.due.saturating_duration_since(now));
        let redials = self
            .redial
            .values()
            .filter(|redial| redial.state != RedialState::Exhausted)
            .map(|redial| redial.due.saturating_duration_since(now));
        let sweep = self.sweep_due.map(|due| due.saturating_duration_since(now));
        self.sibling_wake_in()
            .into_iter()
            .chain(retries)
            .chain(deposits)
            .chain(redials)
            .chain(sweep)
            .min()
    }

    /// Anuncia aos irmãos pendentes cujo prazo já passou; os que ainda esperam voltam à pendência.
    fn flush_sibling_pending(&mut self) {
        if self.sibling_pending.is_empty() {
            return;
        }
        for target in std::mem::take(&mut self.sibling_pending) {
            if self.connected.contains(&target) && self.is_sibling(&target) {
                self.re_announce_to_sibling(target);
            }
        }
    }

    fn ready(&mut self, peer: PeerId, conversation: Conversation) -> Result<(), Error> {
        // Só um par v4 de outra identidade vira o trinco (no `crypto`). P31 (as): a varredura escopada usa o
        // cache de identidades por conversa (preenchido aqui e na carga), então não verifica certificado por
        // conversa ao consultar o store; só as da(s) identidade(s) aceita(s) são visitadas. Erro ao ler: sem
        // saber a identidade, não há o que guardar no cache e a varredura cai na completa (como antes).
        let (conversation_identities, latch_identities, remote_certificate) =
            match conversation.peer_certificates() {
                Ok(certificates) => {
                    let remote_certificate = certificates
                        .iter()
                        .find(|certificate| certificate.network_peer_id() == peer)
                        .cloned();
                    let mut all: Vec<IdentityId> = Vec::new();
                    let mut latch: Vec<IdentityId> = Vec::new();
                    for certificate in certificates {
                        if !all.contains(certificate.identity()) {
                            all.push(certificate.identity().clone());
                        }
                        if matches!(certificate.issuer, kin_identity::Issuer::Authority(_))
                            && certificate.identity() != self.device.identity()
                            && !latch.contains(certificate.identity())
                        {
                            latch.push(certificate.identity().clone());
                        }
                    }
                    (Some(all), Some(latch), remote_certificate)
                }
                Err(_) => (None, None, None),
            };
        let new_identity =
            conversation_identities
                .as_deref()
                .and_then(|identities| match identities {
                    [identity] => Some(identity.clone()),
                    _ => None,
                });
        self.device
            .remember(&peer.to_string(), &conversation.id())?;
        self.conversations.insert(peer, conversation);
        self.conversation_identities
            .insert(peer, conversation_identities);
        if let Some(certificate) = remote_certificate {
            self.remember_known_certificate(peer, certificate);
        }
        // P36: a referência da conversa nova é o `state_id` que o peer apresentou (se apresentou).
        if let Some(state_id) = self.pending_state_ids.remove(&peer) {
            let _ = self.outbox.set_peer_state(&peer, state_id);
        }
        self.teach_mailbox(peer);
        // O endereço da janela pré-conversa (só em memória até aqui) agora tem dono: vai para o disco.
        self.persist_peer_addrs(&peer);
        self.expected.remove(&peer);
        // Uso único (P18, ADR 0039): a conversa nasceu, o token do convite é gasto agora, e não no
        // `Hello`, para um handshake que falha no meio não queimar o link de quem convidei.
        self.hello_tokens.remove(&peer);
        self.held_key_packages.remove(&peer);
        self.hello_certificate.remove(&peer);
        self.dialed.remove(&peer);
        self.forget_approval(&peer);
        self.lost_state.remove(&peer);
        // Voltou de um `Stale` (P9 c): avisa a troca antes do `ConversationReady`, como o P16 faz no outro lado.
        // Só se a conversa nova é da mesma identidade: outra identidade não é "refeita com a mesma".
        if let Some((identity, _)) = self.recovering.remove(&peer)
            && new_identity.as_ref() == Some(&identity)
        {
            self.queue
                .push_back(ChatEvent::ConversationReset { peer, identity });
        }
        // Sem `?`: a conversa já existe, e um erro aqui não pode abortar o resto do `ready` (anúncio,
        // flush); o token que sobrar vivo é o único custo (auditoria, médio 1).
        if let Some(token) = self.admitted.remove(&peer)
            && let Err(e) = self.outbox.take_invite_token(&token, now_secs())
        {
            self.drop_message(peer, e);
        }
        self.announce_if_ready(peer);
        // Conversa recém-pronta com o peer já conectado: o que estava na fila sai agora.
        self.flush(peer);
        // Aceitar um par v4 vira o trinco da identidade dele (no `crypto`); as conversas v3 que já existiam
        // com ela não são revalidadas por nenhum caminho de mensagem (P30 3e-ii-b, ADR 0032).
        match latch_identities {
            Some(identities) if identities.is_empty() => {}
            Some(identities) => self.drop_revoked_peers_of(&identities),
            None => self.drop_revoked_peers(),
        }
        Ok(())
    }

    /// Avisa a aplicação que a conversa com `peer` está pronta (nova ou recarregada do banco).
    fn announce_if_ready(&mut self, peer: PeerId) {
        let identity = self
            .conversations
            .get(&peer)
            .and_then(|c| c.peers().ok())
            .and_then(|peers| peers.into_iter().next());
        if let Some(identity) = identity {
            self.queue
                .push_back(ChatEvent::ConversationReady { peer, identity });
        }
    }

    fn on_mls(&mut self, peer: PeerId, wire: &[u8]) -> Result<(), Error> {
        // P30 (be): o peer é revalidado a cada mensagem, **antes** do `decrypt` (o estado MLS de um peer recusado
        // não avança). Cobre a janela em que a marca do trinco ou o tombstone já estão gravados mas nenhuma
        // varredura rodou (falha depois do `mark_regime`; `drop_peer` que falhou). Achado: derruba e descarta a
        // mensagem. Erro de leitura: recusa a mensagem (falha fechada) sem apagar a conversa.
        let conversation = self
            .conversations
            .get(&peer)
            .ok_or(Error::NoConversation(peer))?;
        let (found, mut errors) = Self::scan_one(&self.device, conversation);
        if let Some((identity, reason)) = found {
            return self.drop_peer(peer, identity, reason);
        }
        if !errors.is_empty() {
            return Err(errors.swap_remove(0));
        }
        let conversation = self
            .conversations
            .get_mut(&peer)
            .ok_or(Error::NoConversation(peer))?;
        match conversation.decrypt(wire) {
            Ok(Decrypted::Message { sender, plaintext }) => {
                let payload = Payload::decode(&plaintext)?;
                // O outro lado já tem a conversa: agora é seguro anunciar os nossos relays e devices.
                self.announce_relays(peer);
                self.announce_devices(peer);
                self.announce_revocations(peer);
                self.announce_freshness(peer);
                // P30 4f: a prova de frescor que guardo do remetente venceu. Só mensagem e lista de devices são
                // descartadas; a prova nova, o tombstone e a lista de relays seguem (a prova que destrava chega
                // por este mesmo canal, depois do `decrypt`). Pelo envio direto o transporte já confirmou a
                // entrega, então o remetente a vê como entregue. Só a **mensagem** gera o aviso: a lista de
                // devices o kin manda sozinho a cada conexão, sem ninguém ter escrito nada.
                if matches!(payload, Payload::Message(_) | Payload::DeviceList(_))
                    && self.identity_proof_expired(&sender, now_secs())
                {
                    if matches!(payload, Payload::Message(_)) {
                        self.note_freshness_blocked(peer, &sender);
                    }
                    return Ok(());
                }
                match payload {
                    Payload::Message(message) => {
                        // Nova tentativa do remetente = outros bytes cifrados, o MLS não vê
                        // repetição; quem identifica a mesma mensagem é o `MessageId`.
                        if !self
                            .outbox
                            .mark_seen(&peer, &message.id, SeenKind::Message)?
                        {
                            return Ok(());
                        }
                        // Histórico (P10a): sob a identidade de quem enviou (a minha, se for um irmão).
                        self.record_history(&sender, false, &message)?;
                        self.queue.push_back(ChatEvent::Received {
                            peer,
                            sender,
                            message,
                        });
                        Ok(())
                    }
                    Payload::RelayList(relays) => self.on_relay_list(peer, &relays),
                    Payload::Sent { to, message } => self.on_sent(peer, &sender, to, message),
                    Payload::DeviceList(invites) => self.on_device_list(peer, &sender, invites),
                    Payload::HistoryRequest { cursor } => {
                        self.on_history_request(peer, &sender, cursor)
                    }
                    Payload::HistoryChunk { items, next, done } => {
                        self.on_history_chunk(peer, &sender, items, next, done)
                    }
                    Payload::Revocation(revocation) => self.on_revocation(peer, &revocation),
                    Payload::Freshness(proof) => self.on_freshness(peer, &sender, &proof),
                }
            }
            Ok(Decrypted::EpochChanged) => {
                self.replay_future(peer);
                Ok(())
            }
            Ok(Decrypted::ProposalQueued) => Ok(()),
            // Chegou antes do commit que a precede (P9): guarda até o commit chegar.
            Err(CryptoError::UnknownEpoch) => {
                self.hold_future(peer, wire);
                Ok(())
            }
            // Reentrega (at-least-once) ou velha demais: seguro ignorar.
            Err(CryptoError::Duplicate | CryptoError::TooOld) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Um tombstone de device chegou de `peer` (P30, 3c-i; ADR 0024). Ordem: limite de taxa do peer,
    /// admissão pela identidade da **cadeia assinada** do tombstone (não pelo remetente: ele pode ter sido
    /// repassado por um terceiro) e só então a gravação, que confere a assinatura.
    fn on_revocation(&mut self, peer: PeerId, revocation: &DeviceRevocation) -> Result<(), Error> {
        let now = Instant::now();
        let window = self.revocation_window;
        // A cota do peer só expira pela janela (reconectar não a devolve); as vencidas são podadas aqui.
        self.revocations_seen
            .retain(|_, (start, _)| now.duration_since(*start) < window);
        if now.duration_since(self.revocations_global.0) >= window {
            self.revocations_global = (now, 0);
        }
        let seen = self.revocations_seen.entry(peer).or_insert((now, 0));
        if seen.1 >= REVOCATIONS_PER_WINDOW
            || self.revocations_global.1 >= REVOCATIONS_GLOBAL_PER_WINDOW
        {
            return Err(Error::RevocationRateLimited);
        }
        seen.1 += 1;
        self.revocations_global.1 += 1;
        // Só a minha identidade ou uma que aceitei: "ter conversa" não filtra ninguém (um estranho que
        // conecta ganha uma), e `untrust` precisa cortar a escrita no disco (auditoria 3c-i, C1 e I3).
        if !self.is_trusted(revocation.identity()) {
            return Err(Error::UnauthorizedRevocation);
        }
        // A gravação confere a assinatura. Falha de armazenamento sobe como erro, não vira "inválido".
        match self.device.store_revocation(revocation) {
            // Novo: repasso a quem devo avisar, menos a quem me enviou. O repetido não repassa: é o que
            // corta o eco e o loop (cada device grava uma vez, então a cascata termina).
            Ok(true) => {
                // Derrubo antes de repassar: o revogado deixa de ter conversa e sai dos destinos.
                self.drop_revoked_peers_of(std::slice::from_ref(revocation.identity()));
                for target in self.revocation_targets(revocation.identity(), Some(peer)) {
                    // O tombstone já está gravado; quem a cifra falhou só o recebe se reconectar (o reenvio
                    // respeita o intervalo de 120 s). Se ele é o novo topo da lista o cursor recomeça; senão
                    // espera a volta do cursor.
                    let _ = self.send_revocation(target, revocation);
                }
                Ok(())
            }
            // Já estava no store, mas a conversa pode ter sobrado de uma derrubada que falhou no meio.
            Ok(false) => {
                self.drop_revoked_peers_of(std::slice::from_ref(revocation.identity()));
                Ok(())
            }
            Err(e) => {
                let error = Error::from(e);
                if Self::refunds_quota(&error) {
                    self.refund_revocation_quota(peer);
                }
                Err(error)
            }
        }
    }

    /// Uma prova de frescor chegou de `peer`, cujo device pertence à identidade `sender` (a da credencial MLS,
    /// P30, 4c; ADR 0048). Ordem, como no tombstone: cota do peer (conta toda tentativa, também a recusada: a
    /// verificação custa CPU), admissão pela identidade da **cadeia assinada** (a minha ou uma que aceitei),
    /// remetente (P30 4f: `sender` tem de ser a identidade da prova, senão `FreshnessNotFromIdentity`) e só
    /// então a gravação, que confere assinatura, cadeia e validade. Só grava: **não repassa** (decisão do dono;
    /// a emissão é da 4d). Avisa a aplicação do que o store fez só nos dois casos de
    /// [`Self::note_freshness_outcome`] (P41 a e s). Prova de identidade que eu não aceito é recusada **em
    /// silêncio** (`Ok`, P41 h), **antes** da checagem do remetente: a cota já foi gasta, nada é gravado e
    /// nada vai à tela nem ao peer.
    fn on_freshness(
        &mut self,
        peer: PeerId,
        sender: &IdentityId,
        proof: &Freshness,
    ) -> Result<(), Error> {
        let now = Instant::now();
        let window = self.revocation_window;
        // A cota só expira pela janela (reconectar não a devolve); as vencidas são podadas aqui.
        self.freshness_seen
            .retain(|_, (start, _)| now.duration_since(*start) < window);
        let seen = self.freshness_seen.entry(peer).or_insert((now, 0));
        if seen.1 >= FRESHNESS_PER_WINDOW {
            return Err(Error::FreshnessRateLimited);
        }
        seen.1 += 1;
        if !self.is_trusted(proof.identity()) {
            return Ok(());
        }
        // P30 4f: só vale a prova entregue por um device da identidade dela (o primário que a emite é dela).
        // Sem isto, quem guarda uma prova antiga genuína de X a entrega a quem não guarda nenhuma, e X passa de
        // "ausente" para barrado. `sender` vem da credencial MLS do remetente, não do que ele declara.
        if sender != proof.identity() {
            return Err(Error::FreshnessNotFromIdentity);
        }
        let outcome = self.device.store_freshness(proof, now_secs())?;
        self.note_freshness_outcome(peer, proof.identity(), outcome);
        Ok(())
    }

    /// O que a pessoa fica sabendo do resultado do store para a prova de `identity` recebida de `peer` (P41 a e
    /// s). Só dois resultados viram evento: `KeptBetter` (rank estritamente menor ignorado: `FreshnessNotKept`,
    /// uma vez por conexão e por peer, com teto) e `WrittenOverUnreadable` (`FreshnessRowReplaced`, sem trava: a
    /// linha inválida ou ilegível vira uma prova válida). `Written` e `KeptEqual` (o reenvio normal do primário) não dizem nada.
    fn note_freshness_outcome(
        &mut self,
        peer: PeerId,
        identity: &IdentityId,
        outcome: kin_crypto::StoreOutcome,
    ) {
        use kin_crypto::StoreOutcome::{KeptBetter, KeptEqual, Written, WrittenOverUnreadable};
        match outcome {
            KeptBetter => {
                if !self.freshness_ignored_notified.contains(&peer)
                    && self.freshness_ignored_notified.len() < MAX_FRESHNESS_IGNORED_NOTIFIED
                {
                    self.freshness_ignored_notified.insert(peer);
                    self.queue.push_back(ChatEvent::FreshnessNotKept {
                        peer,
                        identity: identity.clone(),
                    });
                }
            }
            WrittenOverUnreadable => {
                self.queue.push_back(ChatEvent::FreshnessRowReplaced {
                    peer,
                    identity: identity.clone(),
                });
                self.resume_sending_to(identity);
            }
            // P30 4f: uma prova nova gravada destrava o que ficou parado na fila dessa identidade.
            Written => self.resume_sending_to(identity),
            KeptEqual => {}
        }
    }

    /// Derruba toda conversa com um device que o store marca como revogado (P30, 3d-ii-b2; ADR 0029) ou que é
    /// v3 de uma identidade já aceita em v4 (3e-ii-b, ADR 0032). Um erro de leitura **não** derruba (não sei)
    /// e vira `Dropped`; a reabertura (3d-ii-c) reconsulta, e lá o erro de leitura falha a abertura.
    fn drop_revoked_peers(&mut self) {
        self.drop_revoked_peers_among(None);
    }

    /// P31 (as): como [`Self::drop_revoked_peers`], mas olha só as conversas das identidades em `identities`
    /// — os chamadores que conhecem a identidade do evento (tombstone, `/revoke` local, par v4 aceito).
    /// `identities` não pode ser vazia (use [`Self::drop_revoked_peers`] para a varredura completa).
    fn drop_revoked_peers_of(&mut self, identities: &[IdentityId]) {
        debug_assert!(
            !identities.is_empty(),
            "escopo vazio não varre nada; a varredura completa é drop_revoked_peers"
        );
        self.drop_revoked_peers_among(Some(identities));
    }

    fn drop_revoked_peers_among(&mut self, identities: Option<&[IdentityId]>) {
        let Scan { to_drop, failures } = self.scan_revoked(identities);
        for (peer, error) in failures {
            self.drop_message(peer, error);
        }
        for (peer, identity, reason) in to_drop {
            if let Err(e) = self.drop_peer(peer, identity, reason) {
                self.drop_message(peer, e);
            }
        }
        self.forget_revoked_listed_devices();
        self.forget_revoked_requests();
    }

    /// P31 (au5 b): o pedido de entrada (P18 d), a aprovação e o `KeyPackage` guardado de um certificado
    /// recusado (revogado, ou v3 de identidade já em v4) saem. Um erro de leitura do store não esquece e vira
    /// `Dropped`; a próxima varredura repete.
    fn forget_revoked_requests(&mut self) {
        let waiting: HashSet<PeerId> = self
            .pending_approval
            .keys()
            .chain(self.approved.iter())
            .chain(self.held_key_packages.keys())
            .copied()
            .collect();
        for peer in waiting {
            match self.presented_refused(&peer) {
                Ok(true) => {
                    self.pending_approval.remove(&peer);
                    self.approved.remove(&peer);
                    self.held_key_packages.remove(&peer);
                }
                Ok(false) => {}
                Err(e) => self.drop_message(peer, e),
            }
        }
    }

    /// P31 (au5 c, d): o device revogado que só está listado (`household`, `contact_devices`), sem conversa,
    /// sai das duas listas e de `expected` (se for da identidade do convite): senão `knows` o admite e ele
    /// recebe `KeyPackage`. A varredura acima só alcança `conversations`. Fica de fora, como limite escrito no
    /// PENDING, o `dialed`. Um erro de leitura do store **não** esquece (não sei) e vira `Dropped`; a próxima
    /// varredura repete.
    fn forget_revoked_listed_devices(&mut self) {
        let mut revoked = Vec::new();
        let mut failures = Vec::new();
        for (peer, invite) in self.household.iter().chain(self.contact_devices.iter()) {
            match self.device.is_revoked(invite.certificate()) {
                Ok(true) => revoked.push((*peer, invite.identity().clone())),
                Ok(false) => {}
                Err(e) => failures.push((*peer, Error::from(e))),
            }
        }
        for (peer, error) in failures {
            self.drop_message(peer, error);
        }
        for (peer, identity) in revoked {
            self.household.remove(&peer);
            self.contact_devices.remove(&peer);
            // `on_device_list` também deixa o device listado em `expected`, e `knows` o admite por aí. Só sai
            // o que é desta identidade e sem conversa (com conversa, `knows` já admite por ela e `drop_peer`
            // limpa o `expected` quando a conversa é a do revogado). Em recuperação (P9 c) a identidade fixada
            // fica, como em `release_expected`: o certificado revogado do convite pode ser um velho, e a
            // recuperação legítima (certificado novo e vivo da mesma identidade) precisa do pino; sem ele, com
            // o portão desligado, outra identidade com a mesma chave de rede entraria. Custo: até
            // `RECOVERING_TTL` o peer segue em `knows` e recebe `KeyPackage` (a conversa é recusada no `verify`).
            if !self.conversations.contains_key(&peer)
                && !self.recovering.contains_key(&peer)
                && self.expected.get(&peer) == Some(&identity)
            {
                self.expected.remove(&peer);
            }
        }
    }

    /// Consulta o store para cada conversa (ou só as de `identities`, quando informado): os peers com
    /// certificado revogado ou v3 de identidade em v4 (com a identidade e o motivo) e os que não consegui
    /// consultar. Revogado vence. Só lê; quem chama decide.
    fn scan_revoked(&self, identities: Option<&[IdentityId]>) -> Scan {
        let mut to_drop = Vec::new();
        let mut failures = Vec::new();
        for (peer, conversation) in &self.conversations {
            if let Some(identities) = identities
                && !self.conversation_matches(peer, conversation, identities)
            {
                continue;
            }
            let (found, errors) = Self::scan_one(&self.device, conversation);
            failures.extend(errors.into_iter().map(|e| (*peer, e)));
            if let Some((identity, reason)) = found {
                to_drop.push((*peer, identity, reason));
            }
        }
        Scan { to_drop, failures }
    }

    /// A conversa tem alguma das `identities` entre os outros membros? Usa o cache de identidades (P31 as),
    /// sem verificar certificado por conversa. Cache ausente (conversa inserida sem passar por `ready`, em
    /// testes) cai em `peers()`; erro ao ler a lista ou identidade desconhecida no cache devolve `true`
    /// (varre a conversa e o `scan_one` reporta o erro, como antes).
    fn conversation_matches(
        &self,
        peer: &PeerId,
        conversation: &Conversation,
        identities: &[IdentityId],
    ) -> bool {
        match self.conversation_identities.get(peer) {
            Some(Some(cached)) => cached.iter().any(|identity| identities.contains(identity)),
            Some(None) => true,
            None => match conversation.peers() {
                Ok(peers) => peers.iter().any(|identity| identities.contains(identity)),
                Err(_) => true,
            },
        }
    }

    /// `scan_revoked` para **uma** conversa: o motivo para derrubá-la (revogado vence) e os erros de leitura do
    /// store. Também é o que `on_mls` consulta a cada mensagem recebida (P30 be).
    fn scan_one(
        device: &CryptoDevice,
        conversation: &Conversation,
    ) -> (Option<(IdentityId, Reason)>, Vec<Error>) {
        let mut errors = Vec::new();
        let certificates = match conversation.peer_certificates() {
            Ok(certificates) => certificates,
            Err(e) => return (None, vec![Error::from(e)]),
        };
        let mut found = None;
        for certificate in certificates {
            let identity = certificate.identity().clone();
            match device.is_revoked(&certificate) {
                Ok(true) => {
                    found = Some((identity, Reason::Revoked));
                    break;
                }
                Ok(false) => match device.is_downgraded(&certificate) {
                    Ok(true) => {
                        found.get_or_insert((identity, Reason::Downgraded));
                    }
                    Ok(false) => {}
                    Err(e) => errors.push(Error::from(e)),
                },
                Err(e) => errors.push(Error::from(e)),
            }
        }
        (found, errors)
    }

    /// Esquece o device `peer`, nesta ordem (tudo idempotente): a fila (`outbox`), a memória por Peer ID, a
    /// caixa postal (senão um `set_mailbox` reensinaria o que o `outbox` ainda guarda) e só **por último** a
    /// conversa e o grupo no banco. A conexão de rede não é fechada. Devolve o primeiro erro e **para**: em
    /// tempo de execução quem chama o transforma em `Dropped` (a próxima varredura da identidade, ou a
    /// reabertura, repete); na reabertura ele falha a abertura (não há "próxima varredura", e abrir com o
    /// revogado vivo contradiz a falha fechada).
    fn drop_peer(
        &mut self,
        peer: PeerId,
        identity: IdentityId,
        reason: Reason,
    ) -> Result<(), Error> {
        // A fila primeiro, e se falhar paro com a conversa intacta: ela é o ponto de reparo (a próxima
        // varredura da identidade, ou a reabertura, tenta de novo) e nada foi esquecido ainda. É outro arquivo
        // SQLite, então não há atomicidade com o banco do `crypto`: por isso a ordem, e não uma transação.
        let failed = self.outbox.forget_peer(&peer)?;
        // P31 (au5 b): a conversa que nasceu nesta conexão apagou o certificado do `Hello`. Repõe o recusado
        // (revogado ou rebaixado) antes de ela sumir, para o `Hello` seguinte, sem certificado, ser recusado.
        if self.connected.contains(&peer)
            && let Some(conversation) = self.conversations.get(&peer)
        {
            // Sem perguntar ao store de novo: `presented_refused` pergunta a cada uso e falha fechado.
            let presented = conversation
                .peer_certificates()
                .unwrap_or_default()
                .into_iter()
                .find(|certificate| certificate.network_peer_id() == peer);
            if let Some(certificate) = presented {
                self.remember_certificate(peer, certificate);
            }
        }
        self.expected.remove(&peer);
        self.future.remove(&peer);
        self.handshake_retries.retain(|(p, _), _| *p != peer);
        self.announced.remove(&peer);
        self.devices_announced.remove(&peer);
        self.lists_acted.remove(&peer);
        self.last_sibling_announce.remove(&peer);
        self.revocations_checked.remove(&peer);
        self.revocations_cursor.remove(&peer);
        self.freshness_checked.remove(&peer);
        self.sibling_pending.remove(&peer);
        self.history_requested.remove(&peer);
        self.history_sessions.remove(&peer);
        self.history_requests.retain(|_, p| *p != peer);
        self.in_flight.remove(&peer);
        // P36 (ADR 0044): sem conversa nem fila, nada a reenviar; o texto guardado não fica em memória.
        self.first_route_pending.remove(&peer);
        self.extra_connection.remove(&peer);
        self.replay.remove(&peer);
        self.replayed.retain(|(p, _)| *p != peer);
        self.late_ack.retain(|(p, _)| *p != peer);
        self.retry.remove(&peer);
        self.forget_deposit_retry(&peer);
        self.forget_redial(&peer);
        self.peer_addrs.remove(&peer);
        self.invite_addrs.remove(&peer);
        self.sweep_rounds.remove(&peer);
        self.depositing.retain(|_, (p, _)| *p != peer);
        self.household.remove(&peer);
        self.contact_devices.remove(&peer);
        // P44: filtra pelo peer também; só pelo `MessageId` apagaria o envio em voo de outro device (o
        // `send_to` põe o mesmo id na fila de cada device).
        self.pending
            .retain(|_, p| p.peer != peer || p.message.is_none_or(|id| !failed.contains(&id)));
        if let Some(mailbox) = self.mailbox.as_mut() {
            mailbox.forget_peer(peer);
        }
        for message in failed {
            self.queue.push_back(ChatEvent::SendFailed {
                peer,
                message: Some(message),
                reason: match reason {
                    Reason::Revoked => "o device foi revogado",
                    Reason::Downgraded => {
                        "a identidade do device já usa certificados v4 e o dele é v3"
                    }
                }
                .into(),
            });
        }
        // A conversa e o grupo por último: `drop_revoked_peers` só reencontra o peer por `conversations`, então
        // enquanto algo acima pudesse falhar ela tinha de continuar lá. Se o `delete` falhar, o label fica e a
        // reabertura recarrega o grupo (3d-ii-c); o evento final só sai com tudo apagado.
        self.conversation_identities.remove(&peer);
        if let Some(conversation) = self.conversations.remove(&peer) {
            conversation.delete()?;
        }
        self.device.forget_conversation(&peer.to_string())?;
        self.queue.push_back(match reason {
            Reason::Revoked => ChatEvent::PeerRevoked { peer, identity },
            Reason::Downgraded => ChatEvent::PeerDowngraded { peer, identity },
        });
        Ok(())
    }

    /// Esta falha de gravação **devolve** a cota do peer? Só a de armazenamento (disco cheio, banco
    /// ocupado): o remetente não teve culpa e o tombstone seria perdido. Assinatura inválida e recusa de
    /// admissão são culpa dele e continuam gastando (ADR 0024, item 4; ADR 0025).
    /// Devolve **uma** unidade de cota do peer e da janela global, até o teto de devoluções por janela.
    fn refund_revocation_quota(&mut self, peer: PeerId) {
        let now = Instant::now();
        if now.duration_since(self.revocation_refunds.0) >= self.revocation_window {
            self.revocation_refunds = (now, 0);
        }
        if self.revocation_refunds.1 >= REVOCATION_REFUNDS_PER_WINDOW {
            return;
        }
        self.revocation_refunds.1 += 1;
        if let Some(seen) = self.revocations_seen.get_mut(&peer) {
            seen.1 = seen.1.saturating_sub(1);
        }
        self.revocations_global.1 = self.revocations_global.1.saturating_sub(1);
    }

    fn refunds_quota(error: &Error) -> bool {
        matches!(error, Error::Crypto(kin_crypto::Error::Storage(_)))
    }

    /// Os peers a quem avisar de um tombstone da identidade `identity`: **conectados**, com conversa pronta
    /// de um único peer, menos `except` (quem me enviou), e só quem **aceita `identity`**, porque o receptor
    /// admite por `is_trusted(identity)` e não pelo remetente (auditoria 3c-ii, I1; ADR 0025):
    /// - irmão (identidade minha), sempre;
    /// - device da própria `identity` (aceita a si mesma);
    /// - contato que eu aceitei, **só se `identity` é a minha** (um contato não aceita uma terceira por
    ///   mim: mandar o tombstone dela revelaria em quem eu confio e gastaria a cota de quem o recusa).
    fn revocation_targets(&self, identity: &IdentityId, except: Option<PeerId>) -> Vec<PeerId> {
        self.connected
            .iter()
            .copied()
            .filter(|peer| {
                Some(*peer) != except
                    && self
                        .conversation_identity(peer)
                        .is_some_and(|who| self.accepts_identity(&who, identity))
            })
            .collect()
    }

    /// Um device da identidade `who` aceita o tombstone da identidade `identity`? A regra de destino do ADR 0025.
    fn accepts_identity(&self, who: &IdentityId, identity: &IdentityId) -> bool {
        let own = self.device.identity();
        who == own || who == identity || (identity == own && self.is_trusted(who))
    }

    /// O inverso de [`Self::accepts_identity`]: as identidades de tombstone que um device de `who` aceita.
    /// `None` = todas (irmão); senão `who` e, se eu aceito `who`, a minha.
    fn revocation_identities_for(&self, who: &IdentityId) -> Option<Vec<IdentityId>> {
        let own = self.device.identity();
        if who == own {
            return None;
        }
        let mut identities = vec![who.clone()];
        if self.is_trusted(who) {
            identities.push(own.clone());
        }
        Some(identities)
    }

    /// Os `limit` primeiros tombstones da lista de um peer da identidade `who`: **os da minha identidade
    /// primeiro** e só então os das demais (auditoria 3c-ii-b, I1: um contato não pode empurrar para fora a
    /// revogação do meu device roubado), cada grupo do mais recente ao mais antigo. O store não tem
    /// deslocamento (`revocations(identities, limit)`): o cursor (P41 l) pede `limit = cursor + lote + 1` (o
    /// `+ 1` diz se ainda sobra algo depois do lote) e pula o que já saiu.
    fn revocations_to_resend(
        &self,
        who: &IdentityId,
        limit: usize,
    ) -> Result<Vec<DeviceRevocation>, Error> {
        let own = self.device.identity();
        // O filtro por identidade é no SQL: os mais recentes do banco podem ser de uma identidade que este
        // peer não aceita, e filtrar depois do limite esconderia o que ele deveria receber.
        let identities = self.revocation_identities_for(who);
        let own_eligible = identities.as_ref().is_none_or(|ids| ids.contains(own));
        let mut found = if own_eligible {
            self.device
                .revocations(Some(std::slice::from_ref(own)), limit)?
        } else {
            Vec::new()
        };
        if found.len() < limit {
            let rest: Option<Vec<IdentityId>> =
                identities.map(|ids| ids.into_iter().filter(|id| id != own).collect());
            let others = match rest.as_deref() {
                Some([]) => Vec::new(),
                other => self.device.revocations(other, limit)?,
            };
            // Sem filtro (irmão) as da minha identidade voltam na consulta: saem aqui. Como `found` tem
            // todas as minhas (são menos que o limite), sobram vagas suficientes entre as demais.
            let room = limit - found.len();
            found.extend(
                others
                    .into_iter()
                    .filter(|r| r.identity() != own)
                    .take(room),
            );
        }
        Ok(found)
    }

    /// Reenvia ao `peer` um lote de até [`REVOCATIONS_RESEND_MAX`] tombstones gravados dos que ele aceita
    /// (3c-ii-b, ADR 0026), no máximo uma vez por janela por peer: a cota do receptor não zera ao reconectar,
    /// e reenviar a cada conexão a esgotaria. Idempotente no receptor (não repassa o repetido).
    ///
    /// **Cursor por peer (P41 l, só em memória):** o 1º reenvio manda os 4 primeiros da lista (os da minha
    /// identidade primeiro, cada grupo do mais novo ao mais velho); quem tem mais recebe os 4 seguintes no
    /// reenvio seguinte, e ao esgotar a lista o cursor some e ela recomeça. Se o primeiro da lista mudou desde
    /// o último reenvio (tombstone novo no topo), o cursor volta ao início: um tombstone novo da minha
    /// identidade não espera uma volta inteira atrás dele (auditoria 3c-ii-b, I1). Um tombstone novo que
    /// entra atrás do primeiro (de outra identidade, com os da minha na frente) desloca os seguintes: repete
    /// um item já enviado e o novo só sai na volta seguinte; enquanto o filtro do peer é o mesmo (o store só
    /// insere) nenhum item que já estava na lista é pulado. **Ressalva:** `trust`/`untrust` do peer muda o
    /// filtro, e aí o cursor pode repetir ou pular itens até a volta seguinte.
    ///
    /// O cursor avança pelo número de itens **enviados**, em ordem, parando na primeira cifra que falha
    /// (auditoria I-1): se nenhum saiu, o cursor e `revocations_sent` ficam como estavam. Sem ack, um lote
    /// que foi cifrado mas se perdeu na rede só volta na volta seguinte.
    fn announce_revocations(&mut self, peer: PeerId) {
        if !self.connected.contains(&peer) {
            return;
        }
        let Some(who) = self.conversation_identity(&peer) else {
            return;
        };
        // Uma avaliação por conexão, mesmo vazia ou com erro (auditoria 3c-ii-b, I3): sem isso cada mensagem
        // MLS recebida faria uma consulta ao store (e, no erro, um `Dropped`). O que entrar no store depois
        // sai pelo repasse de `on_revocation`.
        if !self.revocations_checked.insert(peer) {
            return;
        }
        let now = Instant::now();
        let gap = self.revocation_resend_gap;
        self.revocations_sent
            .retain(|_, last| now.duration_since(*last) < gap);
        if self.revocations_sent.contains_key(&peer) {
            return;
        }
        // O store não tem deslocamento: pede o que o cursor já passou, o lote e mais um (para saber se ainda
        // sobra algo depois do lote) e pula o que já saiu.
        let done = self.revocations_cursor.get(&peer).map_or(0, |c| c.next);
        let list = match self.revocations_to_resend(&who, done + REVOCATIONS_RESEND_MAX + 1) {
            Ok(list) => list,
            Err(e) => return self.drop_message(peer, e),
        };
        let Some(head) = list.first() else {
            return;
        };
        // O cursor só vale se a lista ainda começa no mesmo tombstone e ainda tem o que mandar a partir dele.
        let skip = match self.revocations_cursor.get(&peer) {
            Some(cursor) if cursor.head == *head && cursor.next < list.len() => cursor.next,
            _ => 0,
        };
        let batch = &list[skip..list.len().min(skip + REVOCATIONS_RESEND_MAX)];
        debug_assert!(!batch.is_empty(), "lote vazio: o cursor ficaria preso");
        // Em ordem, parando na primeira cifra que falha: o cursor e o intervalo só andam pelo que saiu
        // (auditoria I-1). Se nada saiu, ficam como estavam e a próxima conexão tenta o mesmo lote.
        let mut sent = 0;
        for revocation in batch {
            if !self.send_revocation(peer, revocation) {
                break;
            }
            sent += 1;
        }
        if sent == 0 {
            return;
        }
        self.revocations_sent.insert(peer, now);
        match cursor_after(skip, sent, batch.len(), list.len(), head) {
            Some(cursor) => {
                self.revocations_cursor.insert(peer, cursor);
            }
            None => {
                self.revocations_cursor.remove(&peer);
            }
        }
    }

    /// A identidade do único device do outro lado da conversa com `peer` (conversa com vários membros: `None`;
    /// hoje todas são 1:1, e um grupo futuro ficaria sem tombstone, em silêncio).
    fn conversation_identity(&self, peer: &PeerId) -> Option<IdentityId> {
        match self.conversations.get(peer)?.peers().ok()?.as_slice() {
            [identity] => Some(identity.clone()),
            _ => None,
        }
    }

    /// Cifra o tombstone para `peer` e o transmite (como `announce_relays`: fora da outbox, sem ack, então
    /// uma entrega perdida não volta ao `Chat`; o reenvio ao conectar é a 3c-ii-b).
    /// Devolve se **enviou**: se a cifra falha, o `Chat` descarta (`Dropped`) e devolve `false`.
    /// `announce_revocations` usa isso (P41 l, auditoria I-1): só gasta o intervalo se saiu ao menos um item e
    /// só avança o cursor pelos enviados. Os outros chamadores ignoram o retorno (`let _ =`).
    fn send_revocation(&mut self, peer: PeerId, revocation: &DeviceRevocation) -> bool {
        #[cfg(test)]
        match self.revocation_encrypt_budget {
            Some(0) => {
                let cause = CryptoError::Mls("cifra recusada (teste)".into());
                self.drop_message(peer, cause.into());
                if self.revocation_encrypt_recovers {
                    self.revocation_encrypt_budget = None;
                }
                return false;
            }
            Some(left) => self.revocation_encrypt_budget = Some(left - 1),
            None => {}
        }
        let payload = Payload::Revocation(Box::new(revocation.clone())).encode();
        let Some(conversation) = self.conversations.get_mut(&peer) else {
            // `revocation_targets` só devolve peers com conversa: se isto rodar, o filtro mudou.
            debug_assert!(false, "destino do tombstone sem conversa");
            return false;
        };
        match conversation.encrypt(&payload) {
            Ok(wire) => {
                self.transmit(peer, &Envelope::Mls(wire));
                true
            }
            Err(e) => {
                self.drop_message(peer, e.into());
                false
            }
        }
    }

    /// Emite um tombstone **já assinado** (a CLI da fatia 5 o monta; o `Chat` nunca tem a mestra): grava
    /// aqui (confere a assinatura) e o envia a todos os destinos, **mesmo se já estava gravado** (um
    /// reenvio explícito). Só de identidade aceita (a minha, ou `trust`), como na recepção.
    pub fn broadcast_revocation(&mut self, revocation: &DeviceRevocation) -> Result<(), Error> {
        if !self.is_trusted(revocation.identity()) {
            return Err(Error::UnauthorizedRevocation);
        }
        self.device.store_revocation(revocation)?;
        // Revogar o meu próprio device roubado passa por aqui: derruba antes de escolher os destinos.
        self.drop_revoked_peers_of(std::slice::from_ref(revocation.identity()));
        for target in self.revocation_targets(revocation.identity(), None) {
            // Gravado acima; quem a cifra falhou só o recebe se reconectar (o reenvio respeita o intervalo de
            // 120 s). Se ele é o novo topo da lista o cursor recomeça; senão espera a volta do cursor.
            let _ = self.send_revocation(target, revocation);
        }
        Ok(())
    }

    /// Emite uma prova de frescor **já assinada** (a CLI do primário a monta; o `Chat` nunca tem a chave de
    /// autoridade): grava aqui (o store confere assinatura, cadeia e validade) e a envia a todos os destinos,
    /// os mesmos do tombstone (`revocation_targets`). **Só da MINHA identidade**: a prova de um contato aceito
    /// também é recusada (`UnauthorizedFreshness`), o que fecha o repasse por construção (decisão do dono, ADR
    /// 0048); o tombstone, ao contrário, aceita identidade aceita.
    ///
    /// **Só envia o que o store aceitou como a prova guardada.** Uma prova igual à guardada, ou de rank menor
    /// (autoridade mais velha, ou `issued_at` menor), volta [`FreshnessBroadcast::NotKept`] **sem gravar nem
    /// enviar**: o receptor usa a mesma regra de rank e, se já tem uma igual ou melhor, a descarta em silêncio
    /// depois de gastar uma das 4 provas da janela dele. Diferente do tombstone, não há "reenvio explícito"
    /// por aqui: a mesma prova só volta a sair pelo reenvio ao conectar.
    ///
    /// Cada destino que recebeu fica marcado em `freshness_sent`: reconectar dentro do intervalo não gasta
    /// mais uma das 4 vagas do receptor com a mesma prova. Limite: um destino que recebeu a prova anterior e
    /// ficou offline na emissão seguinte, e volta dentro do intervalo, só a recebe na conexão seguinte ao
    /// intervalo (ou na próxima emissão).
    pub fn broadcast_freshness(&mut self, proof: &Freshness) -> Result<FreshnessBroadcast, Error> {
        if proof.identity() != self.device.identity() {
            return Err(Error::UnauthorizedFreshness);
        }
        if matches!(
            self.device.store_freshness(proof, now_secs())?,
            kin_crypto::StoreOutcome::KeptBetter | kin_crypto::StoreOutcome::KeptEqual
        ) {
            return Ok(FreshnessBroadcast::NotKept);
        }
        // Só depois de o store aceitar: uma prova `NotKept` nunca vira a emitida que o reenvio manda.
        self.emitted_freshness = Some(proof.clone());
        let now = Instant::now();
        for target in self.revocation_targets(proof.identity(), None) {
            if self.send_freshness(target, proof) {
                self.freshness_sent.insert(target, now);
            }
        }
        Ok(FreshnessBroadcast::Stored)
    }

    /// Os tombstones gravados da **minha** identidade (os que o resumo da prova de frescor cobre): a CLI os
    /// lê para montar a prova, sem ver o store inteiro. Uma linha ilegível, uma assinatura inválida ou
    /// identidade/chaves trocadas é erro, nunca pulada.
    pub fn own_revocations(&self) -> Result<Vec<DeviceRevocation>, Error> {
        Ok(self.device.revocations(
            Some(std::slice::from_ref(self.device.identity())),
            usize::MAX,
        )?)
    }

    /// Reenvia ao `peer`, ao conectar, a prova que **este device emitiu** (`emitted_freshness`), se
    /// `accepts_identity` (a regra de destino do tombstone: irmão, ou contato que **eu** aceitei). Uma
    /// avaliação por conexão, mesmo sem prova, e no máximo um envio por `revocation_resend_gap` por peer: a
    /// cota do receptor (`FRESHNESS_PER_WINDOW`) não zera ao reconectar. Não reenvia prova recebida de outro
    /// device (sem repasse). Fora da outbox e sem ack: uma entrega perdida só se repete numa conexão depois do
    /// intervalo, ou na próxima emissão.
    fn announce_freshness(&mut self, peer: PeerId) {
        self.announce_freshness_at(peer, now_secs());
    }

    /// `announce_freshness` com o relógio `now` dado (o teste fixa o relógio). Prova com `now >= not_after`
    /// (vencida, a mesma regra de `FreshnessReport::of`) não é reenviada: o receptor a recusaria depois de
    /// gastar uma das 4 vagas dele. A avaliação da conexão conta mesmo assim.
    fn announce_freshness_at(&mut self, peer: PeerId, now_unix: u64) {
        if !self.connected.contains(&peer) {
            return;
        }
        let Some(who) = self.conversation_identity(&peer) else {
            return;
        };
        if !self.freshness_checked.insert(peer) {
            return;
        }
        let Some(proof) = self.emitted_freshness.clone() else {
            return;
        };
        if now_unix >= proof.not_after {
            return;
        }
        if !self.accepts_identity(&who, proof.identity()) {
            return;
        }
        let now = Instant::now();
        let gap = self.revocation_resend_gap;
        self.freshness_sent
            .retain(|_, last| now.duration_since(*last) < gap);
        if self.freshness_sent.contains_key(&peer) {
            return;
        }
        if self.send_freshness(peer, &proof) {
            self.freshness_sent.insert(peer, now);
        }
    }

    /// Cifra a prova para `peer` e a transmite (como `send_revocation`: fora da outbox, sem ack). Devolve se
    /// **enviou**: se a cifra falha, o `Chat` descarta (`Dropped`) e devolve `false`, e quem chama não pode
    /// marcar o destino em `freshness_sent` (a marca barraria o reenvio por `revocation_resend_gap`, P41 m).
    fn send_freshness(&mut self, peer: PeerId, proof: &Freshness) -> bool {
        let payload = Payload::Freshness(Box::new(proof.clone())).encode();
        let Some(conversation) = self.conversations.get_mut(&peer) else {
            // `revocation_targets` e `announce_freshness` só chegam aqui com peer que tem conversa.
            debug_assert!(false, "destino da prova de frescor sem conversa");
            return false;
        };
        match conversation.encrypt(&payload) {
            Ok(wire) => {
                self.transmit(peer, &Envelope::Mls(wire));
                true
            }
            Err(e) => {
                self.drop_message(peer, e.into());
                false
            }
        }
    }

    /// O device deste certificado tem tombstone gravado? **Pré-condição:** o certificado já foi verificado.
    /// A consulta que derruba o par é a 3d; isto só lê o store (CLI e testes).
    pub fn is_revoked(&self, certificate: &DeviceCertificate) -> Result<bool, Error> {
        Ok(self.device.is_revoked(certificate)?)
    }

    /// O que o store diz da prova de frescor de `identity`: `None` se nenhuma foi gravada; senão a validade
    /// e se o resumo dela bate com os tombstones **desta** identidade que este device tem. Só lê: o aviso
    /// ao usuário é da 4e. A prova vencida continua aqui (`expired`). Relógio que falhou (`now_secs() == 0`)
    /// é **erro**, não "não vencida" (auditoria da 4c, I2). Erro de leitura é erro, não "sem prova".
    ///
    /// **Identidade que não é confiável** (a minha própria é sempre confiável): devolve `None` mesmo com
    /// prova guardada (P41 d). Só o `untrust` deixa prova guardada de uma identidade assim: a recepção
    /// recusa a de quem nunca foi aceita. O `untrust` não apaga a prova nem os tombstones dela; só deixam de
    /// ser reportados, e confiar de novo os traz de volta. **Assimetria aceita:** o tombstone dessa
    /// identidade continua gravado e `is_revoked` segue dando `true` para o certificado dele (o `untrust` não
    /// o apaga), então "sem relatório" não quer dizer "sem revogações". Que a conversa com o device revogado
    /// continue sendo derrubada depois do `untrust` não é verificado por teste. A checagem de confiança vem
    /// **depois** do relógio: relógio quebrado é erro para qualquer identidade.
    pub fn freshness_of(&self, identity: &IdentityId) -> Result<Option<FreshnessReport>, Error> {
        self.freshness_at(identity, now_secs())
    }

    /// `freshness_of` com o relógio `now` dado (o teste fixa o relógio quebrado).
    fn freshness_at(
        &self,
        identity: &IdentityId,
        now: u64,
    ) -> Result<Option<FreshnessReport>, Error> {
        if now == 0 {
            return Err(CryptoError::from(kin_identity::Error::InvalidFreshness).into());
        }
        if !self.is_trusted(identity) {
            return Ok(None);
        }
        let Some(proof) = self.device.freshness(identity)? else {
            return Ok(None);
        };
        let local = self
            .device
            .revocations(Some(std::slice::from_ref(identity)), usize::MAX)?;
        Ok(Some(FreshnessReport::of(&proof, &local, now)))
    }

    /// A prova de frescor que guardo de `identity` venceu em `now`? Só a vencida (`now >= not_after`, a mesma conta
    /// de [`FreshnessReport`]): sem prova guardada (ausente), a minha identidade (os meus devices são família),
    /// quem não aceitei, o relógio em 0 (`0 >= not_after` é falso: vale por aritmética, sem checagem própria) e um
    /// erro ao ler ou verificar a **prova** (linha ilegível ou inválida inclusive, P31 bb) dão `false` (P30 4f).
    /// O erro da prova não barra (fail-open): o aviso da 4e já diz "não consegui ler a prova de frescor ou os
    /// tombstones"; na prática uma linha adulterada equivale a linha ausente (limite de deleção/rollback do
    /// P13/ADR 0023 S4). Lê só a prova, não os tombstones
    /// (auditoria: o resumo dos tombstones, que o relatório calcula, fazia uma linha ilegível deles desligar a
    /// barra, e custava duas consultas por mensagem). **Consequência:** com a prova vencida e legível, um
    /// tombstone ilegível NÃO desliga a barra, mas `freshness_of` (que a CLI usa) devolve `Err`: nesse caso a
    /// barra está ativa sem o aviso de vencida, e o aviso de leitura falha de um contato diz isso de forma
    /// condicional (limite escrito no ADR 0048).
    fn identity_proof_expired(&self, identity: &IdentityId, now: u64) -> bool {
        identity != self.device.identity()
            && self.is_trusted(identity)
            && matches!(self.device.freshness(identity), Ok(Some(proof)) if now >= proof.not_after)
    }

    /// O outro lado da conversa com `peer` é uma identidade com a prova guardada vencida? Só quando a conversa
    /// tem exatamente uma identidade do outro lado (a regra de [`Chat::sole_identity`]).
    fn peer_blocked_by_freshness(&self, peer: &PeerId) -> bool {
        self.sole_identity(peer)
            .is_some_and(|identity| self.identity_proof_expired(&identity, now_secs()))
    }

    /// Diz à pessoa que descartei uma mensagem de `identity` (P30 4f): uma vez por conexão e por peer, com teto.
    fn note_freshness_blocked(&mut self, peer: PeerId, identity: &IdentityId) {
        if !self.freshness_blocked_notified.contains(&peer)
            && self.freshness_blocked_notified.len() < MAX_FRESHNESS_BLOCKED_NOTIFIED
        {
            self.freshness_blocked_notified.insert(peer);
            self.queue.push_back(ChatEvent::MessageBlockedByFreshness {
                peer,
                identity: identity.clone(),
            });
        }
    }

    /// Uma prova nova de `identity` foi gravada: o que ficou parado na fila de cada device dela sai. O `flush`
    /// já trata o desconectado (deposita na caixa postal, se houver, e rediscaria).
    fn resume_sending_to(&mut self, identity: &IdentityId) {
        for peer in self.devices_of(identity) {
            self.flush(peer);
        }
    }

    /// Um device irmão diz que enviou `message` a `to`. Só vale se quem **assinou esta mensagem**
    /// (`sender`, o remetente autenticado pelo MLS) for da minha identidade. Não basta olhar a
    /// composição do grupo: num grupo que cresceu por commit, o "outro membro" pode ser meu irmão
    /// enquanto quem fala é um intruso. A reentrega é deduplicada pelo id.
    fn on_sent(
        &mut self,
        peer: PeerId,
        sender: &IdentityId,
        to: IdentityId,
        message: Message,
    ) -> Result<(), Error> {
        if sender != self.device.identity() {
            return Err(Error::UnauthorizedMirror);
        }
        // `send_to` nunca espelha para a minha própria identidade (o irmão já recebe a mensagem
        // comum): um espelho assim vem de um irmão defeituoso ou hostil.
        if to == *self.device.identity() {
            return Err(Error::Malformed);
        }
        if !self
            .outbox
            .mark_seen(&peer, &message.id, SeenKind::Mirror)?
        {
            return Ok(());
        }
        // Histórico (P10a): um irmão enviou a `to`; fica como enviada na conversa com `to`.
        self.record_history(&to, true, &message)?;
        self.queue
            .push_back(ChatEvent::SentElsewhere { peer, to, message });
        Ok(())
    }

    /// Pede o histórico ao irmão `peer` (P10a): só a irmão conectado, uma vez por conexão (zera ao
    /// desconectar). Começa do cursor salvo para ele (0 se nunca). O pedido sai pela conversa MLS que os
    /// dois já têm; chamado no mesmo ponto em que se anuncia a lista de devices, quando o outro lado já
    /// tem a conversa.
    fn request_history(&mut self, peer: PeerId) {
        if !self.connected.contains(&peer)
            || !self.is_sibling(&peer)
            || !self.history_requested.insert(peer)
        {
            return;
        }
        match self.outbox.history_cursor(&peer) {
            Ok(cursor) => {
                self.history_sessions.insert(peer, 0);
                self.send_history_request(peer, cursor);
            }
            Err(e) => {
                self.history_requested.remove(&peer);
                self.drop_message(peer, e);
            }
        }
    }

    /// Cifra e envia `HistoryRequest { cursor }` a `peer`; falha de cifra encerra a sessão.
    fn send_history_request(&mut self, peer: PeerId, cursor: u64) {
        let Some(conversation) = self.conversations.get_mut(&peer) else {
            self.history_sessions.remove(&peer);
            return;
        };
        match conversation.encrypt(&Payload::HistoryRequest { cursor }.encode()) {
            Ok(wire) => {
                let id = self.transmit(peer, &Envelope::Mls(wire));
                self.history_requests.insert(id, peer);
            }
            Err(e) => {
                self.history_sessions.remove(&peer);
                self.drop_message(peer, e.into());
            }
        }
    }

    /// A página que respondo a um pedido: todas as conversas, em ordem de `seq`, depois de `cursor`.
    fn serve_history(&self, cursor: u64) -> Result<Payload, Error> {
        let page = self
            .outbox
            .history_page(cursor, HISTORY_CHUNK_BUDGET, MAX_DECODED_HISTORY)?;
        Ok(Payload::HistoryChunk {
            items: page.items,
            next: page.next,
            done: page.done,
        })
    }

    /// Um irmão pede o meu histórico. Só vale se quem **assinou** o pedido (`sender`, autenticado pelo
    /// MLS) for da minha identidade, como no espelho: nunca pela composição do grupo.
    fn on_history_request(
        &mut self,
        peer: PeerId,
        sender: &IdentityId,
        cursor: u64,
    ) -> Result<(), Error> {
        if sender != self.device.identity() {
            return Err(Error::UnauthorizedHistory);
        }
        let page = self.serve_history(cursor)?;
        let conversation = self
            .conversations
            .get_mut(&peer)
            .ok_or(Error::NoConversation(peer))?;
        let wire = conversation.encrypt(&page.encode())?;
        self.transmit(peer, &Envelope::Mls(wire));
        Ok(())
    }

    /// Chegou uma página do histórico de um irmão. Recusada se não é de um device da minha identidade
    /// ou se eu não pedi. Uma página não final sem nenhum item, ou que passa do teto de linhas por
    /// sessão, encerra a sessão (um irmão comprometido não gira o laço sem fim nem enche o disco). As
    /// linhas entram por `record_history` (a primeira gravação vence, então repetir é inofensivo) e o
    /// cursor só é salvo **depois** delas, para uma queda no meio repetir em vez de perder linhas.
    fn on_history_chunk(
        &mut self,
        peer: PeerId,
        sender: &IdentityId,
        items: Vec<HistoryItem>,
        next: u64,
        done: bool,
    ) -> Result<(), Error> {
        if sender != self.device.identity() {
            return Err(Error::UnauthorizedHistory);
        }
        let Some(&received) = self.history_sessions.get(&peer) else {
            return Err(Error::UnauthorizedHistory);
        };
        if !done && items.is_empty() {
            self.history_sessions.remove(&peer);
            return Err(Error::HistoryLimit("página não final sem itens"));
        }
        if received.saturating_add(items.len()) > self.history_cap {
            self.history_sessions.remove(&peer);
            return Err(Error::HistoryLimit("teto de linhas por sessão"));
        }
        let count = items.len();
        let mut imported = 0;
        for item in &items {
            if self.record_history(&item.contact, item.outgoing, &item.message)? {
                imported += 1;
            }
        }
        self.outbox.set_history_cursor(&peer, next)?;
        self.queue.push_back(ChatEvent::HistorySynced {
            peer,
            imported,
            done,
        });
        if done {
            self.history_sessions.remove(&peer);
        } else {
            self.history_sessions.insert(peer, received + count);
            self.send_history_request(peer, next);
        }
        Ok(())
    }

    /// O contato anunciou onde recebe. Lista inválida é recusada inteira e a anterior fica.
    fn on_relay_list(&mut self, peer: PeerId, relays: &[String]) -> Result<(), Error> {
        let relays =
            validate_peer_relays(relays).map_err(|e| Error::InvalidRelayList(e.to_string()))?;
        self.outbox.set_peer_relays(&peer, &relays)?;
        self.queue.push_back(ChatEvent::PeerRelays {
            peer,
            relays: relays.clone(),
        });
        if let Some(mailbox) = self.mailbox.as_mut() {
            mailbox.learn_relays(peer, relays);
        }
        Ok(())
    }

    /// Guarda uma mensagem de época futura, sem repetir a mesma e dentro do teto [`FUTURE_LIMIT`].
    /// Estourar o teto significa que o commit que falta provavelmente não virá: o buffer é
    /// descartado, a aplicação é avisada com [`ChatEvent::Stale`] e a conversa é abandonada para o P16
    /// refazê-la (P9 c, ADR 0041; ver [`Chat::recover_from_stale`]).
    fn hold_future(&mut self, peer: PeerId, wire: &[u8]) {
        let held = self.future.entry(peer).or_default();
        if held.iter().any(|w| w == wire) {
            return;
        }
        if held.len() >= FUTURE_LIMIT {
            self.future.remove(&peer);
            let recovering = self.recover_from_stale(peer);
            self.queue.push_back(ChatEvent::Stale { peer, recovering });
            return;
        }
        held.push(wire.to_vec());
    }

    /// Esquece o estado por peer que dependia da conversa (época futura, anúncios, sessões de histórico).
    /// Usado quando a conversa é trocada (P16) ou abandonada (P9 c).
    fn forget_conversation_state(&mut self, peer: PeerId) {
        self.future.remove(&peer);
        self.announced.remove(&peer);
        self.devices_announced.remove(&peer);
        self.lists_acted.remove(&peer);
        self.last_sibling_announce.remove(&peer);
        self.revocations_checked.remove(&peer);
        self.revocations_cursor.remove(&peer);
        self.freshness_checked.remove(&peer);
        self.sibling_pending.remove(&peer);
        self.history_requested.remove(&peer);
        self.history_sessions.remove(&peer);
        self.history_requests.retain(|_, p| *p != peer);
    }

    /// P9 (c, ADR 0041): a conversa com `peer` divergiu (`Stale`) e este lado é o atrasado. Abandona a
    /// conversa e o grupo, **mantém a outbox**, marca o peer como em recuperação e fecha a conexão: ao
    /// reconectar, o `Hello` diz "não tenho conversa" e o P16 a refaz. A **identidade da conversa antiga** vai
    /// para `expected`, então o `invite`/`join` a exigem (sem isso o próprio par escolheria a identidade). Só
    /// com o peer **conectado** (a recuperação passa pelo `Hello` da conexão direta; pela caixa postal, que
    /// entrega fora de ordem, o `Stale` só avisa), com conversa 1:1 de identidade conhecida e não
    /// desconfiada, e que não seja um irmão (ADR 0040: irmão não se recupera). No máximo uma vez por peer a
    /// cada [`STALE_RECOVERY_WINDOW`]; fora disso o `Stale` só avisa, como antes. Devolve `true` se
    /// abandonou a conversa (vira `recovering` no [`ChatEvent::Stale`]).
    fn recover_from_stale(&mut self, peer: PeerId) -> bool {
        let now = now_secs();
        self.stale_recovered
            .retain(|_, at| now.saturating_sub(*at) < STALE_RECOVERY_WINDOW.as_secs());
        let Some(identity) = self.old_identity(&peer) else {
            return false;
        };
        if self.stale_recovered.contains_key(&peer)
            || self.from_mailbox
            || !self.connected.contains(&peer)
            || self.is_sibling(&peer)
            || self.household.contains_key(&peer)
            || self.is_distrusted(&identity)
        {
            return false;
        }
        let Some(conversation) = self.conversations.remove(&peer) else {
            return false;
        };
        self.conversation_identities.remove(&peer);
        self.stale_recovered.insert(peer, now);
        self.recovering.insert(peer, (identity.clone(), now));
        self.expected.insert(peer, identity);
        self.forget_conversation_state(peer);
        // Se o apagamento falhar, o label fica e a reabertura recarrega o grupo (como na revogação); o
        // peer já está em recuperação e o P16 troca a conversa de qualquer jeito.
        let deleted = conversation
            .delete()
            .and_then(|()| self.device.forget_conversation(&peer.to_string()));
        if let Err(e) = deleted {
            self.drop_message(peer, e.into());
        }
        self.node.disconnect(peer);
        true
    }

    /// Solta a vaga de `expected` de um dial que morreu. Em recuperação (P9 c) a identidade fixada **fica**: é
    /// ela que o handshake seguinte exige (reauditoria do #281, achado 1).
    fn release_expected(&mut self, peer: &PeerId) {
        if !self.recovering.contains_key(peer) {
            self.expected.remove(peer);
        }
    }

    /// Vence as marcas de recuperação mais velhas que [`RECOVERING_TTL`]: o peer deixa de ser esperado.
    fn expire_recovering(&mut self) {
        let now = now_secs();
        let expired: Vec<PeerId> = self
            .recovering
            .iter()
            .filter(|(_, (_, since))| now.saturating_sub(*since) >= RECOVERING_TTL.as_secs())
            .map(|(peer, _)| *peer)
            .collect();
        for peer in expired {
            self.recovering.remove(&peer);
            if !self.conversations.contains_key(&peer) {
                self.expected.remove(&peer);
            }
        }
    }

    /// Reprocessa, na ordem de chegada, o que estava esperando um commit. O que ainda for de época
    /// futura volta para o buffer.
    fn replay_future(&mut self, peer: PeerId) {
        for wire in self.future.remove(&peer).unwrap_or_default() {
            if let Err(e) = self.on_mls(peer, &wire) {
                self.drop_message(peer, e);
            }
        }
    }

    /// Já conheço `peer`: tenho conversa, ele é device de uma identidade confiável, eu o disquei ou o
    /// esperava por convite. É a mesma lista que dispensa o token em [`Chat::admits`], sem a parte do
    /// certificado do `Hello` (que é dele para mim).
    fn knows(&self, peer: &PeerId) -> bool {
        self.conversations.contains_key(peer)
            || self.expected.contains_key(peer)
            || self.household.contains_key(peer)
            || self.contact_devices.contains_key(peer)
            || self.dialed.contains(peer)
    }

    fn send_hello(&mut self, peer: PeerId) {
        let token = self.hello_tokens.get(&peer).copied();
        // Identidade e chave Nostr só a quem já conheço: estranho recebe o `Hello` sem certificado
        // (auditoria, médio 2; decisão do dono).
        let certificate = self
            .knows(&peer)
            .then(|| self.device.certificate().to_bytes());
        // "Tenho conversa com você" (P16): é por este bit que quem tem a conversa percebe que eu a perdi.
        let presence = Presence {
            has_conversation: self.conversations.contains_key(&peer),
            state_id: self.device.state_id().ok(),
        };
        self.transmit(peer, &Envelope::Hello(token, certificate, Some(presence)));
    }

    /// Uma mensagem de handshake falhou (P25): com dois discos simultâneos uma das conexões cai levando
    /// o envio, e o peer segue conectado pela outra, então nada mais dispara o handshake. Reenvia os
    /// mesmos bytes enquanto o peer estiver conectado, no máximo [`MAX_HANDSHAKE_RETRIES`] vezes por
    /// tipo e por conexão (o teto impede laço). `Hello` e `KeyPackage` só enquanto não há conversa:
    /// com ela, o `Hello` é ignorado (`on_hello`) e o `KeyPackage` não serve mais. O `Welcome` é
    /// mandado por quem já tem a conversa (`ready`), então ali a conversa não impede o reenvio; o
    /// outro lado ignora a duplicata (`on_welcome`). Reenviar os mesmos bytes não gasta outro
    /// `KeyPackage` nem muda a época.
    fn resend_handshake(&mut self, peer: PeerId, envelope: Envelope) {
        // `Hello` e `KeyPackage` só voltam enquanto não há conversa; o `Welcome` só se ela existe (derrubado o
        // par, o grupo some e o convite não vale mais).
        let is_welcome = matches!(envelope, Envelope::Welcome(_));
        if !self.connected.contains(&peer) || is_welcome != self.conversations.contains_key(&peer) {
            return;
        }
        // P31 (au5 b): o `KeyPackage` não volta a quem passou a ser recusado depois dele; P31 (au5 a): também
        // não volta ao peer sem certificado reconhecido como revogado. Sem saber, não reenvia e avisa.
        if matches!(envelope, Envelope::KeyPackage(_)) {
            let refused = match self.presented_refused(&peer) {
                Ok(true) => Ok(true),
                Ok(false) => self.refused_without_certificate(&peer),
                Err(e) => Err(e),
            };
            match refused {
                Ok(false) => {}
                Ok(true) => return,
                Err(e) => {
                    self.drop_message(peer, e);
                    return;
                }
            }
        }
        let retries = self
            .handshake_retries
            .entry((peer, std::mem::discriminant(&envelope)))
            .or_insert(0);
        if *retries >= MAX_HANDSHAKE_RETRIES {
            return;
        }
        *retries += 1;
        self.transmit(peer, &envelope);
    }

    fn transmit(&mut self, peer: PeerId, envelope: &Envelope) -> SendId {
        let id = self.node.send(peer, envelope.encode());
        #[cfg(test)]
        self.transmitted.push((peer, envelope.encode()));
        self.pending.insert(
            id,
            PendingSend {
                peer,
                message: None,
            },
        );
        if matches!(
            envelope,
            Envelope::Hello(..) | Envelope::KeyPackage(_) | Envelope::Welcome(_)
        ) {
            self.handshake.insert(id, envelope.clone());
        }
        id
    }

    fn drop_message(&mut self, peer: PeerId, error: Error) {
        self.queue.push_back(ChatEvent::Dropped {
            peer,
            reason: error.to_string(),
        });
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Os 4 primeiros bytes do token em hexadecimal: o que a CLI lista e o que `revoke_invite` aceita. Não
/// revela o token (sobram 96 bits).
fn invite_id(token: &[u8; 16]) -> String {
    token[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use kin_identity::{
        AuthorityIdentity, AuthorityKey, DeviceCertificate, DeviceRevocation, StandaloneIdentity,
    };

    use super::*;
    use crate::outbox::SEEN_LIMIT;
    use crate::{MemoryMailbox, MemoryRelay};

    fn chat(identity: &StandaloneIdentity, device: &DeviceKey) -> Chat {
        Chat::new(
            identity,
            device,
            NodeConfig {
                mdns: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    /// Bia (um `Chat`) já conversa com Ana, que aqui é só a `Conversation` crua para fabricar
    /// commits e mensagens à vontade.
    fn bia_and_raw_ana() -> (Chat, Conversation, PeerId) {
        let (id_a, id_b) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = (DeviceKey::generate(), DeviceKey::generate());
        let ana_device =
            CryptoDevice::new(&id_a, &dev_a.public_key(), &dev_a.nostr_public_key(), 1).unwrap();
        let mut bia = chat(&id_b, &dev_b);
        let mut ana = Conversation::create(&ana_device).unwrap();
        let invite = ana
            .invite(&bia.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let conversation =
            Conversation::join(&bia.device, &invite.welcome, &Expected::default()).unwrap();
        bia.conversations.insert(dev_a.peer_id(), conversation);
        (bia, ana, dev_a.peer_id())
    }

    fn wire(ana: &mut Conversation, text: &str) -> Vec<u8> {
        ana.encrypt(&Message::new(text.into(), None).encode())
            .unwrap()
    }

    /// Conecta `peer` como o `PeerConnected` real e, se a fila ficou segura à espera do `Hello` (P16), simula
    /// a chegada dele: os testes de envio descrevem uma reconexão normal, em que o `Hello` chega.
    fn connect_peer(chat: &mut Chat, peer: PeerId) {
        chat.handle(NodeEvent::PeerConnected(peer));
        if chat.hello_pending.remove(&peer) {
            chat.flush(peer);
        }
    }

    fn events(chat: &mut Chat) -> Vec<ChatEvent> {
        chat.queue.drain(..).collect()
    }

    fn received_texts(events: &[ChatEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                ChatEvent::Received { message, .. } => Some(message.text.as_str()),
                _ => None,
            })
            .collect()
    }

    /// P9: mensagem que chega antes do commit que a precede é guardada, não perdida.
    #[tokio::test]
    async fn message_from_a_future_epoch_is_held_until_its_commit_arrives() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let commit = ana.rotate_keys().unwrap();
        let (m1, m2) = (wire(&mut ana, "um"), wire(&mut ana, "dois"));

        bia.on_mls(ana_peer, &m2).unwrap();
        bia.on_mls(ana_peer, &m1).unwrap();
        assert!(
            events(&mut bia).is_empty(),
            "nada some nem aparece antes do commit"
        );

        bia.on_mls(ana_peer, &commit).unwrap();
        let after = events(&mut bia);
        assert_eq!(
            received_texts(&after),
            ["dois", "um"],
            "na ordem de chegada"
        );
        assert!(!after.iter().any(|e| matches!(e, ChatEvent::Dropped { .. })));
    }

    /// P9 + at-least-once: a mesma mensagem futura reentregue muitas vezes aparece uma vez só e não
    /// gasta vagas do teto (senão reentregas legítimas disparariam `Stale`).
    #[tokio::test]
    async fn a_future_message_delivered_repeatedly_is_shown_once_and_takes_one_slot() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let commit = ana.rotate_keys().unwrap();
        let early = wire(&mut ana, "uma vez");

        for _ in 0..FUTURE_LIMIT + 5 {
            bia.on_mls(ana_peer, &early).unwrap();
        }
        assert!(events(&mut bia).is_empty(), "repetição não vira Stale");

        bia.on_mls(ana_peer, &commit).unwrap();
        assert_eq!(received_texts(&events(&mut bia)), ["uma vez"]);
    }

    /// P9: o buffer tem teto; ao estourar, avisa `Stale` e esquece o que guardou.
    #[tokio::test]
    async fn the_future_buffer_is_bounded_and_reports_stale() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let commit = ana.rotate_keys().unwrap();

        for i in 0..FUTURE_LIMIT {
            bia.on_mls(ana_peer, &wire(&mut ana, &i.to_string()))
                .unwrap();
        }
        assert!(events(&mut bia).is_empty());

        bia.on_mls(ana_peer, &wire(&mut ana, "a gota d'água"))
            .unwrap();
        assert_eq!(
            events(&mut bia),
            [ChatEvent::Stale {
                peer: ana_peer,
                recovering: false
            }],
            "sem conexão o Stale só avisa"
        );

        // P9 (c): sem conexão direta o `Stale` só avisa, então o commit atrasado ainda é aplicado (o que o
        // buffer descartado tinha se perdeu, a conversa não).
        bia.on_mls(ana_peer, &commit).unwrap();
        assert!(received_texts(&events(&mut bia)).is_empty());
    }

    /// P9 (d), medição de 2026-11-22 (ADR 0041): um relay Nostr devolve o backlog por `created_at`
    /// decrescente, e o NIP-59 sorteia esse campo (até 2 dias no passado), então a ordem de chegada não tem
    /// relação com a de envio. A ordem aqui vem do `created_at` de gift wraps **reais** (`nostr::wrap`); o relay
    /// em si não entra (é o modelo do NIP-01, não um relay medido, ver P33). Para cada K (mensagens enviadas
    /// depois de um commit) entrega o commit e as K nessa ordem, com o peer desconectado (o `Stale` só avisa).
    ///
    /// Medido (30 execuções por K): K = 8 chega inteiro; K = 32 nunca dá `Stale`, mas perde em média 19 das 32,
    /// em silêncio, porque a tolerância de fora de ordem do MLS é 10 gerações e `on_mls` ignora `TooOld`; K >=
    /// 48 também dá `Stale` falso (teto de 32). O que a outbox reenvia depois (bytes novos, mesmo `MessageId`)
    /// chega sempre, sem repetição.
    ///
    /// **Ressalva (P37)**: K > 8 **não é alcançável** por um remetente `Chat`: `MAILBOX_WINDOW` limita a 8 os
    /// depósitos sem ack, de propósito abaixo das 10 gerações. Este teste caracteriza o limite do `Chat` diante
    /// de uma entrega que não respeite isso (outro cliente, irmão, remetente hostil), não o uso normal; ver
    /// `redeposited_copies_in_random_order_never_lose_a_message` para o cenário alcançável.
    #[tokio::test]
    async fn out_of_order_mailbox_backlog_loses_messages_silently_but_the_resend_recovers_them() {
        const RUNS: usize = 12;
        let sender = DeviceKey::generate();
        let recipient = DeviceKey::generate().nostr_public_key();
        let mut table = String::from("K  runs  stale  mean_held  max_held  mean_lost_first_pass\n");
        for k in [8, FUTURE_LIMIT, 64] {
            let (mut stale, mut held_sum, mut held_max, mut lost_sum) = (0, 0, 0, 0);
            for _ in 0..RUNS {
                let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
                let mut blobs = vec![Envelope::Mls(ana.rotate_keys().unwrap()).encode()];
                let messages: Vec<Message> =
                    (0..k).map(|i| Message::new(i.to_string(), None)).collect();
                for m in &messages {
                    blobs.push(Envelope::Mls(ana.encrypt(&m.encode()).unwrap()).encode());
                }
                let mut seen_ids: Vec<MessageId> = Vec::new();
                // Posição de cada blob na entrega: `created_at` do wrap, do mais novo para o mais velho.
                let mut order: Vec<(u64, usize)> = (0..blobs.len())
                    .map(|i| {
                        let event = crate::nostr::wrap(&sender, &recipient, &[0]).unwrap();
                        (event.created_at.as_secs(), i)
                    })
                    .collect();
                order.sort_by_key(|&(created_at, _)| std::cmp::Reverse(created_at));

                let (mut max, mut texts, mut warned) = (0, 0, false);
                for (_, i) in order {
                    bia.handle_mailbox(MailboxEvent::Retrieved {
                        from: ana_peer,
                        blob: blobs[i].clone(),
                    });
                    max = max.max(bia.future.get(&ana_peer).map_or(0, Vec::len));
                    let evs = events(&mut bia);
                    warned |= evs.iter().any(|e| matches!(e, ChatEvent::Stale { .. }));
                    texts += received_texts(&evs).len();
                    for e in &evs {
                        if let ChatEvent::Received { message, .. } = e {
                            seen_ids.push(message.id);
                        }
                    }
                    assert!(
                        !evs.iter().any(|e| matches!(e, ChatEvent::Dropped { .. })),
                        "a perda é silenciosa: nenhum Dropped"
                    );
                }
                let lost = k - texts;
                // Recuperação: a outbox do remetente reenvia, em ordem, o que não chegou (bytes novos,
                // mesmo `MessageId`); o destinatário deduplica pelo `MessageId`.
                let mut shown = texts;
                for m in &messages {
                    if seen_ids.contains(&m.id) {
                        continue;
                    }
                    let blob = Envelope::Mls(ana.encrypt(&m.encode()).unwrap()).encode();
                    bia.handle_mailbox(MailboxEvent::Retrieved {
                        from: ana_peer,
                        blob,
                    });
                    let evs = events(&mut bia);
                    shown += received_texts(&evs).len();
                    for e in &evs {
                        if let ChatEvent::Received { message, .. } = e {
                            seen_ids.push(message.id);
                        }
                    }
                }
                assert_eq!(seen_ids.len(), k, "K = {k}: o reenvio recupera tudo");
                assert_eq!(shown, k, "K = {k}: nenhuma mensagem aparece duas vezes");
                if k <= FUTURE_LIMIT {
                    assert!(!warned, "K = {k} cabe no teto e não pode dar Stale");
                }
                if k <= 8 {
                    assert_eq!(lost, 0, "K = {k} cabe nas 10 gerações de tolerância");
                }
                stale += usize::from(warned);
                held_sum += max;
                held_max = held_max.max(max);
                lost_sum += lost;
            }
            if k == FUTURE_LIMIT {
                assert!(
                    lost_sum > 0,
                    "fixa o limite de 10 gerações do MLS com K > 8 (inalcançável pelo `Chat`, P37)"
                );
            }
            table += &format!(
                "{k}  {RUNS}  {stale}  {:.1}  {held_max}  {:.1}\n",
                held_sum as f64 / RUNS as f64,
                lost_sum as f64 / RUNS as f64
            );
        }
        eprintln!("{table}");
    }

    /// P37, medição do cenário **alcançável** (a janela de depósito é `MAILBOX_WINDOW` = 8, então K > 8 não
    /// ocorre): 8 mensagens depositadas e re-depositadas pela varredura por idade, cada rodada recifrando as
    /// mesmas 8 com gerações novas, enquanto as cópias antigas ainda estão no relay (retenção de 7 dias,
    /// varredura a cada ~1,75 dia: até ~5 cópias de cada). O relay as serve em ordem aleatória. Uma mensagem se
    /// perde de verdade só se **todas** as cópias caem em `TooOld`.
    ///
    /// Medido no CI (200 execuções por caso, 1, 2, 3, 5 e 8 cópias = até 64 eventos): **0 mensagens perdidas**.
    /// Cada mensagem tem várias cópias e basta uma decifrar. O teste fixa isso (P37, ADR 0041).
    #[tokio::test]
    async fn redeposited_copies_in_random_order_never_lose_a_message() {
        const RUNS: usize = 30;
        let mut table =
            String::from("copias  eventos  runs  runs_com_perda  perdidas_media  perdidas_max\n");
        for copies in [2usize, 5, 8] {
            let (mut runs_lost, mut lost_sum, mut lost_max) = (0, 0, 0);
            for _ in 0..RUNS {
                let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
                let messages: Vec<Message> = (0..MAILBOX_WINDOW)
                    .map(|i| Message::new(i.to_string(), None))
                    .collect();
                let mut blobs = Vec::new();
                for _ in 0..copies {
                    for m in &messages {
                        blobs.push(Envelope::Mls(ana.encrypt(&m.encode()).unwrap()).encode());
                    }
                }
                rand::seq::SliceRandom::shuffle(blobs.as_mut_slice(), &mut rand::rng());
                let mut seen: Vec<MessageId> = Vec::new();
                for blob in blobs {
                    bia.handle_mailbox(MailboxEvent::Retrieved {
                        from: ana_peer,
                        blob,
                    });
                    for e in events(&mut bia) {
                        if let ChatEvent::Received { message, .. } = e {
                            seen.push(message.id);
                        }
                    }
                }
                let lost = messages.iter().filter(|m| !seen.contains(&m.id)).count();
                assert_eq!(lost, 0, "{copies} cópias: nenhuma mensagem pode se perder");
                runs_lost += usize::from(lost > 0);
                lost_sum += lost;
                lost_max = lost_max.max(lost);
            }
            table += &format!(
                "{copies}  {}  {RUNS}  {runs_lost}  {:.2}  {lost_max}\n",
                copies * MAILBOX_WINDOW,
                lost_sum as f64 / RUNS as f64
            );
        }
        eprintln!("{table}");
    }

    /// O `KeyPackage` do device `dev` com a identidade `identity` (o mesmo Peer ID, outra identidade).
    fn key_package_for(dev: &DeviceKey, identity: &StandaloneIdentity) -> Vec<u8> {
        CryptoDevice::new(identity, &dev.public_key(), &dev.nostr_public_key(), 1)
            .unwrap()
            .key_package()
            .unwrap()
    }

    /// P31 (furo da fila): Ana (o device de menor Peer ID, que convida) conversou com `b` na identidade `x` e
    /// deixou uma mensagem na fila. Depois a conversa sumiu como no `recover_from_stale` (conversa, estado e
    /// grupo apagados; a fila fica) e o pino `expected`/`recovering` já venceu: nada segura a identidade.
    struct QueueLeftBehind {
        ana: Chat,
        b: PeerId,
        dev_b: DeviceKey,
        x: StandaloneIdentity,
        z: StandaloneIdentity,
        id: MessageId,
    }

    fn ana_with_a_queue_for_x_and_no_conversation() -> QueueLeftBehind {
        let (id_a, x, z) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package_for(&dev_b, &x)).unwrap();
        assert_eq!(
            ana.old_identity(&b),
            Some(x.id()),
            "premissa: a conversa é com X"
        );
        let id = ana.send(b, "para o X", None).unwrap();
        assert_eq!(ana.queued(&b), 1, "premissa: a mensagem está na fila");
        let conversation = ana.conversations.remove(&b).unwrap();
        ana.forget_conversation_state(b);
        conversation.delete().unwrap();
        ana.recovering.remove(&b);
        ana.expected.remove(&b);
        events(&mut ana);
        assert!(
            !ana.conversations.contains_key(&b),
            "premissa: sem conversa"
        );
        QueueLeftBehind {
            ana,
            b,
            dev_b,
            x,
            z,
            id,
        }
    }

    fn send_failed_for(seen: &[ChatEvent], peer: PeerId, id: MessageId) -> Vec<String> {
        seen.iter()
            .filter_map(|event| match event {
                ChatEvent::SendFailed {
                    peer: p,
                    message: Some(m),
                    reason,
                } if *p == peer && *m == id => Some(reason.clone()),
                _ => None,
            })
            .collect()
    }

    /// P31 (furo da fila): a mensagem escrita para X não sai pela conversa que o mesmo Peer ID tiver depois com
    /// Z. Ela é descartada da fila e a aplicação recebe `SendFailed` com o texto fixo. O envio direto é o
    /// caminho aqui; o depósito tem teste próprio.
    #[tokio::test]
    async fn a_message_queued_for_x_is_not_sent_through_a_new_conversation_with_z() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.z))
            .unwrap();
        assert_eq!(
            s.ana.old_identity(&s.b),
            Some(s.z.id()),
            "premissa: agora é Z"
        );
        assert_eq!(s.ana.queued(&s.b), 1, "premissa: a fila ainda tem a de X");
        events(&mut s.ana);

        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert!(
            !s.ana.is_in_flight(&s.b, &s.id),
            "a mensagem de X foi cifrada para Z"
        );
        assert_eq!(s.ana.queued(&s.b), 0, "descartada da fila");
        assert_eq!(
            send_failed_for(&seen, s.b, s.id),
            vec![QUEUE_DESTINATION_CHANGED.to_string()],
            "{seen:?}"
        );
    }

    /// Controle: a conversa nova é com a MESMA identidade X (o P16, ou a identidade que voltou): sai normal.
    #[tokio::test]
    async fn a_message_queued_for_x_is_sent_through_a_new_conversation_with_x() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.x))
            .unwrap();
        assert_eq!(
            s.ana.old_identity(&s.b),
            Some(s.x.id()),
            "premissa: de novo X"
        );
        events(&mut s.ana);

        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert!(s.ana.is_in_flight(&s.b, &s.id), "{seen:?}");
        assert!(send_failed_for(&seen, s.b, s.id).is_empty(), "{seen:?}");
    }

    /// Limite escrito: a linha sem destino (anterior ao esquema 11, ou escrita sem conversa de uma só identidade)
    /// segue como antes, sem conferência.
    #[tokio::test]
    async fn a_queued_message_without_a_destination_is_sent_as_before() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        s.ana.outbox.remove(&s.b, &s.id).unwrap();
        let old = Message::new("antiga".into(), None);
        s.ana.outbox.enqueue(&s.b, &old).unwrap();
        assert_eq!(s.ana.outbox.destination(&s.b, &old.id).unwrap(), None);
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.z))
            .unwrap();
        events(&mut s.ana);

        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert!(s.ana.is_in_flight(&s.b, &old.id), "{seen:?}");
        assert!(send_failed_for(&seen, s.b, old.id).is_empty(), "{seen:?}");
    }

    /// Sem conversa a fila fica intacta: `sole_identity` é `None` e isso NÃO é divergência (o P9 c mantém a fila
    /// de propósito, e o P16 a entrega pela conversa refeita). Verde de primeira: guarda contra a conferência
    /// que apaga a fila quando não há conversa.
    #[tokio::test]
    async fn a_queue_without_a_conversation_is_left_alone() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();

        connect_peer(&mut s.ana, s.b);
        s.ana.handle(NodeEvent::PeerDisconnected(s.b));
        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert_eq!(s.ana.queued(&s.b), 1, "a fila não é tocada");
        assert!(send_failed_for(&seen, s.b, s.id).is_empty(), "{seen:?}");
        assert!(!s.ana.is_in_flight(&s.b, &s.id));
    }

    /// Um destino gravado que não decodifica nunca será conferível: a entrada é apagada e avisada com `Dropped`,
    /// como o espelho corrompido, em vez de travar a fila do peer.
    #[tokio::test]
    async fn a_queued_message_with_an_unreadable_destination_is_dropped() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        // Só esta linha está na fila (a premissa do cenário): o destino nela não decodifica.
        s.ana
            .outbox
            .run_sql("UPDATE kin_outbox SET dest_identity = X'00FF'");
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.x))
            .unwrap();
        events(&mut s.ana);

        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert_eq!(s.ana.queued(&s.b), 0, "{seen:?}");
        assert!(!s.ana.is_in_flight(&s.b, &s.id));
        assert!(
            seen.iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == s.b)),
            "{seen:?}"
        );
    }

    /// O caminho do depósito na caixa postal confere igual ao do envio direto: com o peer desconectado e uma
    /// caixa postal, a mensagem de X não é depositada para Z.
    #[tokio::test]
    async fn a_message_queued_for_x_is_not_deposited_for_a_new_conversation_with_z() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        let relay = MemoryRelay::default();
        let own = s.ana.peer_id();
        s.ana.set_mailbox(MemoryMailbox::new(&relay, own));
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.z))
            .unwrap();

        // O `ready` da conversa nova já faz o `flush` (peer desconectado: deposita), então os eventos são os dele.
        let seen = events(&mut s.ana);
        assert_eq!(s.ana.queued(&s.b), 0, "{seen:?}");
        assert!(
            !s.ana
                .depositing
                .values()
                .any(|(p, m)| *p == s.b && *m == s.id),
            "a mensagem de X foi cifrada para Z e pedida à caixa postal"
        );
        assert_eq!(
            send_failed_for(&seen, s.b, s.id),
            vec![QUEUE_DESTINATION_CHANGED.to_string()],
            "{seen:?}"
        );
    }

    /// P43: Bia com um espelho `id` na fila do irmão (`sibling`). Estado montado manualmente (defesa
    /// em profundidade): `recover_from_stale` recusa irmão (`is_sibling`); na produção o espelho sem
    /// conversa vem de reabertura com a conversa que não carrega (`load` devolve `None` ou `peer_ids()`
    /// diverge do peer, P31 ax) ou de os dois SQLite não serem atômicos. A conversa foi removida com a
    /// fila mantida, e `ana` só serve para `send_to` enfileirar o espelho.
    struct MirrorLeftBehind {
        bia: Chat,
        bia_key: StandaloneIdentity,
        z: StandaloneIdentity,
        sibling: PeerId,
        sibling_dev: DeviceKey,
        id: MessageId,
    }

    fn mirror_left_behind() -> MirrorLeftBehind {
        let (bia_key, z, ana_key) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_bia, dev_sib) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let mut bia = chat(&bia_key, &dev_bia);
        let sibling = dev_sib.peer_id();
        bia.on_key_package(sibling, &key_package_for(&dev_sib, &bia_key))
            .unwrap();
        assert_eq!(
            bia.old_identity(&sibling),
            Some(bia_key.id()),
            "premissa: a conversa é com o meu outro device"
        );
        let _ana = add_device_of(&mut bia, &ana_key);
        let id = bia.send_to(&ana_key.id(), "oi, ana", None).unwrap();
        assert_eq!(
            bia.outbox.entry_kind(&sibling, &id).unwrap(),
            EntryKind::Mirror(ana_key.id()),
            "premissa: o espelho está na fila do irmão"
        );
        let conversation = bia.conversations.remove(&sibling).unwrap();
        bia.forget_conversation_state(sibling);
        conversation.delete().unwrap();
        bia.recovering.remove(&sibling);
        bia.expected.remove(&sibling);
        events(&mut bia);
        assert_eq!(
            bia.queued(&sibling),
            1,
            "premissa: sem conversa, a fila fica"
        );
        MirrorLeftBehind {
            bia,
            bia_key,
            z,
            sibling,
            sibling_dev: dev_sib,
            id,
        }
    }

    /// P43: o espelho escrito para o meu irmão não sai pela conversa que o Peer ID dele tiver depois
    /// com outra identidade Z (chave de rede reusada). Descartado da fila em silêncio (espelho não é
    /// mensagem do usuário), sem `SendFailed` nem `Dropped`.
    #[tokio::test]
    async fn a_mirror_queued_for_a_sibling_is_not_sent_to_another_identity() {
        let mut s = mirror_left_behind();
        let package = key_package_for(&s.sibling_dev, &s.z);
        s.bia.on_key_package(s.sibling, &package).unwrap();
        assert_eq!(
            s.bia.old_identity(&s.sibling),
            Some(s.z.id()),
            "premissa: agora é Z"
        );
        events(&mut s.bia);

        connect_peer(&mut s.bia, s.sibling);

        let seen = events(&mut s.bia);
        assert!(
            !s.bia.is_in_flight(&s.sibling, &s.id),
            "o espelho foi cifrado para Z"
        );
        assert_eq!(s.bia.queued(&s.sibling), 0, "descartado da fila");
        assert!(
            !seen.iter().any(|e| matches!(
                e,
                ChatEvent::SendFailed { peer, message: Some(m), .. }
                    if *peer == s.sibling && *m == s.id
            )),
            "{seen:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == s.sibling)),
            "descarte silencioso não emite Dropped: {seen:?}"
        );
    }

    /// P43 no depósito: com caixa postal e o irmão offline, o espelho não é depositado para a
    /// conversa nova com Z.
    #[tokio::test]
    async fn a_mirror_queued_for_a_sibling_is_not_deposited_to_another_identity() {
        let mut s = mirror_left_behind();
        let package = key_package_for(&s.sibling_dev, &s.z);
        s.bia.on_key_package(s.sibling, &package).unwrap();
        assert_eq!(
            s.bia.old_identity(&s.sibling),
            Some(s.z.id()),
            "premissa: agora é Z"
        );
        let relay = MemoryRelay::default();
        let own = s.bia.peer_id();
        events(&mut s.bia);

        s.bia.set_mailbox(MemoryMailbox::new(&relay, own));

        let targets: Vec<PeerId> = relay.deposits().iter().map(|d| d.to).collect();
        assert!(
            !targets.contains(&s.sibling),
            "o espelho foi depositado para a conversa com Z: {targets:?}"
        );
        assert_eq!(s.bia.queued(&s.sibling), 0, "descartado da fila");
        let seen = events(&mut s.bia);
        assert!(
            send_failed_for(&seen, s.sibling, s.id).is_empty(),
            "{seen:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == s.sibling)),
            "descarte silencioso não emite Dropped: {seen:?}"
        );
    }

    /// P43, defesa em profundidade: um grupo com a minha identidade e Z entre os outros membros não
    /// recebe o espelho (a comparação é a igualdade exata com `[minha identidade]`, não "contém a
    /// minha").
    #[tokio::test]
    async fn a_mirror_queued_for_a_sibling_is_not_sent_to_a_group_with_my_identity() {
        let mut s = mirror_left_behind();
        let mut group = Conversation::create(&s.bia.device).unwrap();
        let own_other = DeviceKey::generate();
        let dev_z = DeviceKey::generate();
        group
            .invite(
                &key_package_for(&own_other, &s.bia_key),
                &Expected::default(),
            )
            .unwrap();
        group
            .invite(&key_package_for(&dev_z, &s.z), &Expected::default())
            .unwrap();
        let members = group.peers().unwrap();
        assert_eq!(members.len(), 2, "premissa: minha identidade e Z no grupo");
        assert!(members.contains(&s.bia_key.id()));
        assert!(members.contains(&s.z.id()));
        s.bia.conversations.insert(s.sibling, group);
        events(&mut s.bia);

        connect_peer(&mut s.bia, s.sibling);

        let seen = events(&mut s.bia);
        assert!(
            !s.bia.is_in_flight(&s.sibling, &s.id),
            "o espelho foi cifrado para o grupo"
        );
        assert_eq!(s.bia.queued(&s.sibling), 0, "descartado da fila");
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == s.sibling)),
            "descarte silencioso não emite Dropped: {seen:?}"
        );
    }

    /// Controle (P43): sem conversa para o irmão, o espelho fica na fila; a conferência só age com
    /// conversa presente (o P16 decide o resto; o Stale não abandona irmão).
    #[tokio::test]
    async fn a_mirror_queued_without_a_conversation_is_left_alone() {
        let mut s = mirror_left_behind();

        connect_peer(&mut s.bia, s.sibling);

        let seen = events(&mut s.bia);
        assert_eq!(
            s.bia.queued(&s.sibling),
            1,
            "a fila do espelho não é tocada"
        );
        assert!(!s.bia.is_in_flight(&s.sibling, &s.id));
        assert!(
            send_failed_for(&seen, s.sibling, s.id).is_empty(),
            "{seen:?}"
        );
    }

    /// Defesa em profundidade, não um caso alcançável hoje (`MAX_MEMBERS` é 2 e o chat convida uma vez por
    /// `create`): a conversa com o device passa a ter X **e** Z. A mensagem escrita só para X não sai (o texto
    /// em claro iria também para Z). A conferência é a igualdade de `peers()` com `[X]`; `[Z]` sozinho não exerce
    /// o ramo de dois membros, e `peers()` vem na ordem das folhas, então os dois pedidos de convite entram.
    async fn a_queue_for_x_meets_a_group_of(z_first: bool) {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        let dev_c = DeviceKey::generate();
        let mut group = Conversation::create(&s.ana.device).unwrap();
        let packages = [
            key_package_for(&s.dev_b, &s.x),
            key_package_for(&dev_c, &s.z),
        ];
        let order: [usize; 2] = if z_first { [1, 0] } else { [0, 1] };
        for i in order {
            group.invite(&packages[i], &Expected::default()).unwrap();
        }
        let members = group.peers().unwrap();
        assert_eq!(members.len(), 2, "premissa: dois outros lados");
        assert_eq!(
            members.first() == Some(&s.x.id()),
            !z_first,
            "premissa: a ordem das folhas é a dos convites"
        );
        s.ana.conversations.insert(s.b, group);
        events(&mut s.ana);

        connect_peer(&mut s.ana, s.b);

        let seen = events(&mut s.ana);
        assert!(!s.ana.is_in_flight(&s.b, &s.id), "{seen:?}");
        assert_eq!(s.ana.queued(&s.b), 0, "{seen:?}");
        assert_eq!(
            send_failed_for(&seen, s.b, s.id),
            vec![QUEUE_DESTINATION_CHANGED.to_string()],
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn a_message_queued_for_x_is_not_sent_through_a_conversation_with_x_then_z() {
        a_queue_for_x_meets_a_group_of(false).await;
    }

    #[tokio::test]
    async fn a_message_queued_for_x_is_not_sent_through_a_conversation_with_z_then_x() {
        a_queue_for_x_meets_a_group_of(true).await;
    }

    /// O descarte de uma entrada da fila não toca o envio em voo de OUTRO peer com o mesmo `MessageId` (o
    /// `send_to` põe o mesmo id na fila de cada device).
    #[tokio::test]
    async fn discarding_a_queued_message_keeps_the_pending_send_of_another_peer_with_the_same_id() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        let other_peer = PeerId::random();
        let other_send = s.ana.node.send(other_peer, Vec::new());
        s.ana.pending.insert(
            other_send,
            PendingSend {
                peer: other_peer,
                message: Some(s.id),
            },
        );
        s.ana
            .on_key_package(s.b, &key_package_for(&s.dev_b, &s.z))
            .unwrap();

        connect_peer(&mut s.ana, s.b);

        assert_eq!(s.ana.queued(&s.b), 0, "premissa: a entrada foi descartada");
        assert_eq!(
            s.ana.pending.get(&other_send),
            Some(&PendingSend {
                peer: other_peer,
                message: Some(s.id),
            }),
            "o envio em voo do outro peer foi apagado"
        );
    }

    /// O descarte limpa tudo o que referencia `(peer, id)`: voo, depósito pedido, ack tardio e reenvio do P36; e só
    /// isso (o mesmo id em outro peer fica, e outro id do mesmo peer também). Caracterização: o descarte pelo
    /// caminho comum nunca chega com a mensagem em voo (o envio a pula), então só a chamada direta exerce cada
    /// braço. **Limite: a fiação (`plaintext_of` chama `discard_queued`, e não só `outbox.remove`) não é provada
    /// por este teste**, porque nenhum caminho alcançável monta esse estado antes do descarte.
    #[tokio::test]
    async fn discarding_a_queued_message_clears_every_trace_of_it_for_that_peer_only() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        let other = PeerId::random();
        let keep = Message::new("outra do mesmo peer".into(), None).id;
        for peer in [s.b, other] {
            s.ana.in_flight.entry(peer).or_default().insert(s.id);
            s.ana
                .depositing
                .insert(DepositId(if peer == s.b { 1 } else { 2 }), (peer, s.id));
            s.ana.late_ack.insert((peer, s.id));
            s.ana.replayed.insert((peer, s.id));
        }
        s.ana.in_flight.entry(s.b).or_default().insert(keep);
        s.ana.depositing.insert(DepositId(3), (s.b, keep));
        s.ana.late_ack.insert((s.b, keep));
        s.ana.replayed.insert((s.b, keep));

        s.ana.discard_queued(&s.b, &s.id).unwrap();

        assert!(
            s.ana.is_in_flight(&s.b, &keep),
            "outro id do mesmo peer: voo"
        );
        assert!(
            s.ana
                .depositing
                .values()
                .any(|(p, m)| *p == s.b && *m == keep),
            "outro id do mesmo peer: depósito"
        );
        assert!(
            s.ana.late_ack.contains(&(s.b, keep)),
            "outro id do mesmo peer: ack tardio"
        );
        assert!(
            s.ana.replayed.contains(&(s.b, keep)),
            "outro id do mesmo peer: reenvio"
        );
        assert_eq!(s.ana.queued(&s.b), 0);
        assert!(!s.ana.is_in_flight(&s.b, &s.id), "voo");
        assert!(
            !s.ana
                .depositing
                .values()
                .any(|(p, m)| *p == s.b && *m == s.id),
            "depósito pedido"
        );
        assert!(!s.ana.late_ack.contains(&(s.b, s.id)), "ack tardio");
        assert!(!s.ana.replayed.contains(&(s.b, s.id)), "reenvio do P36");
        assert!(s.ana.is_in_flight(&other, &s.id), "voo do outro peer");
        assert!(
            s.ana.depositing.values().any(|(p, _)| *p == other),
            "depósito do outro peer"
        );
        assert!(s.ana.late_ack.contains(&(other, s.id)), "ack do outro peer");
        assert!(
            s.ana.replayed.contains(&(other, s.id)),
            "reenvio do outro peer"
        );
    }

    /// P36 (I2 do auditor): o reenvio da janela da conexão extra recoloca a mensagem na fila ANTES de a conversa
    /// nova estar pronta; a linha recolocada leva o destino que a original tinha, senão o P36 geraria linhas sem
    /// destino (sem conferência) indefinidamente.
    #[tokio::test]
    async fn a_message_put_back_by_the_replay_keeps_the_identity_it_was_written_for() {
        let mut s = ana_with_a_queue_for_x_and_no_conversation();
        assert_eq!(
            s.ana.outbox.destination(&s.b, &s.id).unwrap(),
            Some(s.x.id()),
            "premissa: a original foi escrita para X"
        );

        s.ana.keep_for_replay(s.b, &s.id);
        s.ana.outbox.remove(&s.b, &s.id).unwrap();
        assert_eq!(s.ana.queued(&s.b), 0, "premissa: o ack tirou da fila");
        s.ana.requeue_kept(s.b, true);

        assert_eq!(s.ana.queued(&s.b), 1, "premissa: voltou à fila");
        assert_eq!(
            s.ana.outbox.destination(&s.b, &s.id).unwrap(),
            Some(s.x.id())
        );
    }

    /// Estoura o teto do buffer com mensagens de época futura (o commit nunca chega): devolve o `Stale`.
    fn force_stale(bia: &mut Chat, ana: &mut Conversation, ana_peer: PeerId) {
        let _commit = ana.rotate_keys().unwrap();
        for i in 0..=FUTURE_LIMIT {
            bia.on_mls(ana_peer, &wire(ana, &i.to_string())).unwrap();
        }
    }

    /// P9 (c, ADR 0041): no `Stale` o lado atrasado abandona a conversa (o P16 a refaz na reconexão) e
    /// **mantém a outbox**: o que estava na fila sai pela conversa nova.
    #[tokio::test]
    async fn stale_drops_the_conversation_and_keeps_the_outbox() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        bia.send(ana_peer, "na fila", None).unwrap();
        connect_peer(&mut bia, ana_peer);
        let old = bia.old_identity(&ana_peer).unwrap();
        bia.conversation_identities
            .insert(ana_peer, Some(vec![old.clone()]));
        assert!(
            bia.conversation_identities.contains_key(&ana_peer),
            "premissa: há cache da conversa antes do Stale"
        );
        events(&mut bia);

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: true
        }));
        assert!(
            !bia.conversations.contains_key(&ana_peer),
            "a conversa divergida devia ter sido abandonada"
        );
        assert!(
            !bia.conversation_identities.contains_key(&ana_peer),
            "o cache da conversa abandonada sai junto"
        );
        assert_eq!(bia.queued(&ana_peer), 1, "a outbox não é tocada");
        assert!(!bia.future.contains_key(&ana_peer));
        assert_eq!(
            bia.recovering.get(&ana_peer).map(|(identity, _)| identity),
            Some(&old),
            "o peer fica marcado, com a identidade da conversa antiga"
        );
        assert_eq!(
            bia.expected.get(&ana_peer),
            Some(&old),
            "e o handshake seguinte exige essa identidade (o par não escolhe a dele)"
        );
    }

    /// Médio 1 da reauditoria do #281: com o peer **conectado**, 33 mensagens de época futura que chegam pela
    /// **caixa postal** (entrega fora de ordem) só avisam: o commit atrasado ainda salvaria a conversa.
    #[tokio::test]
    async fn stale_from_the_mailbox_with_a_connected_peer_only_warns() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let _commit = ana.rotate_keys().unwrap();

        for i in 0..=FUTURE_LIMIT {
            let blob = Envelope::Mls(wire(&mut ana, &i.to_string())).encode();
            bia.handle_mailbox(MailboxEvent::Retrieved {
                from: ana_peer,
                blob,
            });
        }

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: false
        }));
        assert!(bia.conversations.contains_key(&ana_peer));
        assert!(bia.recovering.is_empty());
    }

    /// Médio 2: uma discagem que falha (a rediscagem de fundo) não apaga a identidade fixada em `expected`.
    #[tokio::test]
    async fn a_failed_dial_keeps_the_pinned_identity_of_a_recovering_peer() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let old = bia.old_identity(&ana_peer).unwrap();
        force_stale(&mut bia, &mut ana, ana_peer);

        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "sem rota".into(),
        });

        assert_eq!(bia.expected.get(&ana_peer), Some(&old));
        assert!(bia.recovering.contains_key(&ana_peer));
    }

    /// Reauditoria do #281, achado 1: soltar a vaga de `expected` depois de um dial que falhou (no
    /// `on_device_list`) não apaga a identidade fixada de um peer em recuperação.
    #[tokio::test]
    async fn releasing_expected_keeps_the_pin_of_a_recovering_peer() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let old = bia.old_identity(&ana_peer).unwrap();
        force_stale(&mut bia, &mut ana, ana_peer);
        assert_eq!(bia.expected.get(&ana_peer), Some(&old), "pré-condição");

        bia.release_expected(&ana_peer);

        assert_eq!(bia.expected.get(&ana_peer), Some(&old));
    }

    /// Reauditoria do #281, achado 1 (guarda): fora de recuperação, soltar a vaga continua removendo.
    #[tokio::test]
    async fn releasing_expected_frees_the_slot_of_a_peer_not_recovering() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let stranger = PeerId::random();
        let identity = bia.device.identity().clone();
        bia.expected.insert(stranger, identity);

        bia.release_expected(&stranger);

        assert!(!bia.expected.contains_key(&stranger));
    }

    /// Médio 2 (outra metade): se a conversa nova é de outra identidade, o `ConversationReset` não sai.
    #[tokio::test]
    async fn no_reset_is_reported_when_the_identity_changed() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        force_stale(&mut bia, &mut ana, ana_peer);
        events(&mut bia);
        let (mut other, _, other_peer) = bia_and_raw_ana();
        let fresh = other.conversations.remove(&other_peer).unwrap();

        bia.ready(ana_peer, fresh).unwrap();

        assert!(
            !events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::ConversationReset { .. })),
            "a identidade é outra: não é 'refeita com a mesma'"
        );
    }

    /// Sem o peer conectado (a mensagem veio pela caixa postal, que entrega fora de ordem) o `Stale` só
    /// avisa: o commit atrasado ainda poderia salvar a conversa, e o P16 só roda pela conexão direta.
    #[tokio::test]
    async fn stale_without_a_direct_connection_only_warns() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: false
        }));
        assert!(bia.conversations.contains_key(&ana_peer));
        assert!(bia.recovering.is_empty() && bia.expected.is_empty());
    }

    /// Irmão (device da mesma identidade) não se recupera (ADR 0040): só avisa.
    #[tokio::test]
    async fn stale_with_a_sibling_only_warns() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let invite = bia.invite(Vec::new());
        bia.household.insert(ana_peer, invite);

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: false
        }));
        assert!(bia.conversations.contains_key(&ana_peer));
        assert!(bia.recovering.is_empty());
    }

    /// Contato desconfiado (`untrust`) não é recuperado: o abandono não pode religar a conversa com ele.
    #[tokio::test]
    async fn stale_with_a_distrusted_contact_only_warns() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let identity = bia.old_identity(&ana_peer).unwrap();
        bia.untrust(&identity).unwrap();

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(bia.conversations.contains_key(&ana_peer));
        assert!(bia.recovering.is_empty());
    }

    /// Desconfiar do contato **depois** do abandono desfaz a recuperação: some a marca e a identidade esperada,
    /// e nada mais é rediscado.
    #[tokio::test]
    async fn untrusting_a_recovering_contact_cancels_the_recovery() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let identity = bia.old_identity(&ana_peer).unwrap();
        force_stale(&mut bia, &mut ana, ana_peer);
        assert!(bia.recovering.contains_key(&ana_peer));

        bia.untrust(&identity).unwrap();

        assert!(bia.recovering.is_empty() && bia.expected.is_empty());
        bia.connected.remove(&ana_peer);
        assert!(matches!(bia.redial_want(&ana_peer), Want::No));
    }

    /// A marca vence: um peer que nunca volta não fica esperado (e conhecido pelo portão) para sempre.
    #[tokio::test]
    async fn the_recovering_mark_expires() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let identity = bia.old_identity(&ana_peer).unwrap();
        bia.conversations.remove(&ana_peer);
        let since = now_secs() - RECOVERING_TTL.as_secs() - 1;
        bia.recovering.insert(ana_peer, (identity.clone(), since));
        bia.expected.insert(ana_peer, identity);
        assert!(
            matches!(bia.redial_want(&ana_peer), Want::No),
            "vencida, não se redisca"
        );

        bia.expire_recovering();

        assert!(bia.recovering.is_empty() && bia.expected.is_empty());
    }

    /// Com o portão fechado, quem tem a conversa abandonada por `Stale` ainda é conhecido: sem isso o
    /// `Hello` dele viraria `NotAdmitted` e a volta seria barrada. Um estranho continua barrado.
    #[tokio::test]
    async fn a_recovering_peer_still_passes_the_closed_gate() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        bia.set_require_invite(true);
        connect_peer(&mut bia, ana_peer);
        force_stale(&mut bia, &mut ana, ana_peer);
        assert!(bia.recovering.contains_key(&ana_peer), "pré-condição");
        let stranger = PeerId::random();

        assert!(
            bia.admits(&ana_peer).unwrap(),
            "o peer em recuperação passa"
        );
        assert!(bia.knows(&ana_peer), "e recebe o Hello com certificado");
        assert!(!bia.admits(&stranger).unwrap(), "um estranho segue barrado");
    }

    /// Sem conversa e sem fila ninguém rediscaria o peer; em recuperação, sim (senão a conversa só volta se
    /// alguém discar à mão). A queda que o `Stale` provoca já agenda a rediscagem.
    #[tokio::test]
    async fn the_disconnect_after_stale_schedules_a_redial_even_without_a_queue() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        force_stale(&mut bia, &mut ana, ana_peer);
        assert_eq!(bia.queued(&ana_peer), 0, "pré-condição: sem fila");
        assert!(
            matches!(bia.redial_want(&ana_peer), Want::No),
            "ainda conectado, nada a rediscar"
        );

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));

        assert!(matches!(bia.redial_want(&ana_peer), Want::Yes));
        assert!(
            bia.redial.contains_key(&ana_peer),
            "a rediscagem foi agendada"
        );
    }

    /// Cair a conexão (o `disconnect` do `Stale`) não apaga os endereços de quem está em recuperação.
    #[tokio::test]
    async fn disconnecting_keeps_the_addresses_of_a_recovering_peer() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let address: Multiaddr = "/ip4/203.0.113.7/tcp/4001".parse().unwrap();
        bia.peer_addrs.insert(ana_peer, vec![address.clone()]);
        force_stale(&mut bia, &mut ana, ana_peer);

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));

        assert_eq!(bia.peer_addrs.get(&ana_peer), Some(&vec![address]));
    }

    /// Quando a conversa nova fica pronta, a marca e a identidade esperada saem. (O `ConversationReset` com a
    /// **mesma** identidade não tem teste unitário: o helper só monta conversas de identidades novas; fica para
    /// o teste de integração.)
    #[tokio::test]
    async fn the_new_conversation_clears_the_mark() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        force_stale(&mut bia, &mut ana, ana_peer);
        events(&mut bia);
        let (mut other, _, other_peer) = bia_and_raw_ana();
        let fresh = other.conversations.remove(&other_peer).unwrap();

        bia.ready(ana_peer, fresh).unwrap();

        assert!(bia.recovering.is_empty() && !bia.expected.contains_key(&ana_peer));
    }

    /// Depois do abandono, mensagem velha do par é erro de "sem conversa", não pânico nem buffer novo.
    #[tokio::test]
    async fn after_the_drop_a_late_message_is_a_no_conversation_error() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        force_stale(&mut bia, &mut ana, ana_peer);

        let late = wire(&mut ana, "atrasada");
        assert!(matches!(
            bia.on_mls(ana_peer, &late),
            Err(Error::NoConversation(p)) if p == ana_peer
        ));
        assert!(!bia.future.contains_key(&ana_peer));
    }

    /// Dentro da janela, um 2º `Stale` do mesmo peer só avisa: não apaga a conversa (contra laço de recuperação).
    #[tokio::test]
    async fn a_second_stale_inside_the_window_only_warns() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.stale_recovered.insert(ana_peer, now_secs());

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: false
        }));
        assert!(
            bia.conversations.contains_key(&ana_peer),
            "dentro da janela a conversa fica"
        );
    }

    /// Passada a janela, o `Stale` volta a recuperar.
    #[tokio::test]
    async fn a_stale_after_the_window_recovers_again() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.stale_recovered
            .insert(ana_peer, now_secs() - STALE_RECOVERY_WINDOW.as_secs() - 1);

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(events(&mut bia).contains(&ChatEvent::Stale {
            peer: ana_peer,
            recovering: true
        }));
        assert!(!bia.conversations.contains_key(&ana_peer));
    }

    /// A janela é por peer: um `Stale` recente de outro peer não segura este.
    #[tokio::test]
    async fn the_stale_window_is_per_peer() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.stale_recovered.insert(PeerId::random(), now_secs());

        force_stale(&mut bia, &mut ana, ana_peer);

        assert!(!bia.conversations.contains_key(&ana_peer));
    }

    /// P9: lixo e mensagem de outra conversa continuam sendo erro, nunca vão para o buffer.
    #[tokio::test]
    async fn garbage_is_not_buffered() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let commit = ana.rotate_keys().unwrap();

        assert!(bia.on_mls(ana_peer, b"lixo").is_err());
        let (_, mut stranger, _) = bia_and_raw_ana();
        assert!(
            bia.on_mls(ana_peer, &wire(&mut stranger, "intruso"))
                .is_err()
        );

        bia.on_mls(ana_peer, &commit).unwrap();
        assert!(received_texts(&events(&mut bia)).is_empty());
    }

    fn in_flight(chat: &Chat) -> usize {
        chat.pending
            .values()
            .filter(|p| p.message.is_some())
            .count()
    }

    fn first_in_flight(chat: &Chat) -> SendId {
        *chat
            .pending
            .iter()
            .find(|(_, p)| p.message.is_some())
            .unwrap()
            .0
    }

    /// 3.2: mensagem para peer desconectado vai para a fila, não falha.
    #[tokio::test]
    async fn sending_to_a_disconnected_peer_queues_the_message() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let id = bia.send(ana_peer, "oi", None).unwrap();

        assert_eq!(
            events(&mut bia),
            [ChatEvent::Queued {
                peer: ana_peer,
                message: id
            }]
        );
        assert_eq!(bia.queued(&ana_peer), 1);
        assert_eq!(in_flight(&bia), 0, "nada sai sem conexão");
    }

    /// 3.2: ao conectar, a fila começa a sair (uma por vez, ver `SEND_WINDOW`).
    #[tokio::test]
    async fn queued_messages_go_out_when_the_peer_connects() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        for text in ["um", "dois", "tres"] {
            bia.send(ana_peer, text, None).unwrap();
        }

        connect_peer(&mut bia, ana_peer);
        assert_eq!(in_flight(&bia), SEND_WINDOW);
        assert_eq!(bia.queued(&ana_peer), 3, "só sai da fila com o ack");
    }

    /// 3.2: no máximo `SEND_WINDOW` em voo; o ack de uma libera a próxima.
    #[tokio::test]
    async fn the_send_window_limits_messages_in_flight() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        for i in 0..20 {
            bia.send(ana_peer, i.to_string(), None).unwrap();
        }
        assert_eq!(in_flight(&bia), SEND_WINDOW);
        assert_eq!(bia.queued(&ana_peer), 20);

        let id = first_in_flight(&bia);
        events(&mut bia);
        bia.handle(NodeEvent::MessageDelivered { peer: ana_peer, id });
        assert!(
            events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. }))
        );
        assert_eq!(bia.queued(&ana_peer), 19);
        assert_eq!(in_flight(&bia), SEND_WINDOW, "o ack liberou outra");
    }

    /// 3.2: a ordem da fila é respeitada: o ack de uma libera exatamente a próxima mais antiga.
    #[tokio::test]
    async fn the_queue_drains_oldest_first_one_at_a_time() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let ids: Vec<_> = ["a", "b", "c"]
            .into_iter()
            .map(|t| bia.send(ana_peer, t, None).unwrap())
            .collect();

        for (i, expected) in ids.iter().enumerate() {
            let flying: Vec<_> = bia.in_flight[&ana_peer].iter().copied().collect();
            assert_eq!(flying, [*expected], "passo {i}");
            let id = first_in_flight(&bia);
            bia.handle(NodeEvent::MessageDelivered { peer: ana_peer, id });
        }
        assert_eq!(bia.queued(&ana_peer), 0);
    }

    /// 3.2: falha de envio não perde a mensagem: ela volta a esperar.
    #[tokio::test]
    async fn a_failed_send_keeps_the_message_queued() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let message = bia.send(ana_peer, "tentando", None).unwrap();
        events(&mut bia);

        let id = first_in_flight(&bia);
        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id,
            reason: "sem rota".into(),
        });
        assert_eq!(
            events(&mut bia),
            [ChatEvent::Queued {
                peer: ana_peer,
                message
            }]
        );
        assert_eq!(bia.queued(&ana_peer), 1);
        assert_eq!(in_flight(&bia), 0);
    }

    /// P19: faz o primeiro envio a `peer` falhar com a conexão de pé e devolve o id da mensagem.
    fn send_and_fail(bia: &mut Chat, peer: PeerId, text: &str) -> MessageId {
        let message = bia.send(peer, text, None).unwrap();
        events(bia);
        let id = first_in_flight(bia);
        bia.handle(NodeEvent::SendFailed {
            peer,
            id,
            reason: "timeout".into(),
        });
        events(bia);
        message
    }

    /// P19: vence o prazo do reenvio de `peer` sem esperar.
    fn make_due(bia: &mut Chat, peer: PeerId) {
        bia.retry.get_mut(&peer).expect("sem reenvio agendado").due = Instant::now();
    }

    /// P19: falha de mensagem de chat com o peer conectado agenda o reenvio; antes do prazo nada sai, no
    /// prazo sai (a mensagem continua na fila até o ack).
    #[tokio::test]
    async fn a_failed_chat_send_is_retried_only_after_the_wait() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_base = Duration::from_secs(3600);
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");

        assert_eq!(bia.retry[&ana_peer].attempts, 1);
        bia.flush_due_retries();
        assert_eq!(in_flight(&bia), 0, "o prazo não venceu: nada sai");

        make_due(&mut bia, ana_peer);
        bia.flush_due_retries();
        assert_eq!(in_flight(&bia), 1, "venceu: reenvia");
        assert_eq!(bia.queued(&ana_peer), 1, "segue na fila até o ack");
    }

    /// P19: falha de novo depois do reenvio dobra a espera (2 falhas seguidas = o dobro da base).
    #[tokio::test]
    async fn a_second_failure_doubles_the_wait() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_base = Duration::from_secs(3600);
        bia.retry_cap = Duration::from_secs(86_400); // acima do dobro da base, senão o teto corta
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        make_due(&mut bia, ana_peer);
        bia.flush_due_retries();

        let id = first_in_flight(&bia);
        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id,
            reason: "timeout".into(),
        });

        assert_eq!(bia.retry[&ana_peer].attempts, 2);
        assert!(
            bia.retry[&ana_peer].due > Instant::now() + Duration::from_secs(7000),
            "2 falhas: ~2 x 3600 s"
        );
    }

    /// P19: a espera é base, 2x, 4x... e para no teto; muitas falhas não estouram a conta.
    #[tokio::test]
    async fn the_wait_doubles_up_to_the_cap() {
        let (bia, _ana, _peer) = bia_and_raw_ana();
        let secs = |attempts| bia.retry_delay(attempts).as_secs();
        let waits: Vec<u64> = (1..=7).map(secs).collect();
        assert_eq!(waits, [2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(secs(1000), 60, "sem estouro de aritmética");
    }

    /// P19: o ack de uma mensagem zera o reenvio: a próxima falha volta à espera da base.
    #[tokio::test]
    async fn an_ack_resets_the_backoff() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        make_due(&mut bia, ana_peer);
        bia.flush_due_retries();

        let id = first_in_flight(&bia);
        bia.handle(NodeEvent::MessageDelivered { peer: ana_peer, id });
        assert!(bia.retry.is_empty(), "o ack zera");

        send_and_fail(&mut bia, ana_peer, "de novo");
        assert_eq!(bia.retry[&ana_peer].attempts, 1, "recomeça da base");
    }

    /// P19: desconectar apaga o reenvio (ao reconectar, o `PeerConnected` já envia a fila).
    #[tokio::test]
    async fn disconnecting_clears_the_retry() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        assert!(bia.retry.contains_key(&ana_peer));

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        assert!(bia.retry.is_empty());
    }

    /// P19: prazo vencido com o peer já desconectado não envia direto e não deixa o agendamento para trás.
    #[tokio::test]
    async fn a_due_retry_does_not_send_to_a_disconnected_peer() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        make_due(&mut bia, ana_peer);
        bia.connected.remove(&ana_peer);

        bia.flush_due_retries();
        assert_eq!(in_flight(&bia), 0);
        assert!(bia.retry.is_empty());
    }

    /// P19: a falha de um peer agenda só o reenvio dele.
    #[tokio::test]
    async fn a_failure_to_one_peer_schedules_only_that_peer() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();
        connect_peer(&mut bia, sibling);
        connect_peer(&mut bia, ana_peer);
        events(&mut bia);
        bia.send(ana_peer, "para a ana", None).unwrap();
        let to_sibling = bia.send(sibling, "para o irmão", None).unwrap();
        let failing = *bia
            .pending
            .iter()
            .find_map(|(id, p)| (p.message == Some(to_sibling)).then_some(id))
            .unwrap();
        bia.handle(NodeEvent::SendFailed {
            peer: sibling,
            id: failing,
            reason: "timeout".into(),
        });

        assert_eq!(bia.retry.len(), 1);
        assert!(bia.retry.contains_key(&sibling));
    }

    /// P19: o aviso `Queued` sai na primeira falha da mensagem e não se repete a cada reenvio que falha (a CLI
    /// imprimiria uma linha por minuto).
    #[tokio::test]
    async fn queued_is_announced_on_the_first_failure_only() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let message = bia.send(ana_peer, "tentando", None).unwrap();
        events(&mut bia);
        let fail = |bia: &mut Chat| {
            let id = first_in_flight(bia);
            bia.handle(NodeEvent::SendFailed {
                peer: ana_peer,
                id,
                reason: "timeout".into(),
            });
            events(bia)
        };

        assert_eq!(
            fail(&mut bia),
            [ChatEvent::Queued {
                peer: ana_peer,
                message
            }]
        );
        make_due(&mut bia, ana_peer);
        bia.flush_due_retries();
        assert_eq!(fail(&mut bia), [], "a segunda falha não avisa de novo");
    }

    /// P19, auditoria I1: depois de `retry_budget` falhas seguidas o timer para de armar (a conta de gerações
    /// de chave é finita), a mensagem segue na outbox e o relógio dorme; reconectar zera e volta a enviar.
    #[tokio::test]
    async fn retries_stop_after_the_budget_and_resume_on_reconnect() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_budget = 3;
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        for _ in 0..2 {
            make_due(&mut bia, ana_peer);
            bia.flush_due_retries();
            let id = first_in_flight(&bia);
            bia.handle(NodeEvent::SendFailed {
                peer: ana_peer,
                id,
                reason: "timeout".into(),
            });
        }

        assert_eq!(bia.retry[&ana_peer].attempts, 3);
        assert!(!bia.retry[&ana_peer].armed, "orçamento esgotado: não arma");
        assert_eq!(bia.wake_in(), None, "o relógio dorme");
        assert_eq!(bia.queued(&ana_peer), 1, "a mensagem segue na outbox");

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        connect_peer(&mut bia, ana_peer);
        assert!(bia.retry.is_empty(), "reconectar zera a conta");
        assert_eq!(in_flight(&bia), 1, "e a fila sai de novo");
    }

    /// P19, auditoria I2: depois que o reenvio dispara o relógio volta a dormir. Sem isso o prazo vencido
    /// faria `next_event` girar a 100% de CPU.
    #[tokio::test]
    async fn the_clock_sleeps_again_after_the_retry_fires() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        send_and_fail(&mut bia, ana_peer, "tentando");
        make_due(&mut bia, ana_peer);

        bia.flush_due_retries();
        assert_eq!(in_flight(&bia), 1, "reenviou");
        assert_eq!(bia.wake_in(), None);
    }

    /// P19, auditoria S1: derrubar o peer (revogado) apaga o reenvio dele, como os demais mapas por peer.
    #[tokio::test]
    async fn dropping_a_peer_clears_its_retry() {
        let mut r = revoked_ana();
        r.bia.retry.insert(
            r.ana_peer,
            Retry {
                attempts: 1,
                due: Instant::now(),
                armed: true,
            },
        );

        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        assert!(!r.bia.is_ready(&r.ana_peer), "a conversa caiu");
        assert!(!r.bia.retry.contains_key(&r.ana_peer));
    }

    /// P19, auditoria S2: se o prazo vence e não há o que enviar (a entrada sumiu da outbox), o registro some;
    /// senão a próxima mensagem herdaria a contagem velha, esperaria mais e não avisaria com `Queued`.
    #[tokio::test]
    async fn a_retry_that_finds_nothing_to_send_is_forgotten() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        let first = send_and_fail(&mut bia, ana_peer, "some");
        bia.outbox.remove(&ana_peer, &first).unwrap();
        make_due(&mut bia, ana_peer);

        bia.flush_due_retries();
        assert!(bia.retry.is_empty());

        let next = bia.send(ana_peer, "outra", None).unwrap();
        events(&mut bia);
        let id = first_in_flight(&bia);
        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id,
            reason: "timeout".into(),
        });
        assert_eq!(bia.retry[&ana_peer].attempts, 1, "recomeça da base");
        assert_eq!(
            events(&mut bia),
            [ChatEvent::Queued {
                peer: ana_peer,
                message: next
            }]
        );
    }

    /// P19: falha de mensagem de controle (o `Hello`) não agenda reenvio da outbox: ela tem o tratamento
    /// próprio do P25.
    #[tokio::test]
    async fn a_failed_control_message_does_not_schedule_a_retry() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        connect_peer(&mut bia, peer);
        let hello = only_pending(&bia);

        fail_send(&mut bia, peer, hello);
        assert!(bia.retry.is_empty());
    }

    /// P19: falha que chega depois de o peer desconectar não agenda nada (a fila sai ao reconectar).
    #[tokio::test]
    async fn a_failure_after_the_peer_disconnected_schedules_nothing() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.send(ana_peer, "tentando", None).unwrap();
        events(&mut bia);
        let id = first_in_flight(&bia);
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));

        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id,
            reason: "timeout".into(),
        });
        assert!(bia.retry.is_empty());
    }

    /// P19: o relógio do `next_event` acorda no prazo do reenvio, não só no do re-anúncio dos irmãos.
    #[tokio::test]
    async fn the_clock_wakes_for_the_retry_deadline() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_base = Duration::from_secs(3600);
        bia.retry_cap = Duration::from_secs(86_400);
        connect_peer(&mut bia, ana_peer);
        assert_eq!(bia.wake_in(), None, "sem nada agendado, espera só a rede");

        send_and_fail(&mut bia, ana_peer, "tentando");
        let wake = bia.wake_in().expect("com reenvio agendado, acorda");
        assert!(wake <= Duration::from_secs(3600) && wake > Duration::from_secs(3000));
    }

    /// 3.2: a mesma mensagem re-cifrada (nova tentativa) chega com bytes diferentes e aparece uma vez.
    #[tokio::test]
    async fn the_same_message_encrypted_twice_is_shown_once() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let message = Message::new("repetida".into(), None);
        let (first, second) = (
            ana.encrypt(&message.encode()).unwrap(),
            ana.encrypt(&message.encode()).unwrap(),
        );
        assert_ne!(first, second, "o MLS não reconheceria como repetição");

        bia.on_mls(ana_peer, &first).unwrap();
        bia.on_mls(ana_peer, &second).unwrap();
        assert_eq!(received_texts(&events(&mut bia)), ["repetida"]);
    }

    /// 3.2: a memória de ids vistos tem teto por peer.
    #[tokio::test]
    async fn seen_ids_are_bounded_per_peer() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        for i in 0..SEEN_LIMIT + 5 {
            bia.on_mls(ana_peer, &wire(&mut ana, &i.to_string()))
                .unwrap();
        }
        assert_eq!(
            bia.outbox.seen_count(&ana_peer, SeenKind::Message).unwrap(),
            SEEN_LIMIT
        );
    }

    /// P24: espelhos não gastam a memória de mensagens comuns do mesmo peer. Antes, `SEEN_LIMIT + 5`
    /// espelhos expulsavam o id de `M`, e `M` reentregue aparecia de novo.
    #[tokio::test]
    async fn many_mirrors_do_not_make_an_old_message_reappear() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let old = Message::new("antiga".into(), None);
        let old_wire = sibling_raw.encrypt(&old.encode()).unwrap();
        bia.on_mls(sibling, &old_wire).unwrap();
        for i in 0..SEEN_LIMIT + 5 {
            let mirror = Payload::Sent {
                to: ana.clone(),
                message: Message::new(i.to_string(), None),
            };
            let wire = sibling_raw.encrypt(&mirror.encode()).unwrap();
            bia.on_mls(sibling, &wire).unwrap();
        }
        events(&mut bia);

        let again = sibling_raw.encrypt(&old.encode()).unwrap();
        bia.on_mls(sibling, &again).unwrap();

        assert!(
            received_texts(&events(&mut bia)).is_empty(),
            "a mensagem antiga reapareceu"
        );
        assert_eq!(
            bia.outbox.seen_count(&sibling, SeenKind::Mirror).unwrap(),
            SEEN_LIMIT,
            "o teto vale para os espelhos também"
        );
    }

    /// P24: um espelho e uma mensagem com o MESMO `MessageId` do mesmo peer são coisas diferentes:
    /// os dois aparecem (antes, o segundo era descartado como repetição).
    #[tokio::test]
    async fn a_mirror_and_a_message_sharing_an_id_are_both_shown() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let message = Message::new("mesmo id".into(), None);
        let plain = sibling_raw.encrypt(&message.encode()).unwrap();
        let mirror = Payload::Sent {
            to: ana.clone(),
            message: message.clone(),
        };
        let mirrored = sibling_raw.encrypt(&mirror.encode()).unwrap();

        bia.on_mls(sibling, &plain).unwrap();
        bia.on_mls(sibling, &mirrored).unwrap();

        let all = events(&mut bia);
        assert_eq!(received_texts(&all), ["mesmo id"]);
        assert!(
            all.iter().any(
                |e| matches!(e, ChatEvent::SentElsewhere { message: m, .. } if m.id == message.id)
            ),
            "o espelho também aparece: {all:?}"
        );
    }

    /// Espera até 2 s por um evento que o filtro aceita (o mailbox entrega por `next_event`).
    async fn until<T>(chat: &mut Chat, mut pick: impl FnMut(ChatEvent) -> Option<T>) -> Option<T> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Some(found) = pick(chat.next_event().await) {
                    return found;
                }
            }
        })
        .await
        .ok()
    }

    fn mls_of(blob: &[u8]) -> Vec<u8> {
        match Envelope::decode(blob).unwrap() {
            Envelope::Mls(wire) => wire,
            other => panic!("esperava Mls, veio {other:?}"),
        }
    }

    fn text_of(ana: &mut Conversation, blob: &[u8]) -> String {
        match ana.decrypt(&mls_of(blob)).unwrap() {
            Decrypted::Message { plaintext, .. } => Message::decode(&plaintext).unwrap().text,
            other => panic!("esperava mensagem, veio {other:?}"),
        }
    }

    /// 3.1: com o peer offline e uma caixa postal ligada, a mensagem é cifrada e depositada.
    #[tokio::test]
    async fn an_offline_send_with_a_mailbox_deposits_the_encrypted_message() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let id = bia.send(ana_peer, "oi", None).unwrap();
        let deposited = until(&mut bia, |e| match e {
            ChatEvent::Deposited { message, .. } => Some(message),
            _ => None,
        })
        .await;
        assert_eq!(deposited, Some(id));

        let deposits = relay.deposits();
        assert_eq!(deposits.len(), 1);
        assert_eq!(
            (deposits[0].from, deposits[0].to),
            (bia.peer_id(), ana_peer)
        );
        assert_eq!(text_of(&mut ana, &deposits[0].blob), "oi");
        assert_eq!(bia.queued(&ana_peer), 1, "depositar não é entregar");
    }

    /// 3.1: com o peer conectado vale o caminho direto; a caixa postal não é usada.
    #[tokio::test]
    async fn a_connected_peer_gets_the_direct_path_not_the_mailbox() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        connect_peer(&mut bia, ana_peer);

        bia.send(ana_peer, "direto", None).unwrap();
        assert!(relay.deposits().is_empty());
        assert_eq!(in_flight(&bia), 1);
    }

    /// 3.1: no máximo `MAILBOX_WINDOW` mensagens depositadas e ainda não confirmadas por peer.
    #[tokio::test]
    async fn deposits_stop_at_the_mailbox_window() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        for i in 0..MAILBOX_WINDOW + 2 {
            bia.send(ana_peer, i.to_string(), None).unwrap();
        }
        assert_eq!(relay.deposits().len(), MAILBOX_WINDOW);
        assert_eq!(bia.queued(&ana_peer), MAILBOX_WINDOW + 2);
    }

    /// 3.1: o que vem pela caixa postal é mostrado uma vez, mesmo se a mesma mensagem chegar direto.
    #[tokio::test]
    async fn a_retrieved_message_is_shown_once_even_if_it_also_arrives_directly() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        let message = Message::new("duas vias".into(), None);
        let (via_mailbox, direct) = (
            ana.encrypt(&message.encode()).unwrap(),
            ana.encrypt(&message.encode()).unwrap(),
        );
        MemoryMailbox::new(&relay, ana_peer)
            .deposit(bia.peer_id(), Envelope::Mls(via_mailbox).encode());
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let got = until(&mut bia, |e| match e {
            ChatEvent::Received { message, .. } => Some(message.text),
            _ => None,
        })
        .await;
        assert_eq!(got.as_deref(), Some("duas vias"));

        bia.on_mls(ana_peer, &direct).unwrap();
        assert!(received_texts(&events(&mut bia)).is_empty());
    }

    /// 3.1: depósito recusado é avisado, a mensagem continua na fila e é depositada depois.
    #[tokio::test]
    async fn a_refused_deposit_is_reported_and_retried_on_the_next_flush() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        relay.fail_deposits(true);
        let first = bia.send(ana_peer, "a", None).unwrap();
        let failed = until(&mut bia, |e| match e {
            ChatEvent::DepositFailed { message, .. } => Some(message),
            _ => None,
        })
        .await;
        assert_eq!(failed, Some(first));
        assert!(relay.deposits().is_empty());
        assert_eq!(bia.queued(&ana_peer), 1);

        relay.fail_deposits(false);
        bia.send(ana_peer, "b", None).unwrap();
        let texts: Vec<_> = relay
            .deposits()
            .iter()
            .map(|d| text_of(&mut ana, &d.blob))
            .collect();
        assert_eq!(texts, ["a", "b"], "a recusada foi depositada primeiro");
    }

    /// 3.1: um `from` que não tem conversa com a gente não vira mensagem de ninguém.
    #[tokio::test]
    async fn a_retrieved_blob_from_an_unknown_sender_is_dropped() {
        let (mut bia, mut ana, _ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        let stranger = DeviceKey::generate().peer_id();
        MemoryMailbox::new(&relay, stranger).deposit(
            bia.peer_id(),
            Envelope::Mls(wire(&mut ana, "intruso")).encode(),
        );
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let dropped = until(&mut bia, |e| match e {
            ChatEvent::Dropped { peer, .. } => Some(peer),
            ChatEvent::Received { .. } => panic!("mensagem atribuída a quem não tem conversa"),
            _ => None,
        })
        .await;
        assert_eq!(dropped, Some(stranger));
    }

    /// 3.1: o handshake nunca entra pela caixa postal (exige o Peer ID da conexão, P15); só MLS.
    #[tokio::test]
    async fn a_handshake_envelope_from_the_mailbox_is_dropped() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        let stranger = DeviceKey::generate().peer_id();
        MemoryMailbox::new(&relay, stranger)
            .deposit(bia.peer_id(), Envelope::Hello(None, None, None).encode());
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let dropped = until(&mut bia, |e| match e {
            ChatEvent::Dropped { peer, .. } => Some(peer),
            _ => None,
        })
        .await;
        assert_eq!(dropped, Some(stranger));
    }

    /// P15: o KeyPackage legítimo de Bia, entregue por outro Peer ID, não vira conversa.
    #[tokio::test]
    async fn key_package_from_another_peer_is_refused() {
        let (id_a, id_b) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        // `on_key_package` só age no lado de menor Peer ID: sorteia até Ana ser a menor.
        let (dev_a, dev_b, dev_m) = loop {
            let keys = (
                DeviceKey::generate(),
                DeviceKey::generate(),
                DeviceKey::generate(),
            );
            if keys.0.peer_id() < keys.1.peer_id() && keys.0.peer_id() < keys.2.peer_id() {
                break keys;
            }
        };
        let mut ana = chat(&id_a, &dev_a);
        let bia_kp = CryptoDevice::new(&id_b, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
            .unwrap()
            .key_package()
            .unwrap();

        // M (um peer qualquer, conectado a Ana) repassa o pacote da Bia como se fosse dele.
        let err = ana.on_key_package(dev_m.peer_id(), &bia_kp).unwrap_err();
        assert!(
            matches!(err, Error::Crypto(CryptoError::UnexpectedPeer)),
            "{err:?}"
        );
        assert!(!ana.is_ready(&dev_m.peer_id()) && !ana.is_ready(&dev_b.peer_id()));

        // Vindo da própria Bia, o mesmo pacote é aceito.
        ana.on_key_package(dev_b.peer_id(), &bia_kp).unwrap();
        assert!(ana.is_ready(&dev_b.peer_id()));
    }

    /// P18 PR 3 (auditoria, médio 1): a identidade que o `Hello` autenticou é a que o `KeyPackage` tem de
    /// ter. Sem isso, quem tem as chaves de um device de T (roubado ou revogado) passa pelo portão como T
    /// e abre a conversa com um certificado de outra identidade X para as mesmas chaves.
    #[tokio::test]
    async fn a_key_package_of_another_identity_than_the_hello_is_refused() {
        let (id_a, id_t, id_x) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let device_of = |identity: &StandaloneIdentity| {
            CryptoDevice::new(identity, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap()
        };
        let mut ana = chat(&id_a, &dev_a);
        ana.set_require_invite(true);
        ana.trust(id_t.id()).unwrap();

        // O `Hello` diz T (aceita); o `KeyPackage` traz X, desconhecida, para as mesmas chaves do device.
        ana.on_hello(
            dev_b.peer_id(),
            None,
            Some(device_of(&id_t).certificate().to_bytes()),
            None,
        )
        .unwrap();
        let err = ana
            .on_key_package(dev_b.peer_id(), &device_of(&id_x).key_package().unwrap())
            .unwrap_err();
        assert!(
            matches!(err, Error::Crypto(CryptoError::UnexpectedIdentity)),
            "{err:?}"
        );
        assert!(!ana.is_ready(&dev_b.peer_id()));

        // O `KeyPackage` da mesma identidade do `Hello` é aceito.
        ana.on_key_package(dev_b.peer_id(), &device_of(&id_t).key_package().unwrap())
            .unwrap();
        assert!(ana.is_ready(&dev_b.peer_id()));
    }

    /// Ana (menor Peer ID, então é ela quem roda `on_key_package`), o device de Bia e o `KeyPackage` dele,
    /// com o tombstone do device de Bia já gravado em Ana.
    fn ana_with_a_revoked_bia() -> (Chat, PeerId, Vec<u8>) {
        let (id_a, id_b) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let ana = chat(&id_a, &dev_a);
        let bia =
            CryptoDevice::new(&id_b, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap();
        let tombstone = id_b.revoke_device(bia.certificate(), 2).unwrap();
        ana.device.store_revocation(&tombstone).unwrap();
        (ana, dev_b.peer_id(), bia.key_package().unwrap())
    }

    /// P31 (au): um device revogado e ainda conectado reenvia o `KeyPackage`. A 1ª recusa é a de sempre
    /// (`Revoked`); as repetições na mesma conexão não refazem `create` + `invite` + `delete`.
    #[tokio::test]
    async fn a_revoked_peers_repeated_key_package_is_not_processed_again() {
        let (mut ana, bia_peer, key_package) = ana_with_a_revoked_bia();

        let first = ana.on_key_package(bia_peer, &key_package).unwrap_err();
        assert!(
            matches!(first, Error::Crypto(CryptoError::Revoked)),
            "premissa: a 1ª recusa é por revogação: {first:?}"
        );
        let repeats: Vec<_> = (0..4)
            .map(|_| ana.on_key_package(bia_peer, &key_package))
            .collect();

        let reprocessed = repeats.iter().filter(|r| r.is_err()).count();
        assert_eq!(
            reprocessed, 0,
            "{reprocessed} de 4 repetições refizeram o trabalho: {repeats:?}"
        );
        assert!(!ana.is_ready(&bia_peer));
    }

    /// P31 (au): pelo caminho real (`on_envelope`), 5 `KeyPackage` do revogado geram **um** `Dropped`.
    #[tokio::test]
    async fn five_key_packages_from_a_revoked_peer_raise_one_dropped() {
        let (mut ana, bia_peer, key_package) = ana_with_a_revoked_bia();

        for _ in 0..5 {
            ana.on_envelope(bia_peer, Envelope::KeyPackage(key_package.clone()));
        }

        let dropped = events(&mut ana)
            .iter()
            .filter(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == bia_peer))
            .count();
        assert_eq!(dropped, 1, "Dropped por KeyPackage repetido");
    }

    /// P31 (au): o silêncio vale por conexão. Depois de desconectar, o revogado é avaliado de novo (e recusado).
    #[tokio::test]
    async fn a_revoked_peer_is_evaluated_again_after_it_reconnects() {
        let (mut ana, bia_peer, key_package) = ana_with_a_revoked_bia();
        assert!(ana.on_key_package(bia_peer, &key_package).is_err());
        assert!(
            ana.on_key_package(bia_peer, &key_package).is_ok(),
            "premissa: dentro da conexão, a repetição fica muda"
        );

        ana.handle(NodeEvent::PeerDisconnected(bia_peer));

        let again = ana.on_key_package(bia_peer, &key_package).unwrap_err();
        assert!(
            matches!(again, Error::Crypto(CryptoError::Revoked)),
            "{again:?}"
        );
    }

    /// P31 (dg1): o `KeyPackage` de um rebaixado sem `Hello` com certificado é recusado (`Downgrade`) e a
    /// repetição na mesma conexão não refaz `create` + `invite` + `delete`; `refused_downgrade_packages` (por
    /// certificado) silencia o mesmo v3, como `refused_key_packages` silencia o revogado.
    #[tokio::test]
    async fn a_downgraded_peers_repeated_key_package_is_not_processed_again() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();

        let first = s.ana.on_key_package(s.peer, &key_package).unwrap_err();
        assert!(
            matches!(first, Error::Crypto(CryptoError::Downgrade)),
            "premissa: a 1ª recusa é por rebaixamento: {first:?}"
        );
        assert!(
            s.ana
                .refused_downgrade_packages
                .get(&s.peer)
                .is_some_and(|identities| identities.contains(&s.owner.id())),
            "premissa: a identidade v3 entrou na recusa"
        );
        let repeats: Vec<_> = (0..4)
            .map(|_| s.ana.on_key_package(s.peer, &key_package))
            .collect();

        let reprocessed = repeats.iter().filter(|r| r.is_err()).count();
        assert_eq!(
            reprocessed, 0,
            "{reprocessed} de 4 repetições refizeram o trabalho: {repeats:?}"
        );
        assert!(!s.ana.is_ready(&s.peer));
    }

    /// P31 (dg1): pelo caminho real, 5 `KeyPackage` do rebaixado geram **um** `Dropped` por conexão.
    #[tokio::test]
    async fn five_key_packages_from_a_downgraded_peer_raise_one_dropped() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();

        for _ in 0..5 {
            s.ana
                .on_envelope(s.peer, Envelope::KeyPackage(key_package.clone()));
        }

        let dropped = events(&mut s.ana)
            .iter()
            .filter(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == s.peer))
            .count();
        assert_eq!(dropped, 1, "Dropped por KeyPackage repetido");
    }

    /// P31 (dg1): a recusa do `KeyPackage` rebaixado vale por conexão: depois de cair, o peer é avaliado de
    /// novo (a recusa por certificado sai em `PeerDisconnected`).
    #[tokio::test]
    async fn a_downgraded_peer_is_evaluated_again_after_it_reconnects() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();
        assert!(s.ana.on_key_package(s.peer, &key_package).is_err());
        assert!(
            s.ana.on_key_package(s.peer, &key_package).is_ok(),
            "premissa: dentro da conexão, a repetição fica muda"
        );

        s.ana.handle(NodeEvent::PeerDisconnected(s.peer));

        let again = s.ana.on_key_package(s.peer, &key_package).unwrap_err();
        assert!(
            matches!(again, Error::Crypto(CryptoError::Downgrade)),
            "{again:?}"
        );
    }

    /// P31 (dg1): um certificado v4 vivo depois da recusa limpa o silêncio: o `KeyPackage` v4 do mesmo peer
    /// abre a conversa na mesma conexão.
    #[tokio::test]
    async fn a_v4_certificate_after_a_refused_downgraded_key_package_is_admitted() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let old_key_package = s.crypto.key_package().unwrap();
        assert!(matches!(
            s.ana.on_key_package(s.peer, &old_key_package),
            Err(Error::Crypto(CryptoError::Downgrade))
        ));
        assert!(s.ana.on_key_package(s.peer, &old_key_package).is_ok());
        let authority = authority_for(&s.owner);
        let renewed = CryptoDevice::new(
            &authority,
            &s.device.public_key(),
            &s.device.nostr_public_key(),
            2,
        )
        .unwrap();

        say_hello(&mut s.ana, s.peer, &renewed);
        s.ana
            .on_key_package(s.peer, &renewed.key_package().unwrap())
            .unwrap();

        assert!(s.ana.is_ready(&s.peer));
    }

    /// P31 (dg1): um `Hello` com certificado vivo de outra identidade não limpa a recusa do certificado
    /// rebaixado; o `KeyPackage` recusado continua mudo na mesma conexão.
    #[tokio::test]
    async fn a_live_hello_does_not_clear_the_downgraded_refusal() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let old_key_package = s.crypto.key_package().unwrap();
        assert!(matches!(
            s.ana.on_key_package(s.peer, &old_key_package),
            Err(Error::Crypto(CryptoError::Downgrade))
        ));
        let other = StandaloneIdentity::generate();
        let live = device_for(&other, &s.device);
        say_hello(&mut s.ana, s.peer, &live);

        let again = s.ana.on_key_package(s.peer, &old_key_package);

        assert!(
            again.is_ok(),
            "a recusa rebaixada não é limpa por outro certificado: {again:?}"
        );
        assert!(!s.ana.is_ready(&s.peer));
    }

    /// P31 (au): um `Hello` vivo de outra identidade também não limpa a recusa por revogação.
    #[tokio::test]
    async fn a_live_hello_does_not_clear_a_revoked_refusal() {
        let mut s = live_peer_with(false, false, None);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let old_key_package = s.crypto.key_package().unwrap();
        assert!(matches!(
            s.ana.on_key_package(s.peer, &old_key_package),
            Err(Error::Crypto(CryptoError::Revoked))
        ));
        let other = StandaloneIdentity::generate();
        let live = device_for(&other, &s.device);
        say_hello(&mut s.ana, s.peer, &live);

        let again = s.ana.on_key_package(s.peer, &old_key_package);

        assert!(
            again.is_ok(),
            "a recusa por revogação não é limpa por outro certificado: {again:?}"
        );
        assert!(!s.ana.is_ready(&s.peer));
    }

    /// P31 (dg1): com `Hello` v4 já aceito, um `KeyPackage` v3 atrasado não prende o `KeyPackage` v4
    /// válido do mesmo peer (a recusa é por certificado, não por Peer ID).
    #[tokio::test]
    async fn a_stale_downgraded_key_package_does_not_block_the_v4_one_after_a_v4_hello() {
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let authority = authority_for(&s.owner);
        let renewed = CryptoDevice::new(
            &authority,
            &s.device.public_key(),
            &s.device.nostr_public_key(),
            2,
        )
        .unwrap();
        say_hello(&mut s.ana, s.peer, &renewed);
        let stale = s.crypto.key_package().unwrap();
        assert!(matches!(
            s.ana.on_key_package(s.peer, &stale),
            Err(Error::Crypto(CryptoError::Downgrade))
        ));

        s.ana
            .on_key_package(s.peer, &renewed.key_package().unwrap())
            .unwrap();

        assert!(s.ana.is_ready(&s.peer));
    }

    /// P31 (dg5): o reenvio do `KeyPackage` (P25) não volta para o rebaixado depois que o trinco fecha, como
    /// já não volta para o revogado.
    #[tokio::test]
    async fn a_failed_key_package_is_not_resent_to_a_downgraded_peer() {
        for (downgraded, expected) in [(false, 2), (true, 1)] {
            let mut s = live_peer(true);
            say_hello(&mut s.ana, s.peer, &s.crypto);
            let id = *s
                .ana
                .handshake
                .iter()
                .find(|(_, envelope)| matches!(envelope, Envelope::KeyPackage(_)))
                .expect("premissa: o KeyPackage está em voo")
                .0;
            if downgraded {
                latch(&s);
            }

            fail_send(&mut s.ana, s.peer, id);

            assert_eq!(
                key_packages_sent_to(&s.ana, s.peer),
                expected,
                "downgraded={downgraded}"
            );
        }
    }

    /// P31 (dg5): o `Hello` do rebaixado (com ou sem certificado depois de lembrado) solta o `KeyPackage`
    /// guardado do peer.
    #[tokio::test]
    async fn a_refused_downgraded_hello_releases_what_was_waiting() {
        for with_certificate in [true, false] {
            let mut s = live_peer_with(true, false, None);
            if !with_certificate {
                say_hello(&mut s.ana, s.peer, &s.crypto);
            }
            latch(&s);
            s.ana.held_key_packages.insert(s.peer, vec![1]);

            if with_certificate {
                say_hello(&mut s.ana, s.peer, &s.crypto);
            } else {
                send_hellos(&mut s.ana, s.peer, 1);
            }

            assert!(
                !s.ana.held_key_packages.contains_key(&s.peer),
                "with_certificate={with_certificate}"
            );
        }
    }

    /// P31 (au), teto: com 65 peers revogados, 64 ficam mudos na repetição e o 65º é reavaliado (recusado de
    /// novo por `Revoked`), como antes do conjunto.
    #[tokio::test]
    async fn the_set_of_refused_peers_stops_growing_at_its_cap() {
        let cap = MAX_HELD_KEY_PACKAGES;
        let id_a = StandaloneIdentity::generate();
        let id_b = StandaloneIdentity::generate();
        let mut keys: Vec<DeviceKey> = (0..=cap + 1).map(|_| DeviceKey::generate()).collect();
        keys.sort_by_key(|key| key.peer_id());
        let (dev_a, others) = keys.split_first().unwrap();
        let mut ana = chat(&id_a, dev_a);
        let mut sent = Vec::new();
        for key in others {
            let bia =
                CryptoDevice::new(&id_b, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
            let tombstone = id_b.revoke_device(bia.certificate(), 2).unwrap();
            ana.device.store_revocation(&tombstone).unwrap();
            sent.push((key.peer_id(), bia.key_package().unwrap()));
        }
        assert_eq!(sent.len(), cap + 1, "premissa: um peer a mais que o teto");

        for (peer, key_package) in &sent {
            let first = ana.on_key_package(*peer, key_package).unwrap_err();
            assert!(matches!(first, Error::Crypto(CryptoError::Revoked)));
        }
        let silent = sent
            .iter()
            .filter(|(peer, key_package)| ana.on_key_package(*peer, key_package).is_ok())
            .count();

        assert_eq!(silent, cap, "peers mudos na repetição");
    }

    /// P31 (dg1), tetos: a recusa por rebaixamento para no teto de identidades por peer e no de peers; cheio,
    /// o `KeyPackage` v3 volta a ser avaliado e recusado (comportamento de antes do conjunto).
    #[tokio::test]
    async fn the_downgraded_refusals_stop_growing_at_their_caps() {
        // Teto de identidades por peer: o 9º v3 distinto da mesma identidade não entra.
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();
        let mut full = Vec::new();
        for _ in 0..MAX_REFUSED_DOWNGRADE_IDENTITIES {
            full.push(StandaloneIdentity::generate().id());
        }
        s.ana.refused_downgrade_packages.insert(s.peer, full);
        assert!(s.ana.on_key_package(s.peer, &key_package).is_err());
        assert!(
            !s.ana.refused_downgrade_packages[&s.peer].contains(&s.owner.id()),
            "teto por peer: a 9ª identidade não entra"
        );

        // Teto global de peers: com 64 peers já no mapa, o peer novo não ganha entrada.
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();
        for _ in 0..MAX_HELD_KEY_PACKAGES {
            s.ana
                .refused_downgrade_packages
                .insert(PeerId::random(), Vec::new());
        }
        assert_eq!(
            s.ana.refused_downgrade_packages.len(),
            MAX_HELD_KEY_PACKAGES,
            "premissa: mapa cheio"
        );
        assert!(s.ana.on_key_package(s.peer, &key_package).is_err());
        assert!(
            !s.ana.refused_downgrade_packages.contains_key(&s.peer),
            "teto global: o peer novo não entra"
        );

        // Peer já no mapa ganha identidade nova mesmo com o teto global cheio (o teto global é de peers).
        let mut s = live_peer_with(false, false, None);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();
        s.ana.refused_downgrade_packages.insert(s.peer, Vec::new());
        for _ in 1..MAX_HELD_KEY_PACKAGES {
            s.ana
                .refused_downgrade_packages
                .insert(PeerId::random(), Vec::new());
        }
        assert_eq!(
            s.ana.refused_downgrade_packages.len(),
            MAX_HELD_KEY_PACKAGES,
            "premissa: mapa cheio com o peer dentro"
        );
        assert!(s.ana.on_key_package(s.peer, &key_package).is_err());
        assert!(
            s.ana.refused_downgrade_packages[&s.peer].contains(&s.owner.id()),
            "o peer já presente ainda ganha a identidade nova"
        );
    }

    /// P31 (au): só a recusa por **revogação** silencia. Uma recusa por identidade errada pode ser retentativa
    /// legítima: o 2º envio é avaliado e recusado pelo mesmo motivo, não engolido.
    #[tokio::test]
    async fn a_wrong_identity_key_package_is_evaluated_every_time() {
        let (id_a, id_t, id_x) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let device_of = |identity: &StandaloneIdentity| {
            CryptoDevice::new(identity, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap()
        };
        let mut ana = chat(&id_a, &dev_a);
        ana.set_require_invite(true);
        ana.trust(id_t.id()).unwrap();
        ana.on_hello(
            dev_b.peer_id(),
            None,
            Some(device_of(&id_t).certificate().to_bytes()),
            None,
        )
        .unwrap();
        let wrong = device_of(&id_x).key_package().unwrap();

        for round in 1..=2 {
            let err = ana.on_key_package(dev_b.peer_id(), &wrong).unwrap_err();
            assert!(
                matches!(err, Error::Crypto(CryptoError::UnexpectedIdentity)),
                "envio {round}: {err:?}"
            );
        }
    }

    /// Ana com o MAIOR Peer ID (é ela quem responde `Hello` com `KeyPackage`) e `n` peers menores que ela.
    fn ana_above(n: usize) -> (Chat, Vec<PeerId>) {
        let mut keys: Vec<DeviceKey> = (0..=n).map(|_| DeviceKey::generate()).collect();
        keys.sort_by_key(|key| key.peer_id());
        let dev_a = keys.pop().unwrap();
        let peers = keys.iter().map(|key| key.peer_id()).collect();
        (chat(&StandaloneIdentity::generate(), &dev_a), peers)
    }

    /// Quantos `KeyPackage` a Ana enviou a `peer` (lidos do que o `transmit` registrou).
    fn key_packages_sent_to(ana: &Chat, peer: PeerId) -> usize {
        ana.transmitted
            .iter()
            .filter(|(to, data)| {
                *to == peer && matches!(Envelope::decode(data), Ok(Envelope::KeyPackage(_)))
            })
            .count()
    }

    fn send_hellos(ana: &mut Chat, peer: PeerId, times: usize) {
        for _ in 0..times {
            ana.on_hello(peer, None, None, None).unwrap();
        }
    }

    /// P31 (au), lado `Hello`: um peer sem conversa que repete o `Hello` não faz Ana gerar (e gravar no banco)
    /// um `KeyPackage` por `Hello`. Saem os 8 primeiros (o pior caso legítimo é ~4) e o resto é ignorado.
    #[tokio::test]
    async fn twenty_hellos_make_exactly_eight_key_packages() {
        let (mut ana, peers) = ana_above(1);

        send_hellos(&mut ana, peers[0], 20);

        assert_eq!(key_packages_sent_to(&ana, peers[0]), 8);
    }

    /// P31 (au), controle: o 1º `Hello` recebe o `KeyPackage` (o teto não corta o caminho normal).
    #[tokio::test]
    async fn the_first_hello_gets_a_key_package() {
        let (mut ana, peers) = ana_above(1);

        send_hellos(&mut ana, peers[0], 1);

        assert_eq!(key_packages_sent_to(&ana, peers[0]), 1);
    }

    /// P31 (au4): falha de storage ao gerar o `KeyPackage` não gasta uma das 8 tentativas do peer.
    /// `openmls_key_packages` quebrado faz os 8 `Hello` falharem; restaurado o store, os 8 seguintes
    /// recebem `KeyPackage` e o 9º é ignorado (o teto continua 8).
    #[tokio::test]
    async fn a_key_package_storage_failure_does_not_spend_the_hello_budget() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(false, true, Some(&db));
        break_key_package_store(&db);

        for round in 1..=MAX_HELLO_KEY_PACKAGES {
            let err = s.ana.on_hello(s.peer, None, None, None).unwrap_err();
            assert!(
                matches!(err, Error::Crypto(CryptoError::Mls(_))),
                "rodada {round}: {err:?}"
            );
        }
        assert!(
            !s.ana.key_packages_sent.contains_key(&s.peer),
            "premissa: a falha não criou entrada no mapa"
        );
        assert_eq!(
            key_packages_sent_to(&s.ana, s.peer),
            0,
            "premissa: nada saiu com o store quebrado"
        );

        restore_key_package_store(&db);
        send_hellos(&mut s.ana, s.peer, usize::from(MAX_HELLO_KEY_PACKAGES) + 1);

        assert_eq!(
            key_packages_sent_to(&s.ana, s.peer),
            usize::from(MAX_HELLO_KEY_PACKAGES)
        );
    }

    /// P31 (au4): quebra só a gravação de `KeyPackage` no store do MLS (o `key_package()` do openmls
    /// grava a chave privada da invocação antes de devolver os bytes).
    fn break_key_package_store(db: &Path) {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER openmls_key_packages_broken BEFORE INSERT ON openmls_key_packages
             BEGIN SELECT RAISE(ABORT, 'broken'); END;",
        )
        .unwrap();
    }

    fn restore_key_package_store(db: &Path) {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch("DROP TRIGGER openmls_key_packages_broken;")
            .unwrap();
    }

    /// Ana (maior Peer ID, aceita a identidade `owner`) e o `Hello` do device menor `peer`, com o certificado
    /// de `owner` (em bytes). Com `revoked`, Ana já tem o tombstone desse certificado (premissa conferida).
    fn ana_and_hello_certificate(require_invite: bool, revoked: bool) -> (Chat, PeerId, Vec<u8>) {
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_b, dev_a] = keys;
        let mut ana = chat(&id_a, &dev_a);
        ana.set_require_invite(require_invite);
        ana.trust(owner.id()).unwrap();
        let device =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap();
        let certificate = device.certificate();
        assert_eq!(certificate.network_peer_id(), dev_b.peer_id());
        if revoked {
            let revocation = owner.revoke_device(certificate, 2).unwrap();
            ana.device.store_revocation(&revocation).unwrap();
        }
        assert_eq!(ana.is_revoked(certificate).unwrap(), revoked, "premissa");
        (ana, dev_b.peer_id(), certificate.to_bytes())
    }

    /// P31 (au3): um `Hello` com o certificado de um device revogado (de uma identidade aceita, com o portão
    /// ligado) não faz Ana gerar `KeyPackage` nenhum.
    #[tokio::test]
    async fn a_hello_from_a_revoked_device_gets_no_key_package() {
        let (mut ana, peer, certificate) = ana_and_hello_certificate(true, true);

        ana.on_hello(peer, None, Some(certificate), None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 0);
    }

    /// P31 (au3), controle: o mesmo `Hello` com o certificado ainda vivo recebe o `KeyPackage`.
    #[tokio::test]
    async fn a_hello_from_a_live_device_of_the_same_identity_gets_a_key_package() {
        let (mut ana, peer, certificate) = ana_and_hello_certificate(true, false);

        ana.on_hello(peer, None, Some(certificate), None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 1);
    }

    /// P31 (au3): a recusa do `Hello` COM certificado revogado não depende do portão. Com `require_invite`
    /// desligado (o portão não recusaria por "sem identidade"), o device revogado também não recebe
    /// `KeyPackage`. Na mesma conexão do certificado está fechado (P31 au5 b). Listado e `expected` estão
    /// fechados (P31 au5 c, d), exceto o peer em recuperação (P9 c), que mantém o pino até `RECOVERING_TTL`.
    #[tokio::test]
    async fn a_hello_from_a_revoked_device_gets_no_key_package_with_the_gate_off() {
        let (mut ana, peer, certificate) = ana_and_hello_certificate(false, true);

        ana.on_hello(peer, None, Some(certificate), None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 0);
    }

    /// Ana (maior Peer ID) e um device da MESMA identidade (`owner`), `crypto` do device `peer` (menor
    /// Peer ID), com `revoked` já gravado como tombstone local da própria identidade.
    struct OwnPeer {
        ana: Chat,
        owner: StandaloneIdentity,
        crypto: CryptoDevice,
        peer: PeerId,
    }

    fn own_peer(require_invite: bool) -> OwnPeer {
        let owner = StandaloneIdentity::generate();
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_b, dev_a] = keys;
        let mut ana = chat(&owner, &dev_a);
        ana.set_require_invite(require_invite);
        let crypto =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap();
        OwnPeer {
            ana,
            owner,
            crypto,
            peer: dev_b.peer_id(),
        }
    }

    fn revoke_own(s: &mut OwnPeer) {
        let revocation = s.owner.revoke_device(s.crypto.certificate(), 2).unwrap();
        s.ana.device.store_revocation(&revocation).unwrap();
        assert!(
            s.ana.is_revoked(s.crypto.certificate()).unwrap(),
            "premissa"
        );
    }

    /// P31 (au5 a): um device revogado da própria identidade, sem certificado no `Hello` e desconhecido,
    /// não recebe `KeyPackage` com o portão desligado: o tombstone da própria identidade é conferido pela
    /// chave de rede (não precisa de certificado conhecido).
    #[tokio::test]
    async fn a_hello_without_certificate_from_a_revoked_own_device_gets_no_key_package_with_the_gate_off()
     {
        let mut s = own_peer(false);
        revoke_own(&mut s);
        assert!(!s.ana.knows(&s.peer), "premissa: device desconhecido");
        assert!(
            !s.ana.known_peer_certificates.contains_key(&s.peer),
            "premissa: sem certificado conhecido"
        );

        s.ana.on_hello(s.peer, None, None, None).unwrap();

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
        assert_eq!(
            not_admitted(&events(&mut s.ana), s.peer),
            0,
            "recusa em silêncio"
        );
    }

    /// P31 (au5 a): a recusa do device revogado sem certificado também é silenciosa com o portão ligado
    /// (não gera `NotAdmitted`, como o certificado revogado da au3).
    #[tokio::test]
    async fn a_hello_without_certificate_from_a_revoked_own_device_stays_silent_with_the_gate_on() {
        let mut s = own_peer(true);
        revoke_own(&mut s);
        assert!(!s.ana.knows(&s.peer), "premissa: device desconhecido");

        s.ana.on_hello(s.peer, None, None, None).unwrap();

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
        assert_eq!(
            not_admitted(&events(&mut s.ana), s.peer),
            0,
            "sem NotAdmitted com o portão ligado"
        );
    }

    /// P31 (au5 a): o device revogado da própria identidade que é conhecido (`dialed`, ato do dono) segue
    /// recebendo `KeyPackage` sem certificado; a recusa é só para peer desconhecido.
    #[tokio::test]
    async fn a_revoked_own_device_known_by_dial_gets_a_key_package_without_certificate() {
        let mut s = own_peer(false);
        revoke_own(&mut s);
        s.ana.dialed.insert(s.peer);
        assert!(s.ana.knows(&s.peer), "premissa: device conhecido por dial");

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// P31 (au5 a): um device revogado que Ana conhece pelo certificado (de uma conexão anterior) e volta
    /// numa conexão nova sem certificado também não recebe `KeyPackage`; o certificado aceito é guardado
    /// para conferir o tombstone com a chave completa.
    #[tokio::test]
    async fn a_hello_without_certificate_after_revocation_of_a_known_contact_device_gets_no_new_key_package()
     {
        let mut s = live_peer_with(false, true, None);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1, "premissa");
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        s.ana.handle(NodeEvent::PeerDisconnected(s.peer));
        assert!(
            !s.ana.hello_certificate.contains_key(&s.peer),
            "premissa: conexão nova"
        );
        assert!(
            s.ana.known_peer_certificates.contains_key(&s.peer),
            "premissa: certificado conhecido"
        );

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// P31 (au5 a): a conversa pronta guarda o certificado do peer, para reconhecer um tombstone dele depois.
    #[tokio::test]
    async fn ready_remembers_the_peers_certificate() {
        let mut s = live_peer_with(false, false, None);
        let key_package = s.crypto.key_package().unwrap();

        s.ana.on_key_package(s.peer, &key_package).unwrap();

        assert!(s.ana.is_ready(&s.peer), "premissa");
        assert!(s.ana.known_peer_certificates.contains_key(&s.peer));
    }

    /// P31 (au5 a): o certificado do peer também é guardado ao carregar a conversa no `Chat::open`; se o
    /// tombstone chegou com o processo fechado e derrubou a conversa na reabertura, o `Hello` sem certificado
    /// do revogado continua recusado.
    #[tokio::test]
    async fn a_revoked_contact_device_from_a_reopened_conversation_is_refused_without_certificate()
    {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.db");
        let bia_id = StandaloneIdentity::generate();
        let (bia_device, owner, owner_device) = loop {
            let bia_device = DeviceKey::generate();
            let owner = StandaloneIdentity::generate();
            let owner_device = DeviceKey::generate();
            if bia_device.peer_id() > owner_device.peer_id() {
                break (bia_device, owner, owner_device);
            }
        };
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        let mut chat = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();
        let (peer, _raw, invite) = add_device_with_key_and_invite(&mut chat, &owner, &owner_device);
        let group_id = chat.conversations.get(&peer).unwrap().id();
        chat.device.remember(&peer.to_string(), &group_id).unwrap();
        drop(chat);
        let crypto = CryptoDevice::open(
            &bia_id,
            &bia_device.public_key(),
            &bia_device.nostr_public_key(),
            &db,
            1,
            None,
        )
        .unwrap();
        let revocation = owner.revoke_device(invite.certificate(), 2).unwrap();
        crypto.store_revocation(&revocation).unwrap();
        drop(crypto);

        let mut reopened = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();

        assert!(
            reopened.peer_id() > peer,
            "premissa: Ana responde KeyPackage"
        );
        assert!(!reopened.is_ready(&peer), "premissa: conversa derrubada");
        assert!(
            reopened.known_peer_certificates.contains_key(&peer),
            "premissa: certificado guardado no open"
        );
        reopened.on_hello(peer, None, None, None).unwrap();
        assert_eq!(key_packages_sent_to(&reopened, peer), 0);
    }

    /// P31 (au5 a): um certificado conhecido **vivo** (sem tombstone) recebe `KeyPackage` quando o peer
    /// volta sem certificado; o ramo `known_peer_certificates` não é só de recusa.
    #[tokio::test]
    async fn a_live_known_certificate_gets_a_key_package_without_certificate() {
        let mut s = live_peer_with(false, true, None);
        assert!(!s.ana.knows(&s.peer), "premissa: desconhecido");
        say_hello(&mut s.ana, s.peer, &s.crypto);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1, "premissa");
        s.ana.handle(NodeEvent::PeerDisconnected(s.peer));
        assert!(!s.ana.hello_certificate.contains_key(&s.peer), "premissa");
        assert!(
            s.ana.known_peer_certificates.contains_key(&s.peer),
            "premissa: certificado conhecido"
        );

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2);
    }

    /// P31 (au5 a): um device de contato revogado e re-certificado (certificado vivo novo, mesma chave de
    /// rede) com o `Hello` vivo atualiza o certificado conhecido; após desconectar, o `Hello` sem
    /// certificado volta a receber `KeyPackage`.
    #[tokio::test]
    async fn a_recertified_known_device_updates_the_known_certificate_and_is_admitted_without_certificate()
     {
        let mut s = live_peer_with(false, true, None);
        assert!(!s.ana.knows(&s.peer), "premissa: desconhecido");
        say_hello(&mut s.ana, s.peer, &s.crypto);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let renewed = device_for(&s.owner, &s.device);
        assert_ne!(renewed.certificate(), s.crypto.certificate(), "premissa");
        assert!(
            !s.ana.is_revoked(renewed.certificate()).unwrap(),
            "premissa"
        );
        say_hello(&mut s.ana, s.peer, &renewed);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2, "premissa");
        s.ana.handle(NodeEvent::PeerDisconnected(s.peer));
        assert!(!s.ana.hello_certificate.contains_key(&s.peer), "premissa");

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 3);
    }

    /// P31 (au5 a): `known_peer_certificates` para no teto; um peer novo não ganha vaga (o certificado
    /// continua só em `hello_certificate` naquela conexão).
    #[tokio::test]
    async fn known_peer_certificates_stops_growing_at_the_cap() {
        let (mut ana, live, _peer) = ana_with_a_recertified_device(false);
        let new_peer = DeviceKey::generate().peer_id();
        while ana.known_peer_certificates.len() < MAX_HELD_KEY_PACKAGES {
            let filler = DeviceKey::generate().peer_id();
            if filler != new_peer && !ana.known_peer_certificates.contains_key(&filler) {
                ana.known_peer_certificates
                    .insert(filler, live.certificate().clone());
            }
        }
        assert!(
            !ana.known_peer_certificates.contains_key(&new_peer),
            "premissa"
        );

        ana.remember_known_certificate(new_peer, live.certificate().clone());

        assert!(!ana.known_peer_certificates.contains_key(&new_peer));
    }

    /// P31 (au5 a) / P18 (d): com pedido pendente, um 2º `Hello` com outro certificado vivo do mesmo Peer ID
    /// não troca o certificado que o dono viu, nem em `hello_certificate` nem no mapa de conhecidos.
    #[tokio::test]
    async fn a_pending_request_does_not_replace_the_known_certificate() {
        let mut s = live_peer(true);
        make_pending(&mut s);
        let original = s.crypto.certificate().clone();
        assert_eq!(
            s.ana.hello_certificate.get(&s.peer),
            Some(&original),
            "premissa"
        );
        let other = StandaloneIdentity::generate();
        let signing = DeviceKey::generate();
        let replacement = other
            .authorize_device(
                &signing.public_key(),
                &s.device.public_key(),
                &signing.nostr_public_key(),
                1,
            )
            .unwrap();

        s.ana
            .on_hello(s.peer, None, Some(replacement.to_bytes()), None)
            .unwrap();

        assert_eq!(s.ana.hello_certificate.get(&s.peer), Some(&original));
        assert_eq!(s.ana.known_peer_certificates.get(&s.peer), Some(&original));
    }

    /// Controle de (au5 a): um `Hello` sem certificado de uma chave de rede sem tombstone continua recebendo
    /// `KeyPackage` com o portão desligado.
    #[tokio::test]
    async fn a_hello_without_certificate_from_a_device_without_a_tombstone_gets_a_key_package_with_the_gate_off()
     {
        let (mut ana, peer, _) = ana_and_hello_certificate(false, false);

        ana.on_hello(peer, None, None, None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 1);
    }

    /// P31 (au5 a), anti-envenenamento: um contato confiável pode assinar um tombstone da identidade dele com
    /// a chave de rede de um terceiro (a emissão não prova posse da chave de rede). Esse tombstone não pode
    /// negar o `Hello` sem certificado do terceiro, de outra identidade.
    #[tokio::test]
    async fn a_trusted_contacts_tombstone_for_another_network_key_does_not_block_the_hello() {
        let (id_a, mallory) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [victim, dev_a] = keys;
        let mut ana = chat(&id_a, &dev_a);
        ana.trust(mallory.id()).unwrap();
        let signing = DeviceKey::generate();
        let forged = mallory
            .authorize_device(
                &signing.public_key(),
                &victim.public_key(),
                &signing.nostr_public_key(),
                1,
            )
            .unwrap();
        let revocation = mallory.revoke_device(&forged, 2).unwrap();
        ana.on_revocation(PeerId::random(), &revocation).unwrap();
        assert!(
            ana.is_revoked(&forged).unwrap(),
            "premissa: tombstone aceito"
        );

        send_hellos(&mut ana, victim.peer_id(), 1);

        assert_eq!(key_packages_sent_to(&ana, victim.peer_id()), 1);
    }

    /// Ana (maior Peer ID, aceita `owner`) com o tombstone de um device `owner` cuja chave de rede é `peer`,
    /// e o mesmo device re-certificado (outro `signing_key`, mesma chave de rede). Devolve também o
    /// `CryptoDevice` vivo novo (premissas conferidas).
    fn ana_with_a_recertified_device(require_invite: bool) -> (Chat, CryptoDevice, PeerId) {
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_b, dev_a] = keys;
        let mut ana = chat(&id_a, &dev_a);
        ana.set_require_invite(require_invite);
        ana.trust(owner.id()).unwrap();
        let old =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap();
        let revocation = owner.revoke_device(old.certificate(), 2).unwrap();
        ana.device.store_revocation(&revocation).unwrap();
        let live =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 3).unwrap();
        let peer = dev_b.peer_id();
        assert_eq!(live.certificate().network_peer_id(), peer);
        assert_eq!(old.certificate().network_peer_id(), peer, "premissa");
        assert_ne!(old.certificate(), live.certificate(), "premissa: cert novo");
        assert!(ana.is_revoked(old.certificate()).unwrap(), "premissa");
        assert!(!ana.is_revoked(live.certificate()).unwrap(), "premissa");
        (ana, live, peer)
    }

    /// Controla (au5 a): um device re-certificado com a mesma chave de rede continua admitido quando
    /// apresenta o certificado vivo, mesmo havendo tombstone do certificado antigo.
    #[tokio::test]
    async fn a_recertified_device_gets_a_key_package_when_it_presents_its_live_certificate() {
        let (mut ana, live, peer) = ana_with_a_recertified_device(false);
        let certificate = live.certificate().to_bytes();

        ana.on_hello(peer, None, Some(certificate), None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 1);
    }

    /// Controla (au5 a): com os dois mapas cheios (64+64), o `Hello` que **traz** certificado vivo de um
    /// device da própria identidade re-certificado (tombstone da chave de rede) é aceito como certificado
    /// apresentado nesta mensagem e recebe `KeyPackage`, mesmo sem vaga para guardá-lo.
    #[tokio::test]
    async fn a_recertified_device_with_both_certificate_maps_full_still_gets_a_key_package() {
        let owner = StandaloneIdentity::generate();
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_b, dev_a] = keys;
        let mut ana = chat(&owner, &dev_a);
        let old =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 1).unwrap();
        let revocation = owner.revoke_device(old.certificate(), 2).unwrap();
        ana.device.store_revocation(&revocation).unwrap();
        let live =
            CryptoDevice::new(&owner, &dev_b.public_key(), &dev_b.nostr_public_key(), 3).unwrap();
        let peer = dev_b.peer_id();
        assert!(!ana.is_revoked(live.certificate()).unwrap(), "premissa");
        while ana.hello_certificate.len() < MAX_HELD_KEY_PACKAGES {
            let filler = DeviceKey::generate().peer_id();
            if filler != peer && !ana.hello_certificate.contains_key(&filler) {
                ana.hello_certificate
                    .insert(filler, live.certificate().clone());
            }
        }
        while ana.known_peer_certificates.len() < MAX_HELD_KEY_PACKAGES {
            let filler = DeviceKey::generate().peer_id();
            if filler != peer && !ana.known_peer_certificates.contains_key(&filler) {
                ana.known_peer_certificates
                    .insert(filler, live.certificate().clone());
            }
        }
        assert!(!ana.hello_certificate.contains_key(&peer), "premissa");
        assert!(!ana.known_peer_certificates.contains_key(&peer), "premissa");
        let certificate = live.certificate().to_bytes();

        ana.on_hello(peer, None, Some(certificate), None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 1);
    }

    /// Controla (au5 a): um device re-certificado que já é conhecido (na `household`) recebe `KeyPackage` com
    /// o portão desligado mesmo mandando `Hello` sem certificado; o tombstone da chave de rede antiga não o
    /// recusa.
    #[tokio::test]
    async fn a_recertified_device_known_in_the_household_gets_a_key_package_without_certificate() {
        let (mut ana, live, peer) = ana_with_a_recertified_device(false);
        ana.household
            .insert(peer, Invite::new(live.certificate().clone(), Vec::new()));
        assert!(ana.knows(&peer), "premissa: device conhecido");

        ana.on_hello(peer, None, None, None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, peer), 1);
    }

    /// P31 (au5 b): Ana, que aceita `owner`, e o device `peer` de `owner`, já conectado. `crypto` é o
    /// `CryptoDevice` dele (certificado, `KeyPackage` e convite).
    struct LivePeer {
        ana: Chat,
        owner: StandaloneIdentity,
        device: DeviceKey,
        crypto: CryptoDevice,
        peer: PeerId,
    }

    /// `ana_higher`: Ana com o maior Peer ID (ela responde `Hello` com `KeyPackage` e recebe o `Welcome`);
    /// senão é ela quem roda `on_key_package`. Com `db`, o `Chat` dela é aberto nesse arquivo.
    fn live_peer_with(gate: bool, ana_higher: bool, db: Option<&Path>) -> LivePeer {
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [low, high] = keys;
        let (dev_a, device) = if ana_higher { (high, low) } else { (low, high) };
        let mut ana = match db {
            None => chat(&id_a, &dev_a),
            Some(db) => Chat::open(
                &id_a,
                &dev_a,
                NodeConfig {
                    mdns: false,
                    ..Default::default()
                },
                db,
                None,
            )
            .unwrap(),
        };
        ana.set_require_invite(gate);
        ana.trust(owner.id()).unwrap();
        let crypto = device_for(&owner, &device);
        let peer = device.peer_id();
        ana.connected.insert(peer);
        LivePeer {
            ana,
            owner,
            device,
            crypto,
            peer,
        }
    }

    fn live_peer(gate: bool) -> LivePeer {
        live_peer_with(gate, true, None)
    }

    fn device_for(owner: &StandaloneIdentity, device: &DeviceKey) -> CryptoDevice {
        CryptoDevice::new(owner, &device.public_key(), &device.nostr_public_key(), 1).unwrap()
    }

    fn say_hello(ana: &mut Chat, peer: PeerId, crypto: &CryptoDevice) {
        let certificate = crypto.certificate().to_bytes();
        ana.on_hello(peer, None, Some(certificate), None).unwrap();
    }

    /// Tombstone do certificado de `crypto`, pelo caminho de recepção (`on_revocation`).
    fn revoke_live(ana: &mut Chat, owner: &StandaloneIdentity, crypto: &CryptoDevice) {
        let revocation = owner.revoke_device(crypto.certificate(), 2).unwrap();
        ana.on_revocation(PeerId::random(), &revocation).unwrap();
        assert!(ana.is_revoked(crypto.certificate()).unwrap(), "premissa");
    }

    /// `Hello` vivo (sai 1 `KeyPackage`) e depois o tombstone desse certificado.
    fn hello_then_revoke(s: &mut LivePeer) {
        say_hello(&mut s.ana, s.peer, &s.crypto);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1, "premissa");
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
    }

    /// Aprovação ligada e a identidade do peer não aceita: o `Hello` com token vira pedido pendente.
    fn make_pending(s: &mut LivePeer) {
        s.ana.set_require_approval(true);
        s.ana.untrust(&s.owner.id()).unwrap();
        let link = s
            .ana
            .invite_link(vec![], Duration::from_secs(3600))
            .unwrap();
        let token = Invite::from_link(&link).unwrap().token();
        let certificate = s.crypto.certificate().to_bytes();
        s.ana
            .on_hello(s.peer, token, Some(certificate), None)
            .unwrap();
        assert_eq!(s.ana.pending_approvals().len(), 1, "premissa");
    }

    fn break_revocation_store(db: &Path) {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch(
            "DROP TABLE kin_revocations; CREATE TABLE kin_revocations (broken INTEGER);",
        )
        .unwrap();
    }

    /// P31 (au5 b): o `Hello` vivo anterior ao tombstone não vale mais; um `Hello` sem certificado depois
    /// não recebe `KeyPackage`.
    #[tokio::test]
    async fn a_revocation_after_a_hello_stops_the_key_package_with_the_gate_on() {
        let mut s = live_peer(true);
        hello_then_revoke(&mut s);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    #[tokio::test]
    async fn a_revocation_after_a_hello_stops_the_key_package_with_the_gate_off() {
        let mut s = live_peer(false);
        hello_then_revoke(&mut s);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// P31 (au5 b): vale também contra o `dialed`, que sozinho admite.
    #[tokio::test]
    async fn a_revocation_after_a_hello_beats_the_dialed_permission() {
        let mut s = live_peer(true);
        s.ana.dialed.insert(s.peer);
        hello_then_revoke(&mut s);
        s.ana.untrust(&s.owner.id()).unwrap();

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// Controle: sem tombstone, o 2º `Hello` recebe o 2º `KeyPackage`.
    #[tokio::test]
    async fn a_second_hello_without_a_revocation_gets_a_key_package() {
        let mut s = live_peer(true);
        say_hello(&mut s.ana, s.peer, &s.crypto);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2);
    }

    /// Controle: o tombstone de OUTRO device da mesma identidade não atinge este.
    #[tokio::test]
    async fn a_revocation_of_another_device_keeps_the_key_package() {
        let mut s = live_peer(true);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let other = device_for(&s.owner, &DeviceKey::generate());
        revoke_live(&mut s.ana, &s.owner, &other);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2);
    }

    /// P31 (au5 b): um certificado novo e vivo do mesmo device volta a admitir.
    #[tokio::test]
    async fn a_new_live_certificate_after_the_revocation_is_admitted() {
        let mut s = live_peer(true);
        hello_then_revoke(&mut s);
        send_hellos(&mut s.ana, s.peer, 1);
        let before = key_packages_sent_to(&s.ana, s.peer);
        let renewed = device_for(&s.owner, &s.device);

        say_hello(&mut s.ana, s.peer, &renewed);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), before + 1);
    }

    /// P31 (au5 b), falha fechada: store de tombstones ilegível depois do `Hello` sobe erro e nada sai.
    #[tokio::test]
    async fn an_unreadable_revocation_store_after_a_hello_sends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        say_hello(&mut s.ana, s.peer, &s.crypto);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1, "premissa");
        break_revocation_store(&db);

        let second = s.ana.on_hello(s.peer, None, None, None);

        assert!(second.is_err(), "{second:?}");
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// P31 (au5 b): o revogado não vira pedido de entrada.
    #[tokio::test]
    async fn a_revoked_hello_certificate_raises_no_admission_request() {
        let mut s = live_peer(true);
        s.ana.set_require_approval(true);
        let link = s
            .ana
            .invite_link(vec![], Duration::from_secs(3600))
            .unwrap();
        let token = Invite::from_link(&link).unwrap().token();
        hello_then_revoke(&mut s);
        s.ana.untrust(&s.owner.id()).unwrap();

        s.ana.on_hello(s.peer, token, None, None).unwrap();

        assert!(s.ana.pending_approvals().is_empty());
    }

    /// P31 (au5 b): nem gera `NotAdmitted`, cujo texto manda convidar o peer.
    #[tokio::test]
    async fn a_revoked_hello_certificate_raises_no_not_admitted_notice() {
        let mut s = live_peer(true);
        hello_then_revoke(&mut s);
        s.ana.untrust(&s.owner.id()).unwrap();
        events(&mut s.ana);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(not_admitted(&events(&mut s.ana), s.peer), 0);
    }

    /// P31 (au5 b): o certificado que já chega revogado também é lembrado na conexão.
    #[tokio::test]
    async fn a_certificate_revoked_before_the_hello_is_remembered() {
        let mut s = live_peer(false);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        say_hello(&mut s.ana, s.peer, &s.crypto);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
    }

    /// P31 (au5 b): o revogado que chega não apaga o certificado vivo já apresentado.
    #[tokio::test]
    async fn a_revoked_certificate_does_not_replace_the_live_one() {
        let mut s = live_peer(true);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let old = device_for(&s.owner, &s.device);
        revoke_live(&mut s.ana, &s.owner, &old);
        say_hello(&mut s.ana, s.peer, &old);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2);
    }

    /// P31 (au5 b): a conversa que nasceu nesta conexão apagou o certificado; o tombstone que a derruba o
    /// repõe.
    #[tokio::test]
    async fn a_conversation_dropped_by_revocation_leaves_the_peer_refused() {
        let mut s = live_peer(false);
        let mut theirs = Conversation::create(&s.crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let ours =
            Conversation::join(&s.ana.device, &invite.welcome, &Expected::default()).unwrap();
        s.ana.conversations.insert(s.peer, ours);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        assert!(!s.ana.conversations.contains_key(&s.peer), "premissa");

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
    }

    /// P31 (au5 b): o pedido pendente e o `KeyPackage` guardado do revogado saem na varredura.
    #[tokio::test]
    async fn a_revocation_drops_the_pending_request_and_the_held_key_package() {
        let mut s = live_peer_with(true, false, None);
        make_pending(&mut s);
        s.ana.on_key_package(s.peer, &[1, 2, 3]).unwrap();
        assert!(s.ana.held_key_packages.contains_key(&s.peer), "premissa");
        s.ana.trust(s.owner.id()).unwrap();

        revoke_live(&mut s.ana, &s.owner, &s.crypto);

        assert!(s.ana.pending_approvals().is_empty());
        assert!(!s.ana.held_key_packages.contains_key(&s.peer));
    }

    /// P31 (au5 b): sem a varredura, o `approve` ainda pergunta antes de agir.
    #[tokio::test]
    async fn approving_a_revoked_request_approves_nothing() {
        let mut s = live_peer(true);
        make_pending(&mut s);
        let revocation = s.owner.revoke_device(s.crypto.certificate(), 2).unwrap();
        s.ana.device.store_revocation(&revocation).unwrap();

        let approved = s.ana.approve(s.peer).unwrap();

        assert!(!approved);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
    }

    /// P31 (au5 b): store ilegível no `approve` sobe erro e não consome o pedido.
    #[tokio::test]
    async fn an_unreadable_revocation_store_keeps_the_pending_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        make_pending(&mut s);
        break_revocation_store(&db);

        let approved = s.ana.approve(s.peer);

        assert!(approved.is_err(), "{approved:?}");
        assert_eq!(s.ana.pending_approvals().len(), 1);
    }

    /// P31 (au5 b): aprovado e depois revogado, um certificado novo e vivo ainda entra no lugar.
    #[tokio::test]
    async fn an_approval_of_a_revoked_certificate_does_not_pin_it() {
        let mut s = live_peer(true);
        make_pending(&mut s);
        assert!(s.ana.approve(s.peer).unwrap(), "premissa");
        s.ana.trust(s.owner.id()).unwrap();
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let before = key_packages_sent_to(&s.ana, s.peer);
        let renewed = device_for(&s.owner, &s.device);

        say_hello(&mut s.ana, s.peer, &renewed);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), before + 1);
    }

    /// P31 (au5 b): a falha de envio não reenvia o `KeyPackage` ao revogado. O controle mostra que sem o
    /// tombstone ele é reenviado.
    #[tokio::test]
    async fn a_failed_key_package_is_not_resent_to_a_revoked_peer() {
        for (revoked, expected) in [(false, 2), (true, 1)] {
            let mut s = live_peer(true);
            say_hello(&mut s.ana, s.peer, &s.crypto);
            let id = *s
                .ana
                .handshake
                .iter()
                .find(|(_, envelope)| matches!(envelope, Envelope::KeyPackage(_)))
                .expect("premissa: o KeyPackage está em voo")
                .0;
            if revoked {
                revoke_live(&mut s.ana, &s.owner, &s.crypto);
            }

            fail_send(&mut s.ana, s.peer, id);

            assert_eq!(
                key_packages_sent_to(&s.ana, s.peer),
                expected,
                "revoked={revoked}"
            );
        }
    }

    /// P31 (au5 a): um `KeyPackage` em voo a um peer sem certificado não é reenviado depois que o tombstone
    /// da própria identidade da qual a chave de rede faz parte chega.
    #[tokio::test]
    async fn a_failed_key_package_is_not_resent_to_a_revoked_own_device_after_the_tombstone() {
        let mut s = own_peer(false);
        s.ana.connected.insert(s.peer);
        send_hellos(&mut s.ana, s.peer, 1);
        let id = *s
            .ana
            .handshake
            .iter()
            .find(|(_, envelope)| matches!(envelope, Envelope::KeyPackage(_)))
            .expect("premissa: o KeyPackage está em voo")
            .0;
        let revocation = s.owner.revoke_device(s.crypto.certificate(), 2).unwrap();
        s.ana.on_revocation(PeerId::random(), &revocation).unwrap();
        assert!(
            s.ana.is_revoked(s.crypto.certificate()).unwrap(),
            "premissa"
        );

        fail_send(&mut s.ana, s.peer, id);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
    }

    /// P31 (au5 b), lado de menor Peer ID: o `KeyPackage` do revogado é descartado, sem conversa, sem vaga
    /// ocupada e sem deixar o `lost_state`.
    #[tokio::test]
    async fn a_key_package_after_the_revocation_is_discarded() {
        let mut s = live_peer_with(true, false, None);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        s.ana.lost_state.insert(s.peer);
        s.ana.held_key_packages.insert(s.peer, vec![1]);
        let key_package = s.crypto.key_package().unwrap();

        let result = s.ana.on_key_package(s.peer, &key_package);

        assert!(result.is_ok(), "{result:?}");
        assert!(!s.ana.is_ready(&s.peer));
        assert!(!s.ana.held_key_packages.contains_key(&s.peer));
        assert!(!s.ana.lost_state.contains(&s.peer));
    }

    /// Grava o tombstone do certificado de `crypto` direto no store, sem a varredura.
    fn store_tombstone(ana: &mut Chat, owner: &StandaloneIdentity, crypto: &CryptoDevice) {
        let revocation = owner.revoke_device(crypto.certificate(), 2).unwrap();
        ana.device.store_revocation(&revocation).unwrap();
    }

    /// P31 (au5 b): o `Hello` recusado por revogação (com o certificado ou sem ele) solta o `KeyPackage`
    /// guardado do peer.
    #[tokio::test]
    async fn a_refused_revoked_hello_releases_what_was_waiting() {
        for with_certificate in [true, false] {
            let mut s = live_peer_with(true, false, None);
            if !with_certificate {
                say_hello(&mut s.ana, s.peer, &s.crypto);
            }
            store_tombstone(&mut s.ana, &s.owner, &s.crypto);
            s.ana.held_key_packages.insert(s.peer, vec![1]);

            if with_certificate {
                say_hello(&mut s.ana, s.peer, &s.crypto);
            } else {
                send_hellos(&mut s.ana, s.peer, 1);
            }

            assert!(
                !s.ana.held_key_packages.contains_key(&s.peer),
                "with_certificate={with_certificate}"
            );
        }
    }

    /// P31 (au5 b), com conversa viva: o `Hello` revogado que diz "não tenho conversa" não desfaz a marca.
    /// Sem ela a fila sairia pela conversa viva, para quem não a tem, e contaria como entregue.
    #[tokio::test]
    async fn a_revoked_hello_keeps_the_lost_state_of_a_live_conversation() {
        let mut s = live_peer(false);
        let mut theirs = Conversation::create(&s.crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let ours =
            Conversation::join(&s.ana.device, &invite.welcome, &Expected::default()).unwrap();
        s.ana.conversations.insert(s.peer, ours);
        s.ana.hello_pending.insert(s.peer);
        let old = device_for(&s.owner, &s.device);
        store_tombstone(&mut s.ana, &s.owner, &old);
        let presence = Presence {
            has_conversation: false,
            state_id: None,
        };

        s.ana
            .on_hello(
                s.peer,
                None,
                Some(old.certificate().to_bytes()),
                Some(presence),
            )
            .unwrap();

        assert!(s.ana.lost_state.contains(&s.peer));
    }

    /// P31 (au5 b): erro de leitura no `on_key_package` sobe, e o `KeyPackage` fica guardado.
    #[tokio::test]
    async fn an_unreadable_revocation_store_holds_the_key_package() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, false, Some(&db));
        say_hello(&mut s.ana, s.peer, &s.crypto);
        break_revocation_store(&db);

        let result = s.ana.on_key_package(s.peer, &[1, 2, 3]);

        assert!(result.is_err(), "{result:?}");
        assert!(s.ana.held_key_packages.contains_key(&s.peer));
    }

    /// P31 (au5 b): sem poder ler o store, o `KeyPackage` não é reenviado, e isso aparece como `Dropped`.
    #[tokio::test]
    async fn an_unreadable_revocation_store_reports_the_skipped_resend() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let id = *s
            .ana
            .handshake
            .iter()
            .find(|(_, envelope)| matches!(envelope, Envelope::KeyPackage(_)))
            .expect("premissa: o KeyPackage está em voo")
            .0;
        break_revocation_store(&db);
        events(&mut s.ana);

        fail_send(&mut s.ana, s.peer, id);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
        assert!(
            events(&mut s.ana)
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { .. }))
        );
    }

    /// P31 (au5 b), caracterização: sem poder ler o store, a varredura não esquece o pedido e avisa.
    #[tokio::test]
    async fn an_unreadable_revocation_store_forgets_no_pending_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        make_pending(&mut s);
        break_revocation_store(&db);
        events(&mut s.ana);

        s.ana.forget_revoked_requests();

        assert_eq!(s.ana.pending_approvals().len(), 1);
        assert!(
            events(&mut s.ana)
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { .. }))
        );
    }

    /// P31 (au5 b), caracterização: com o peer desconectado, a conversa que cai não deixa certificado (nada o
    /// limparia).
    #[tokio::test]
    async fn a_conversation_dropped_while_disconnected_leaves_no_certificate() {
        let mut s = live_peer(false);
        let mut theirs = Conversation::create(&s.crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let ours =
            Conversation::join(&s.ana.device, &invite.welcome, &Expected::default()).unwrap();
        s.ana.conversations.insert(s.peer, ours);
        s.ana.connected.remove(&s.peer);

        revoke_live(&mut s.ana, &s.owner, &s.crypto);

        assert!(!s.ana.conversations.contains_key(&s.peer), "premissa");
        assert!(s.ana.hello_certificate.is_empty());
    }

    /// Certificado v4 (da autoridade de `owner`) para o device de chaves `device`.
    fn v4_certificate(owner: &StandaloneIdentity, device: &DeviceKey) -> DeviceCertificate {
        authority_for(owner)
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap()
    }

    /// A identidade de `s.owner` passa a v4 para a Ana: o v3 de `s.crypto` fica rebaixado (premissa).
    fn latch(s: &LivePeer) {
        let other = v4_certificate(&s.owner, &DeviceKey::generate());
        s.ana.device.learn_regime(&other).unwrap();
        let downgraded = s.ana.device.is_downgraded(s.crypto.certificate()).unwrap();
        assert!(downgraded, "premissa");
    }

    /// Marca `identity` em regime v4 no `chat` e confere que `certificate` (v3) ficou rebaixado, sem rodar
    /// a varredura que o derrubaria.
    fn latch_regime(chat: &Chat, identity: &StandaloneIdentity, certificate: &DeviceCertificate) {
        let other = v4_certificate(identity, &DeviceKey::generate());
        chat.device.learn_regime(&other).unwrap();
        assert!(
            chat.device.is_downgraded(certificate).unwrap(),
            "premissa: o v3 ficou rebaixado"
        );
    }

    /// Os motivos dos `Dropped` de `peer` na fila (que é esvaziada).
    fn dropped_reasons(ana: &mut Chat, peer: PeerId) -> Vec<String> {
        events(ana)
            .into_iter()
            .filter_map(|e| match e {
                ChatEvent::Dropped { peer: p, reason } if p == peer => Some(reason),
                _ => None,
            })
            .collect()
    }

    fn downgrade_reason() -> String {
        Error::Crypto(CryptoError::Downgrade).to_string()
    }

    /// P31: o `Hello` com o v3 de uma identidade já em v4 não recebe `KeyPackage` e avisa uma vez.
    #[tokio::test]
    async fn a_downgraded_hello_gets_no_key_package_and_one_notice() {
        let mut s = live_peer(true);
        latch(&s);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
        assert_eq!(dropped_reasons(&mut s.ana, s.peer), [downgrade_reason()]);
    }

    #[tokio::test]
    async fn a_downgraded_hello_gets_no_key_package_with_the_gate_off() {
        let mut s = live_peer(false);
        latch(&s);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
        assert_eq!(dropped_reasons(&mut s.ana, s.peer), [downgrade_reason()]);
    }

    #[tokio::test]
    async fn a_repeated_downgraded_hello_is_noticed_once() {
        let mut s = live_peer(true);
        latch(&s);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        say_hello(&mut s.ana, s.peer, &s.crypto);

        assert_eq!(dropped_reasons(&mut s.ana, s.peer), [downgrade_reason()]);
    }

    #[tokio::test]
    async fn a_hello_without_a_certificate_after_a_downgraded_one_gets_no_key_package() {
        let mut s = live_peer(false);
        latch(&s);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let before = key_packages_sent_to(&s.ana, s.peer);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), before);
    }

    #[tokio::test]
    async fn a_downgraded_hello_raises_no_admission_request_and_no_not_admitted_notice() {
        let mut s = live_peer(true);
        s.ana.set_require_approval(true);
        s.ana.untrust(&s.owner.id()).unwrap();
        let link = s
            .ana
            .invite_link(vec![], Duration::from_secs(3600))
            .unwrap();
        let token = Invite::from_link(&link).unwrap().token();
        latch(&s);
        events(&mut s.ana);
        let certificate = s.crypto.certificate().to_bytes();

        s.ana
            .on_hello(s.peer, token, Some(certificate), None)
            .unwrap();

        assert!(s.ana.pending_approvals().is_empty());
        assert_eq!(not_admitted(&events(&mut s.ana), s.peer), 0);
    }

    /// P31: o trinco fecha depois do `Hello`; o `KeyPackage` é descartado sem erro e sem conversa.
    #[tokio::test]
    async fn a_key_package_after_the_latch_closes_is_discarded() {
        let mut s = live_peer_with(true, false, None);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        latch(&s);
        let key_package = s.crypto.key_package().unwrap();

        let result = s.ana.on_key_package(s.peer, &key_package);

        assert!(result.is_ok(), "{result:?}");
        assert!(!s.ana.conversations.contains_key(&s.peer));
    }

    #[tokio::test]
    async fn approving_a_downgraded_request_approves_nothing() {
        let mut s = live_peer(true);
        make_pending(&mut s);
        latch(&s);

        let approved = s.ana.approve(s.peer).unwrap();

        assert!(!approved);
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
    }

    #[tokio::test]
    async fn the_sweep_drops_the_pending_request_of_a_downgraded_peer() {
        let mut s = live_peer(true);
        make_pending(&mut s);
        latch(&s);

        s.ana.forget_revoked_requests();

        assert!(s.ana.pending_approvals().is_empty());
    }

    /// P31: a conversa derrubada por `Downgraded` deixa o certificado lembrado na conexão.
    #[tokio::test]
    async fn a_conversation_dropped_by_downgrade_leaves_the_peer_refused() {
        let mut s = live_peer(false);
        let mut theirs = Conversation::create(&s.crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let ours =
            Conversation::join(&s.ana.device, &invite.welcome, &Expected::default()).unwrap();
        s.ana.conversations.insert(s.peer, ours);
        latch(&s);
        s.ana.drop_revoked_peers();
        assert!(!s.ana.conversations.contains_key(&s.peer), "premissa");

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
    }

    /// P31 (as): o tombstone de uma identidade só olha as conversas dela. A conversa rebaixada de outra
    /// identidade (regime v4 gravado sem varredura) continua; a da identidade do tombstone cai.
    #[tokio::test]
    async fn a_revocation_only_checks_the_conversations_of_its_identity() {
        for local in [false, true] {
            let (bia_id, x, y) = (
                StandaloneIdentity::generate(),
                StandaloneIdentity::generate(),
                StandaloneIdentity::generate(),
            );
            let mut bia = chat(&bia_id, &DeviceKey::generate());
            bia.trust(x.id()).unwrap();
            let (y_peer, _, y_invite) = add_device_with_invite(&mut bia, &y);
            latch_regime(&bia, &y, y_invite.certificate());
            assert!(
                bia.conversations.contains_key(&y_peer),
                "premissa: a de outra identidade existe"
            );
            let (x_peer, _, x_invite) = add_device_with_invite(&mut bia, &x);
            assert!(bia.conversations.contains_key(&x_peer), "premissa");
            let revocation = x.revoke_device(x_invite.certificate(), 2).unwrap();

            if local {
                bia.broadcast_revocation(&revocation).unwrap();
                bia.broadcast_revocation(&revocation).unwrap();
            } else {
                bia.on_revocation(PeerId::random(), &revocation).unwrap();
                bia.on_revocation(PeerId::random(), &revocation).unwrap();
            }

            assert!(
                !bia.conversations.contains_key(&x_peer),
                "local={local}: a conversa da identidade revogada sai"
            );
            assert!(
                bia.conversations.contains_key(&y_peer),
                "local={local}: a de outra identidade não é varrida"
            );
        }
    }

    /// P31 (as): aceitar um par v4 só olha as conversas da identidade aceita. O v3 dela cai e o v3
    /// rebaixado de outra identidade continua.
    #[tokio::test]
    async fn accepting_a_v4_pair_checks_only_the_conversations_of_that_identity() {
        let (bia_id, x, y) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let bia_device = DeviceKey::generate();
        // `on_key_package` só abre do lado de menor Peer ID: a Bia precisa ser menor que o device v4.
        let x_device = loop {
            let key = DeviceKey::generate();
            if key.peer_id() > bia_device.peer_id() {
                break key;
            }
        };
        let mut bia = chat(&bia_id, &bia_device);
        let (y_peer, _, y_invite) = add_device_with_invite(&mut bia, &y);
        latch_regime(&bia, &y, y_invite.certificate());
        assert!(
            bia.conversations.contains_key(&y_peer),
            "premissa: a de outra identidade existe"
        );
        let (x_old, _, _) = add_device_with_invite(&mut bia, &x);
        assert!(bia.conversations.contains_key(&x_old), "premissa");
        let x_v4 = CryptoDevice::new(
            &authority_for(&x),
            &x_device.public_key(),
            &x_device.nostr_public_key(),
            2,
        )
        .unwrap();
        let x_new = x_device.peer_id();

        bia.on_key_package(x_new, &x_v4.key_package().unwrap())
            .unwrap();

        assert!(bia.is_ready(&x_new), "premissa: o par v4 fechou");
        assert!(
            !bia.conversations.contains_key(&x_old),
            "o v3 da identidade aceita sai"
        );
        assert!(
            bia.conversations.contains_key(&y_peer),
            "a de outra identidade não é varrida"
        );
    }

    /// Controle de P31 (as): `drop_revoked_peers` (a varredura sem escopo; a reabertura usa `scan_revoked(None)`)
    /// segue olhando todas as identidades. O ramo de erro de leitura de certificados em `ready`, que também cai
    /// na varredura completa, não é exercido aqui (limite no PENDING).
    #[tokio::test]
    async fn the_full_sweep_still_checks_every_identity() {
        let (bia_id, y) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&bia_id, &DeviceKey::generate());
        let (y_peer, _, y_invite) = add_device_with_invite(&mut bia, &y);
        latch_regime(&bia, &y, y_invite.certificate());

        bia.drop_revoked_peers();

        assert!(!bia.conversations.contains_key(&y_peer));
    }

    /// P31 (as), estrutural (o campo não existe antes da correção): `ready` e a reabertura preenchem o cache
    /// de identidades por conversa, que a varredura escopada usa.
    #[tokio::test]
    async fn ready_and_reopening_fill_the_conversation_identity_cache() {
        let (bia_id, x) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let bia_device = DeviceKey::generate();
        let x_device = loop {
            let key = DeviceKey::generate();
            if key.peer_id() > bia_device.peer_id() {
                break key;
            }
        };
        let mut bia = chat(&bia_id, &bia_device);
        let x_v4 = CryptoDevice::new(
            &authority_for(&x),
            &x_device.public_key(),
            &x_device.nostr_public_key(),
            2,
        )
        .unwrap();
        let x_peer = x_device.peer_id();

        bia.on_key_package(x_peer, &x_v4.key_package().unwrap())
            .unwrap();

        assert_eq!(
            bia.conversation_identities.get(&x_peer),
            Some(&Some(vec![x.id()])),
            "ready preenche o cache"
        );

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.db");
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        let owner = StandaloneIdentity::generate();
        let mut chat = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();
        let (peer, _, _) = add_device_with_invite(&mut chat, &owner);
        let group_id = chat.conversations.get(&peer).unwrap().id();
        chat.device.remember(&peer.to_string(), &group_id).unwrap();
        drop(chat);

        let reopened = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();

        assert_eq!(
            reopened.conversation_identities.get(&peer),
            Some(&Some(vec![owner.id()])),
            "reabertura preenche o cache"
        );
    }

    /// P31 (as): a varredura escopada usa o cache de identidades das conversas reabertas — derruba a
    /// conversa da identidade do tombstone e não varre a rebaixada de outra identidade (e limpa o cache da
    /// derrubada).
    #[tokio::test]
    async fn a_scoped_sweep_uses_the_cached_identities() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.db");
        let bia_id = StandaloneIdentity::generate();
        let bia_device = DeviceKey::generate();
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        let x = StandaloneIdentity::generate();
        let y = StandaloneIdentity::generate();
        let mut chat = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();
        let (x_peer, _, x_invite) = add_device_with_invite(&mut chat, &x);
        let (y_peer, _, y_invite) = add_device_with_invite(&mut chat, &y);
        for peer in [x_peer, y_peer] {
            let group_id = chat.conversations.get(&peer).unwrap().id();
            chat.device.remember(&peer.to_string(), &group_id).unwrap();
        }
        drop(chat);

        let mut reopened = Chat::open(&bia_id, &bia_device, config(), &db, None).unwrap();
        assert_eq!(
            reopened.conversation_identities.get(&x_peer),
            Some(&Some(vec![x.id()])),
            "premissa: cache de X"
        );
        assert_eq!(
            reopened.conversation_identities.get(&y_peer),
            Some(&Some(vec![y.id()])),
            "premissa: cache de Y"
        );
        reopened.trust(x.id()).unwrap();
        latch_regime(&reopened, &y, y_invite.certificate());
        let revocation = x.revoke_device(x_invite.certificate(), 2).unwrap();

        reopened
            .on_revocation(PeerId::random(), &revocation)
            .unwrap();

        assert!(
            !reopened.conversations.contains_key(&x_peer),
            "a conversa da identidade do tombstone cai pelo cache"
        );
        assert!(
            reopened.conversations.contains_key(&y_peer),
            "a rebaixada de outra identidade não é varrida"
        );
        assert!(
            !reopened.conversation_identities.contains_key(&x_peer),
            "o cache da derrubada sai"
        );
        assert!(
            reopened.conversation_identities.contains_key(&y_peer),
            "o cache da outra identidade fica"
        );
    }

    /// P31 (as): conversa cujo cache de identidades é `None` (ramo de erro de leitura em `ready`) entra na
    /// varredura escopada mesmo que o escopo seja de outra identidade (falha fechada).
    #[tokio::test]
    async fn a_scoped_sweep_includes_a_conversation_with_unreadable_cached_identities() {
        let (bia_id, x, y) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&bia_id, &DeviceKey::generate());
        bia.trust(x.id()).unwrap();
        let (y_peer, _, y_invite) = add_device_with_invite(&mut bia, &y);
        let (x_peer, _, x_invite) = add_device_with_invite(&mut bia, &x);
        assert!(bia.conversations.contains_key(&y_peer), "premissa");
        // Simula a conversa de Y sem certificados legíveis: `ready` gravaria `None`.
        bia.conversation_identities.insert(y_peer, None);
        latch_regime(&bia, &y, y_invite.certificate());
        let revocation = x.revoke_device(x_invite.certificate(), 2).unwrap();

        bia.on_revocation(PeerId::random(), &revocation).unwrap();

        assert!(
            !bia.conversations.contains_key(&x_peer),
            "premissa: o tombstone é admitido e derruba a conversa de X"
        );
        assert!(
            !bia.conversations.contains_key(&y_peer),
            "cache `None` é varrido mesmo com escopo de outra identidade"
        );
    }

    /// P31, falha fechada: sem poder ler o trinco, o `Hello` sobe erro e nada sai.
    #[tokio::test]
    async fn an_unreadable_regime_store_refuses_the_hello() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        latch(&s);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (broken INTEGER);")
            .unwrap();
        let certificate = s.crypto.certificate().to_bytes();

        let result = s.ana.on_hello(s.peer, None, Some(certificate), None);

        assert!(result.is_err(), "{result:?}");
        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 0);
        assert!(s.ana.hello_certificate.is_empty());
    }

    /// P31, falha fechada no reconferir: com o certificado já lembrado, o `approve` sem poder ler o trinco
    /// sobe erro e não consome o pedido.
    #[tokio::test]
    async fn an_unreadable_regime_store_keeps_the_pending_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        make_pending(&mut s);
        latch(&s);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (broken INTEGER);")
            .unwrap();

        let result = s.ana.approve(s.peer);

        assert!(result.is_err(), "{result:?}");
        assert_eq!(s.ana.pending_approvals().len(), 1);
    }

    /// P31: sem token e sem a identidade aceita, o rebaixado também não gera `NotAdmitted`, cujo texto manda
    /// convidar o peer.
    #[tokio::test]
    async fn a_downgraded_hello_raises_no_not_admitted_notice_without_a_token() {
        let mut s = live_peer(true);
        s.ana.untrust(&s.owner.id()).unwrap();
        latch(&s);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);
        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(not_admitted(&events(&mut s.ana), s.peer), 0);
    }

    /// P31: revogado vence, e a recusa do revogado segue em silêncio.
    #[tokio::test]
    async fn a_revoked_and_downgraded_hello_is_silent() {
        let mut s = live_peer(true);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        latch(&s);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);

        assert!(dropped_reasons(&mut s.ana, s.peer).is_empty());
    }

    /// P31: o link do v3 rebaixado é recusado antes de gravar ou enviar qualquer coisa.
    #[tokio::test]
    async fn accepting_a_downgraded_invite_is_refused() {
        let mut s = live_peer(true);
        s.ana.untrust(&s.owner.id()).unwrap();
        latch(&s);

        let result = s.ana.accept(&link_of(&s.crypto));

        assert_eq!(result.map_err(|e| e.to_string()), Err(downgrade_reason()));
        assert!(!s.ana.is_trusted(&s.owner.id()));
        assert!(!s.ana.expected.contains_key(&s.peer));
        assert!(!s.ana.invite_addrs.contains_key(&s.peer));
        assert!(s.ana.transmitted.is_empty());
    }

    /// P31, falha fechada: sem poder ler o trinco, o `accept` recusa e não confia na identidade.
    #[tokio::test]
    async fn accept_refuses_when_the_regime_store_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(true, true, Some(&db));
        s.ana.untrust(&s.owner.id()).unwrap();
        latch(&s);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch("DROP TABLE kin_regime; CREATE TABLE kin_regime (broken INTEGER);")
            .unwrap();

        let result = s.ana.accept(&link_of(&s.crypto));

        assert!(result.is_err(), "{result:?}");
        assert!(!s.ana.is_trusted(&s.owner.id()));
        assert!(s.ana.transmitted.is_empty());
    }

    /// Controle: o link v4 da mesma identidade é aceito.
    #[tokio::test]
    async fn accepting_a_v4_invite_of_a_latched_identity_works() {
        let mut s = live_peer(true);
        latch(&s);
        let link = Invite::new(
            v4_certificate(&s.owner, &s.device),
            vec!["/ip4/203.0.113.1/tcp/1".parse::<Multiaddr>().unwrap()],
        );

        s.ana.accept(&link).unwrap();

        assert!(s.ana.expected.contains_key(&s.peer));
    }

    /// P31: o v3 rebaixado não substitui o certificado vivo (v4) já apresentado.
    #[tokio::test]
    async fn a_downgraded_certificate_does_not_replace_the_live_one() {
        let mut s = live_peer(true);
        latch(&s);
        let v4 = v4_certificate(&s.owner, &s.device).to_bytes();
        s.ana.on_hello(s.peer, None, Some(v4), None).unwrap();
        say_hello(&mut s.ana, s.peer, &s.crypto);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 2);
    }

    /// Controle: sem v4 da identidade, o v3 segue recebendo `KeyPackage` e nada é avisado.
    #[tokio::test]
    async fn a_v3_hello_of_an_identity_without_v4_gets_a_key_package() {
        let mut s = live_peer(true);
        events(&mut s.ana);

        say_hello(&mut s.ana, s.peer, &s.crypto);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), 1);
        assert!(dropped_reasons(&mut s.ana, s.peer).is_empty());
    }

    /// Controle: o v4 que chega depois do v3 rebaixado é aceito.
    #[tokio::test]
    async fn a_v4_certificate_after_a_downgraded_one_is_admitted() {
        let mut s = live_peer(true);
        latch(&s);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let before = key_packages_sent_to(&s.ana, s.peer);
        let v4 = v4_certificate(&s.owner, &s.device).to_bytes();

        s.ana.on_hello(s.peer, None, Some(v4), None).unwrap();

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), before + 1);
    }

    /// P31 (au5 b): o `Welcome` do revogado é ignorado.
    #[tokio::test]
    async fn a_welcome_after_the_revocation_is_ignored() {
        let mut s = live_peer(true);
        hello_then_revoke(&mut s);
        let mut theirs = Conversation::create(&s.crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();

        let result = s.ana.on_welcome(s.peer, &invite.welcome);

        assert!(result.is_ok(), "{result:?}");
        assert!(!s.ana.is_ready(&s.peer));
    }

    /// P31 (au5 b): aceitar o convite de um certificado vivo esquece o revogado lembrado na conexão. Sem
    /// isso o `Welcome` dele seria ignorado, e o que o outro lado mandasse se perderia.
    #[tokio::test]
    async fn accepting_a_live_invite_forgets_the_revoked_certificate() {
        let mut s = live_peer(true);
        hello_then_revoke(&mut s);
        let renewed = device_for(&s.owner, &s.device);

        s.ana.accept(&link_of(&renewed)).unwrap();

        welcome_from(&mut s, &renewed);
        assert!(s.ana.is_ready(&s.peer));
    }

    /// P31 (au5 b): o pedido pendente e o `KeyPackage` guardado eram do certificado que o `accept` esquece; a
    /// varredura já não os alcançaria.
    #[tokio::test]
    async fn accepting_another_certificate_drops_what_waited_on_the_old_one() {
        let mut s = live_peer_with(true, false, None);
        make_pending(&mut s);
        s.ana.on_key_package(s.peer, &[1, 2, 3]).unwrap();
        assert!(s.ana.held_key_packages.contains_key(&s.peer), "premissa");
        let renewed = device_for(&s.owner, &s.device);

        s.ana.accept(&link_of(&renewed)).unwrap();

        assert!(s.ana.pending_approvals().is_empty());
        assert!(!s.ana.held_key_packages.contains_key(&s.peer));
    }

    fn link_of(crypto: &CryptoDevice) -> Invite {
        let certificate = DeviceCertificate::from_bytes(&crypto.certificate().to_bytes()).unwrap();
        Invite::new(
            certificate,
            vec!["/ip4/203.0.113.1/tcp/1".parse::<Multiaddr>().unwrap()],
        )
    }

    fn welcome_from(s: &mut LivePeer, crypto: &CryptoDevice) {
        let mut theirs = Conversation::create(crypto).unwrap();
        let invite = theirs
            .invite(&s.ana.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        s.ana.on_welcome(s.peer, &invite.welcome).unwrap();
    }

    /// P31 (au5 b), a outra ordem: o convite é aceito antes de o tombstone do certificado antigo chegar.
    #[tokio::test]
    async fn an_invite_accepted_before_the_revocation_forgets_the_old_certificate() {
        let mut s = live_peer(true);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        let renewed = device_for(&s.owner, &s.device);

        s.ana.accept(&link_of(&renewed)).unwrap();
        revoke_live(&mut s.ana, &s.owner, &s.crypto);

        welcome_from(&mut s, &renewed);
        assert!(s.ana.is_ready(&s.peer));
    }

    /// P31 (au5 b), caracterização: aceitar o convite do **mesmo** certificado apresentado não o esquece, e o
    /// tombstone que chega depois continua recusando o `Hello` sem certificado.
    #[tokio::test]
    async fn accepting_the_presented_certificate_keeps_it_remembered() {
        let mut s = live_peer(true);
        say_hello(&mut s.ana, s.peer, &s.crypto);
        s.ana.accept(&link_of(&s.crypto)).unwrap();
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let before = key_packages_sent_to(&s.ana, s.peer);

        send_hellos(&mut s.ana, s.peer, 1);

        assert_eq!(key_packages_sent_to(&s.ana, s.peer), before);
    }

    /// P31 (au5 b), lado de menor Peer ID: o `KeyPackage` já recusado por revogação nesta conexão não
    /// silencia o do certificado que o dono aceita depois.
    #[tokio::test]
    async fn a_refused_key_package_does_not_block_the_accepted_certificate() {
        let mut s = live_peer_with(false, false, None);
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let old = s.crypto.key_package().unwrap();
        s.ana.on_key_package(s.peer, &old).unwrap_err();
        assert!(s.ana.refused_key_packages.contains(&s.peer), "premissa");
        let renewed = device_for(&s.owner, &s.device);

        s.ana.accept(&link_of(&renewed)).unwrap();

        let key_package = renewed.key_package().unwrap();
        s.ana.on_key_package(s.peer, &key_package).unwrap();
        assert!(s.ana.is_ready(&s.peer));
    }

    /// P31 (aw), caracterização: sem `Hello`, o `KeyPackage` revogado chega ao `invite`, é recusado depois de
    /// o grupo ser criado, e o grupo não fica órfão no banco. (Com `Hello`, `admits` recusa antes do grupo.)
    #[tokio::test]
    async fn a_refused_key_package_without_a_hello_leaves_no_group_behind() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let mut s = live_peer_with(false, false, Some(&db));
        revoke_live(&mut s.ana, &s.owner, &s.crypto);
        let key_package = s.crypto.key_package().unwrap();

        let refused = s.ana.on_key_package(s.peer, &key_package);

        assert!(
            matches!(refused, Err(Error::Crypto(CryptoError::Revoked))),
            "{refused:?}"
        );
        let conn = rusqlite::Connection::open(&db).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM openmls_group_data", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    /// P31 (au5 c, d): Ana (maior Peer ID, aceita `owner`), o tombstone de um device de `owner` (`revoked`,
    /// ainda NÃO gravado) e um 2º device vivo da mesma identidade (`live`). Os dois são menores que Ana e ficam
    /// listados (sem conversa) em `household` ou em `contact_devices`, conforme `contact`.
    fn ana_with_listed_devices(contact: bool) -> (Chat, DeviceRevocation, (PeerId, PeerId)) {
        ana_with_listed_devices_at(contact, None)
    }

    /// Como `ana_with_listed_devices`; com `db`, o `Chat` é aberto nesse arquivo (para o teste quebrar o store).
    fn ana_with_listed_devices_at(
        contact: bool,
        db: Option<&Path>,
    ) -> (Chat, DeviceRevocation, (PeerId, PeerId)) {
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [
            DeviceKey::generate(),
            DeviceKey::generate(),
            DeviceKey::generate(),
        ];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_revoked, dev_live, dev_a] = keys;
        let mut ana = match db {
            None => chat(&id_a, &dev_a),
            Some(db) => Chat::open(
                &id_a,
                &dev_a,
                NodeConfig {
                    mdns: false,
                    ..Default::default()
                },
                db,
                None,
            )
            .unwrap(),
        };
        ana.set_require_invite(true);
        ana.trust(owner.id()).unwrap();
        let mut listed = Vec::new();
        for key in [&dev_revoked, &dev_live] {
            let device =
                CryptoDevice::new(&owner, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
            let certificate =
                DeviceCertificate::from_bytes(&device.certificate().to_bytes()).unwrap();
            let invite = Invite::new(
                certificate,
                vec!["/ip4/203.0.113.1/tcp/1".parse::<Multiaddr>().unwrap()],
            );
            listed.push((key.peer_id(), invite));
        }
        // O tombstone é do MESMO certificado que o convite listado carrega.
        let revocation = owner.revoke_device(listed[0].1.certificate(), 2).unwrap();
        let peers = (listed[0].0, listed[1].0);
        for (peer, invite) in listed {
            // Como `on_device_list` (`expected.insert(device, owner)`): o device listado e discável também fica
            // esperado, e `knows` o admite por aí mesmo depois de sair das listas.
            ana.expected.insert(peer, invite.identity().clone());
            if contact {
                ana.contact_devices.insert(peer, invite);
            } else {
                ana.household.insert(peer, invite);
            }
            assert!(ana.knows(&peer), "premissa: o device listado é conhecido");
        }
        (ana, revocation, peers)
    }

    fn is_listed(ana: &Chat, contact: bool, peer: &PeerId) -> bool {
        if contact {
            ana.contact_devices.contains_key(peer)
        } else {
            ana.household.contains_key(peer)
        }
    }

    /// P31 (au5 c, d): o `/revoke` local (`broadcast_revocation`) esquece o device revogado que só estava
    /// listado (sem conversa), e deixa o vivo da mesma identidade.
    #[tokio::test]
    async fn a_local_revocation_forgets_the_listed_device_in_the_household() {
        let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(false);

        ana.broadcast_revocation(&revocation).unwrap();

        assert!(!is_listed(&ana, false, &revoked));
        assert!(is_listed(&ana, false, &live));
    }

    #[tokio::test]
    async fn a_local_revocation_forgets_the_listed_device_in_the_contact_devices() {
        let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(true);

        ana.broadcast_revocation(&revocation).unwrap();

        assert!(!is_listed(&ana, true, &revoked));
        assert!(is_listed(&ana, true, &live));
    }

    /// P31 (au5 c): o mesmo, com o tombstone recebido de outro peer (`on_revocation`).
    #[tokio::test]
    async fn a_received_revocation_forgets_the_listed_device_in_the_household() {
        let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(false);

        ana.on_revocation(PeerId::random(), &revocation).unwrap();

        assert!(!is_listed(&ana, false, &revoked));
        assert!(is_listed(&ana, false, &live));
    }

    #[tokio::test]
    async fn a_received_revocation_forgets_the_listed_device_in_the_contact_devices() {
        let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(true);

        ana.on_revocation(PeerId::random(), &revocation).unwrap();

        assert!(!is_listed(&ana, true, &revoked));
        assert!(is_listed(&ana, true, &live));
    }

    /// P31 (au5 c): depois do tombstone, um `Hello` sem certificado do device revogado só listado não recebe
    /// `KeyPackage` (hoje `knows` o admite), e o do device vivo da mesma identidade recebe (controle).
    #[tokio::test]
    async fn a_hello_from_a_revoked_listed_device_gets_no_key_package() {
        let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(false);
        ana.on_revocation(PeerId::random(), &revocation).unwrap();

        ana.on_hello(revoked, None, None, None).unwrap();
        ana.on_hello(live, None, None, None).unwrap();

        assert_eq!(key_packages_sent_to(&ana, revoked), 0);
        assert_eq!(key_packages_sent_to(&ana, live), 1);
    }

    /// P31 (au5 c): com o device também em `expected` (como `on_device_list` o deixa), o tombstone o tira de
    /// `knows`; o vivo da mesma identidade continua conhecido. Os dois caminhos e as duas listas.
    #[tokio::test]
    async fn a_revocation_makes_ana_stop_knowing_the_listed_expected_device() {
        for (contact, local) in [(false, true), (true, true), (false, false), (true, false)] {
            let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(contact);
            assert!(ana.expected.contains_key(&revoked), "premissa");

            if local {
                ana.broadcast_revocation(&revocation).unwrap();
            } else {
                ana.on_revocation(PeerId::random(), &revocation).unwrap();
            }

            assert!(
                !ana.knows(&revoked),
                "contact={contact} local={local}: ainda conhecido"
            );
            assert!(ana.knows(&live), "contact={contact} local={local}: vivo");
        }
    }

    /// P31 (au5 c, d), falha fechada na leitura: com o store de tombstones ilegível não sei quem está
    /// revogado, então a varredura **não** esquece ninguém (nem das listas, nem de `expected`) e avisa com um
    /// `Dropped` por device listado (os dois, o revogado e o vivo). Técnica de `tests/revoked_reopen.rs`.
    #[tokio::test]
    async fn an_unreadable_revocation_store_forgets_no_listed_device_and_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let (mut ana, _revocation, (revoked, live)) = ana_with_listed_devices_at(false, Some(&db));
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE kin_revocations; CREATE TABLE kin_revocations (broken INTEGER);",
        )
        .unwrap();
        drop(conn);

        ana.drop_revoked_peers();

        assert!(is_listed(&ana, false, &revoked) && is_listed(&ana, false, &live));
        assert!(ana.expected.contains_key(&revoked) && ana.expected.contains_key(&live));
        let dropped: Vec<PeerId> = ana
            .queue
            .iter()
            .filter_map(|event| match event {
                ChatEvent::Dropped { peer, .. } => Some(*peer),
                _ => None,
            })
            .collect();
        assert!(
            dropped.contains(&revoked) && dropped.contains(&live),
            "{dropped:?}"
        );
    }

    /// P31 (au5 c): `expected` guarda a identidade que o dono esperava; se é de OUTRA identidade que a do
    /// certificado revogado, o tombstone não o toca.
    #[tokio::test]
    async fn a_revocation_keeps_an_expected_entry_of_another_identity() {
        let (mut ana, revocation, (revoked, _)) = ana_with_listed_devices(false);
        let other = StandaloneIdentity::generate().id();
        ana.expected.insert(revoked, other.clone());

        ana.on_revocation(PeerId::random(), &revocation).unwrap();

        assert_eq!(ana.expected.get(&revoked), Some(&other));
        assert!(
            !is_listed(&ana, false, &revoked),
            "a lista sai pelo certificado, mesmo com `expected` de outra identidade"
        );
    }

    /// P31 (au5 c): o device listado SEM `expected` (só endereço privado: não é discado) também sai das duas
    /// listas. Sem este caso, mover a remoção das listas para dentro do `if` do `expected` passaria.
    #[tokio::test]
    async fn a_revocation_forgets_a_listed_device_that_is_not_expected() {
        for contact in [false, true] {
            let (mut ana, revocation, (revoked, live)) = ana_with_listed_devices(contact);
            ana.expected.clear();

            ana.on_revocation(PeerId::random(), &revocation).unwrap();

            assert!(!is_listed(&ana, contact, &revoked), "contact={contact}");
            assert!(is_listed(&ana, contact, &live), "contact={contact}: vivo");
        }
    }

    /// P31 (au5 c), P9 c: peer em recuperação (`recovering`) mantém a identidade fixada em `expected`, mesmo
    /// com o tombstone do certificado listado: sem o pino, uma identidade nova com a mesma chave de rede
    /// entraria no lugar (a regra de `release_expected`).
    #[tokio::test]
    async fn a_revocation_keeps_the_pin_of_a_peer_that_is_recovering() {
        let (mut ana, revocation, (revoked, _)) = ana_with_listed_devices(true);
        let pinned = ana.expected.get(&revoked).cloned().unwrap();
        ana.recovering.insert(revoked, (pinned.clone(), now_secs()));

        ana.on_revocation(PeerId::random(), &revocation).unwrap();

        assert_eq!(ana.expected.get(&revoked), Some(&pinned));
        assert!(ana.recovering.contains_key(&revoked));
        assert!(!is_listed(&ana, true, &revoked), "a lista sai mesmo assim");
    }

    /// P31 (au): o contador é por conexão: depois de cair e reconectar, o peer volta a receber `KeyPackage`.
    #[tokio::test]
    async fn the_count_starts_over_after_the_peer_reconnects() {
        let (mut ana, peers) = ana_above(1);
        send_hellos(&mut ana, peers[0], 20);
        assert_eq!(
            key_packages_sent_to(&ana, peers[0]),
            8,
            "premissa: o teto vale"
        );

        ana.handle(NodeEvent::PeerDisconnected(peers[0]));
        send_hellos(&mut ana, peers[0], 1);

        assert_eq!(key_packages_sent_to(&ana, peers[0]), 9);
    }

    /// P31 (au): com 64 peers já contados, o 65º não é contado e volta ao comportamento de antes (limite
    /// escrito: o teto de 8 não protege além de `MAX_HELD_KEY_PACKAGES` peers conectados ao mesmo tempo).
    #[tokio::test]
    async fn a_peer_beyond_the_full_map_is_not_counted() {
        let (mut ana, peers) = ana_above(MAX_HELD_KEY_PACKAGES + 1);
        for peer in &peers[..MAX_HELD_KEY_PACKAGES] {
            send_hellos(&mut ana, *peer, 1);
        }
        let outsider = peers[MAX_HELD_KEY_PACKAGES];

        send_hellos(&mut ana, outsider, 20);

        assert_eq!(key_packages_sent_to(&ana, outsider), 20);
        assert_eq!(
            key_packages_sent_to(&ana, peers[0]),
            1,
            "premissa: o 1º foi contado"
        );
    }

    /// P31 (au4), caracterização: com o mapa cheio, um peer que já foi contado continua limitado a 8;
    /// `contains_key(&peer)` vence o `len() == MAX` em `tracked`.
    #[tokio::test]
    async fn a_peer_already_counted_stays_capped_when_the_map_is_full() {
        let (mut ana, peers) = ana_above(MAX_HELD_KEY_PACKAGES + 1);
        for peer in &peers[..MAX_HELD_KEY_PACKAGES] {
            send_hellos(&mut ana, *peer, 1);
        }
        assert_eq!(
            ana.key_packages_sent.len(),
            MAX_HELD_KEY_PACKAGES,
            "premissa: mapa cheio"
        );

        send_hellos(&mut ana, peers[0], 20);

        assert_eq!(
            key_packages_sent_to(&ana, peers[0]),
            usize::from(MAX_HELLO_KEY_PACKAGES)
        );
    }

    /// P31 (au): o contador é por peer: quem estourou o teto não tira o `KeyPackage` de outro peer.
    #[tokio::test]
    async fn one_peer_over_the_cap_does_not_starve_another() {
        let (mut ana, peers) = ana_above(2);
        send_hellos(&mut ana, peers[0], 20);

        send_hellos(&mut ana, peers[1], 1);

        assert_eq!(key_packages_sent_to(&ana, peers[0]), 8);
        assert_eq!(key_packages_sent_to(&ana, peers[1]), 1);
    }

    /// O certificado que o `Hello` leva a `peer` (`None` se foi sem), lido do envelope em voo.
    fn hello_certificate_sent_to(chat: &mut Chat, peer: PeerId) -> Option<Option<Vec<u8>>> {
        chat.handshake.clear();
        chat.send_hello(peer);
        chat.handshake.values().find_map(|envelope| match envelope {
            Envelope::Hello(_, certificate, _) => Some(certificate.clone()),
            _ => None,
        })
    }

    /// P18 PR 3 (auditoria, médio 2; decisão do dono): o certificado (identidade e chave Nostr) só vai no
    /// `Hello` a quem já conheço. Estranho recebe o `Hello` sem identidade.
    #[tokio::test]
    async fn the_hello_certificate_goes_only_to_peers_i_already_know() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        let stranger = PeerId::random();
        assert_eq!(hello_certificate_sent_to(&mut bia, stranger), Some(None));

        // Com conversa (a Ana do `household`), discado por mim ou esperado por convite: leva.
        let own = Some(bia.device.certificate().to_bytes());
        assert_eq!(
            hello_certificate_sent_to(&mut bia, ana_peer),
            Some(own.clone())
        );
        let (dialed, expected) = (PeerId::random(), PeerId::random());
        bia.dialed.insert(dialed);
        bia.expected
            .insert(expected, StandaloneIdentity::generate().id());
        assert_eq!(
            hello_certificate_sent_to(&mut bia, dialed),
            Some(own.clone())
        );
        assert_eq!(hello_certificate_sent_to(&mut bia, expected), Some(own));
    }

    /// Auditoria (baixo 3): quem eu disquei e não virou conversa deixa de ser admitido quando a conexão cai.
    #[tokio::test]
    async fn a_dialed_peer_is_forgotten_when_it_disconnects_without_a_conversation() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        let stranger = PeerId::random();
        bia.dialed.insert(stranger);
        bia.dialed.insert(ana_peer);

        bia.handle(NodeEvent::PeerDisconnected(stranger));
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));

        assert!(!bia.dialed.contains(&stranger));
        assert!(!bia.dialed.contains(&ana_peer));
    }

    /// Auditoria (baixo 4): só vale o `/p2p/<id>` que **termina** o endereço; em circuito, o destino.
    #[test]
    fn only_a_trailing_p2p_component_pins_the_dialed_peer() {
        let (relay, target) = (PeerId::random(), PeerId::random());
        let parse = |s: String| pinned_peer(&s.parse::<Multiaddr>().unwrap());

        assert_eq!(
            parse(format!("/ip4/10.0.0.1/tcp/1/p2p/{target}")),
            Some(target)
        );
        assert_eq!(
            parse(format!(
                "/ip4/10.0.0.1/tcp/1/p2p/{relay}/p2p-circuit/p2p/{target}"
            )),
            Some(target)
        );
        assert_eq!(parse("/ip4/10.0.0.1/tcp/1".into()), None);
        assert_eq!(
            parse(format!("/ip4/10.0.0.1/tcp/1/p2p/{relay}/p2p-circuit")),
            None,
            "circuito sem destino: o relay não vira admitido"
        );
        assert_eq!(
            parse(format!("/p2p/{target}/ip4/10.0.0.1/tcp/1")),
            None,
            "o Peer ID não termina o endereço"
        );
    }

    /// `MemoryMailbox` que declara por quanto tempo o backend guarda um depósito (como o Nostr com TTL).
    struct Retaining(MemoryMailbox, Option<std::time::Duration>);

    impl Mailbox for Retaining {
        fn attach(&mut self, events: futures::channel::mpsc::UnboundedSender<MailboxEvent>) {
            self.0.attach(events);
        }

        fn deposit(&mut self, to: PeerId, blob: Vec<u8>) -> DepositId {
            self.0.deposit(to, blob)
        }

        fn retention(&self) -> Option<std::time::Duration> {
            self.1
        }
    }

    /// Bia com Ana offline e uma caixa postal de retenção `keep`; uma mensagem já depositada e confirmada.
    async fn deposited_once(
        keep: Option<std::time::Duration>,
    ) -> (Chat, Conversation, PeerId, MemoryRelay, MessageId) {
        let (mut bia, ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(Retaining(MemoryMailbox::new(&relay, bia.peer_id()), keep));
        let id = bia.send(ana_peer, "oi", None).unwrap();
        until(&mut bia, |e| {
            matches!(e, ChatEvent::Deposited { .. }).then_some(())
        })
        .await;
        assert_eq!(relay.deposits().len(), 1);
        (bia, ana, ana_peer, relay, id)
    }

    /// 3.4 B: depósito velho demais (sem ack) volta a ser depositado no próximo gatilho.
    #[tokio::test]
    async fn a_stale_unacked_deposit_is_deposited_again_on_the_next_flush() {
        let (mut bia, mut ana, ana_peer, relay, _) =
            deposited_once(Some(std::time::Duration::ZERO)).await;

        bia.flush(ana_peer);

        let deposits = relay.deposits();
        assert_eq!(deposits.len(), 2);
        assert_eq!(text_of(&mut ana, &deposits[0].blob), "oi");
        assert_eq!(text_of(&mut ana, &deposits[1].blob), "oi");
        assert_ne!(
            deposits[0].blob, deposits[1].blob,
            "outro gift wrap, outros bytes"
        );
    }

    /// 3.4 B: depósito novo não é repetido.
    #[tokio::test]
    async fn a_fresh_deposit_is_not_repeated() {
        let (mut bia, _ana, ana_peer, relay, _) =
            deposited_once(Some(std::time::Duration::from_secs(7 * 24 * 3600))).await;

        bia.flush(ana_peer);

        assert_eq!(relay.deposits().len(), 1);
    }

    /// 3.4 B: backend sem retenção declarada (memória) nunca re-deposita.
    #[tokio::test]
    async fn a_backend_without_retention_never_deposits_again() {
        let (mut bia, _ana, ana_peer, relay, _) = deposited_once(None).await;

        bia.flush(ana_peer);

        assert_eq!(relay.deposits().len(), 1);
    }

    /// 3.4 B: mensagem confirmada (ack) sai da fila e não é mais depositada.
    #[tokio::test]
    async fn an_acked_message_is_not_deposited_again() {
        let (mut bia, _ana, ana_peer, relay, id) =
            deposited_once(Some(std::time::Duration::ZERO)).await;
        bia.outbox.remove(&ana_peer, &id).unwrap();

        bia.flush(ana_peer);

        assert_eq!(relay.deposits().len(), 1);
    }

    /// 3.4 B: o re-depósito respeita a janela da caixa postal e a ordem (mais antigas primeiro).
    #[tokio::test]
    async fn redeposits_respect_the_mailbox_window_and_the_order() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(Retaining(
            MemoryMailbox::new(&relay, bia.peer_id()),
            Some(std::time::Duration::ZERO),
        ));
        for i in 0..MAILBOX_WINDOW + 2 {
            bia.send(ana_peer, i.to_string(), None).unwrap();
        }
        for _ in 0..MAILBOX_WINDOW {
            until(&mut bia, |e| {
                matches!(e, ChatEvent::Deposited { .. }).then_some(())
            })
            .await;
        }
        assert_eq!(relay.deposits().len(), MAILBOX_WINDOW);

        bia.flush(ana_peer);

        let deposits = relay.deposits();
        assert_eq!(
            deposits.len(),
            2 * MAILBOX_WINDOW,
            "no máximo uma janela por rodada"
        );
        let again: Vec<String> = deposits[MAILBOX_WINDOW..]
            .iter()
            .map(|d| text_of(&mut ana, &d.blob))
            .collect();
        let expected: Vec<String> = (0..MAILBOX_WINDOW).map(|i| i.to_string()).collect();
        assert_eq!(again, expected);
    }

    // ---- P21: gatilhos de depósito da caixa postal ----

    /// P21: espera o próximo `DepositFailed` (o relay está recusando).
    async fn until_deposit_fails(bia: &mut Chat) {
        let failed = until(bia, |e| {
            matches!(e, ChatEvent::DepositFailed { .. }).then_some(())
        })
        .await;
        assert!(failed.is_some(), "esperava a recusa do depósito");
    }

    /// P21: Bia com Ana offline e uma caixa postal que recusa tudo; manda uma mensagem e espera a recusa.
    async fn bia_with_a_refused_deposit() -> (Chat, PeerId, MemoryRelay) {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        relay.fail_deposits(true);
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        bia.send(ana_peer, "oi", None).unwrap();
        until_deposit_fails(&mut bia).await;
        (bia, ana_peer, relay)
    }

    /// P21: vence o prazo do novo depósito de `peer` sem esperar.
    fn make_deposit_due(bia: &mut Chat, peer: PeerId) {
        bia.deposit_retry
            .get_mut(&peer)
            .expect("sem novo depósito agendado")
            .due = Instant::now();
    }

    /// P21: o que já estava na fila quando a caixa postal foi ligada é depositado na hora, sem esperar
    /// outro `send` nem a queda do peer.
    #[tokio::test]
    async fn turning_the_mailbox_on_deposits_what_was_already_queued() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let message = bia.send(ana_peer, "esperando", None).unwrap();
        let relay = MemoryRelay::default();

        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let deposited = until(&mut bia, |e| match e {
            ChatEvent::Deposited { message, .. } => Some(message),
            _ => None,
        })
        .await;
        assert_eq!(deposited, Some(message));
        let deposits = relay.deposits();
        assert_eq!(deposits.len(), 1);
        assert_eq!(text_of(&mut ana, &deposits[0].blob), "esperando");
    }

    /// P21: com o peer conectado, ligar a caixa postal não deposita (vale o caminho direto).
    #[tokio::test]
    async fn turning_the_mailbox_on_does_not_deposit_for_a_connected_peer() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.send(ana_peer, "direto", None).unwrap();
        let relay = MemoryRelay::default();

        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        assert!(relay.deposits().is_empty());
    }

    /// P21: depósito recusado agenda um novo; antes do prazo nada sai, no prazo sai.
    #[tokio::test]
    async fn a_refused_deposit_is_tried_again_only_after_the_wait() {
        let (mut bia, ana_peer, relay) = {
            let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
            bia.retry_base = Duration::from_secs(3600);
            let relay = MemoryRelay::default();
            relay.fail_deposits(true);
            bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
            bia.send(ana_peer, "oi", None).unwrap();
            until_deposit_fails(&mut bia).await;
            (bia, ana_peer, relay)
        };
        relay.fail_deposits(false);
        assert_eq!(bia.deposit_retry[&ana_peer].attempts, 1);

        bia.flush_due_deposits();
        assert!(relay.deposits().is_empty(), "o prazo não venceu: nada sai");

        make_deposit_due(&mut bia, ana_peer);
        bia.flush_due_deposits();
        assert_eq!(relay.deposits().len(), 1, "venceu: deposita de novo");
    }

    /// P21: recusar de novo depois do novo depósito dobra a espera (2 falhas = o dobro da base).
    #[tokio::test]
    async fn a_second_refusal_doubles_the_wait() {
        let (mut bia, ana_peer, _relay) = bia_with_a_refused_deposit().await;
        bia.retry_base = Duration::from_secs(3600);
        bia.retry_cap = Duration::from_secs(86_400);
        bia.deposit_retry.clear();
        bia.schedule_deposit_retry(ana_peer);
        make_deposit_due(&mut bia, ana_peer);
        bia.flush_due_deposits();
        until_deposit_fails(&mut bia).await;

        assert_eq!(bia.deposit_retry[&ana_peer].attempts, 2);
        assert!(
            bia.deposit_retry[&ana_peer].due > Instant::now() + Duration::from_secs(7000),
            "2 recusas: ~2 x 3600 s"
        );
    }

    /// P21 (auditoria I1 do P19, mesma conta): depois de `deposit_budget` recusas seguidas o timer para de
    /// armar; o registro fica, desarmado, e o relógio não acorda mais por ele.
    #[tokio::test]
    async fn the_deposit_budget_stops_the_timer() {
        let (mut bia, ana_peer, _relay) = bia_with_a_refused_deposit().await;
        bia.deposit_budget = 3;
        bia.retry_base = Duration::from_secs(3600);
        bia.deposit_retry.clear();
        bia.deposit_spent.clear(); // a recusa do helper já gastou 1
        for _ in 0..2 {
            bia.schedule_deposit_retry(ana_peer);
        }
        assert!(bia.deposit_retry[&ana_peer].armed, "2 de 3: ainda arma");

        bia.schedule_deposit_retry(ana_peer);
        assert_eq!(bia.deposit_spent[&ana_peer], 3, "a conta é por recusa");
        assert!(!bia.deposit_retry[&ana_peer].armed, "3 de 3: esgotou");
        bia.redial.clear(); // o envio offline também agenda rediscagem (P32): aqui só o depósito importa
        assert_eq!(bia.wake_in(), None);
    }

    /// P21: depósito aceito zera a conta: a próxima recusa recomeça da espera base.
    #[tokio::test]
    async fn an_accepted_deposit_resets_the_backoff() {
        let (mut bia, ana_peer, relay) = bia_with_a_refused_deposit().await;
        relay.fail_deposits(false);
        make_deposit_due(&mut bia, ana_peer);
        bia.flush_due_deposits();

        let deposited = until(&mut bia, |e| {
            matches!(e, ChatEvent::Deposited { .. }).then_some(())
        })
        .await;
        assert!(deposited.is_some());
        assert!(bia.deposit_retry.is_empty(), "o aceite zera");
    }

    /// P21: reconectar apaga o novo depósito agendado (o `PeerConnected` já envia direto).
    #[tokio::test]
    async fn reconnecting_clears_the_deposit_retry() {
        let (mut bia, ana_peer, _relay) = bia_with_a_refused_deposit().await;
        assert!(bia.deposit_retry.contains_key(&ana_peer));

        connect_peer(&mut bia, ana_peer);
        assert!(bia.deposit_retry.is_empty());
    }

    /// P21: esquecer o peer (conversa caiu) apaga o novo depósito agendado.
    #[tokio::test]
    async fn dropping_a_peer_clears_its_deposit_retry() {
        let mut r = revoked_ana();
        r.bia.deposit_retry.insert(
            r.ana_peer,
            Retry {
                attempts: 1,
                due: Instant::now(),
                armed: true,
            },
        );
        r.bia.deposit_spent.insert(r.ana_peer, 1);
        r.bia.sweep_rounds.insert(r.ana_peer, 1);

        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        assert!(!r.bia.is_ready(&r.ana_peer), "a conversa caiu");
        assert!(!r.bia.deposit_retry.contains_key(&r.ana_peer));
        assert!(!r.bia.deposit_spent.contains_key(&r.ana_peer));
        assert!(!r.bia.sweep_rounds.contains_key(&r.ana_peer));
    }

    /// P21: o relógio acorda no prazo do novo depósito e dorme de novo depois que ele dispara.
    #[tokio::test]
    async fn the_clock_wakes_for_the_deposit_deadline_and_sleeps_after_it_fires() {
        let (mut bia, ana_peer, relay) = bia_with_a_refused_deposit().await;
        bia.retry_base = Duration::from_secs(3600);
        bia.retry_cap = Duration::from_secs(86_400);
        bia.deposit_retry.clear();
        bia.redial.clear(); // o envio offline também agenda rediscagem (P32): aqui só o depósito importa
        bia.schedule_deposit_retry(ana_peer);
        let wake = bia.wake_in().expect("com novo depósito agendado, acorda");
        assert!(wake <= Duration::from_secs(3600) && wake > Duration::from_secs(3000));

        relay.fail_deposits(false);
        make_deposit_due(&mut bia, ana_peer);
        bia.flush_due_deposits();
        assert_eq!(bia.wake_in(), None, "disparou: não acorda à toa");
    }

    /// P21: o laço do `next_event` de fato acorda no prazo e deposita sozinho, sem tráfego algum.
    #[tokio::test]
    async fn next_event_redeposits_by_itself_after_a_refusal() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_base = Duration::from_millis(10);
        let relay = MemoryRelay::default();
        relay.fail_deposits(true);
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        let message = bia.send(ana_peer, "oi", None).unwrap();
        until_deposit_fails(&mut bia).await;
        relay.fail_deposits(false);

        let deposited = until(&mut bia, |e| match e {
            ChatEvent::Deposited { message, .. } => Some(message),
            _ => None,
        })
        .await;
        assert_eq!(deposited, Some(message));
        assert_eq!(relay.deposits().len(), 1);
    }

    /// P21: depósito confirmado arma a varredura por idade para metade da retenção do backend.
    #[tokio::test]
    async fn a_confirmed_deposit_arms_the_age_sweep() {
        let week = std::time::Duration::from_secs(7 * 24 * 3600);
        let (mut bia, _ana, _peer, _relay, _) = deposited_once(Some(week)).await;
        bia.redial.clear(); // o envio offline também agenda rediscagem (P32): aqui só a varredura importa

        assert!(bia.sweep_due.is_some());
        let wake = bia.wake_in().expect("a varredura pede o relógio");
        assert!(
            wake <= week / 4 && wake > week / 4 - Duration::from_secs(60),
            "a varredura roda a cada quarto da retenção (auditoria I2: margem antes de o relay esquecer)"
        );
    }

    /// P21: backend sem retenção declarada não tem o que varrer.
    #[tokio::test]
    async fn no_retention_means_no_age_sweep() {
        let (mut bia, _ana, _peer, _relay, _) = deposited_once(None).await;
        bia.redial.clear(); // o envio offline também agenda rediscagem (P32): aqui só a varredura importa

        assert!(bia.sweep_due.is_none());
        assert_eq!(bia.wake_in(), None);
    }

    /// P21: no prazo, a varredura re-deposita o que ficou velho sem ack, mesmo sem nenhum outro evento.
    #[tokio::test]
    async fn the_age_sweep_redeposits_a_stale_deposit() {
        let (mut bia, mut ana, _peer, relay, _) =
            deposited_once(Some(std::time::Duration::ZERO)).await;
        bia.sweep_due = Some(Instant::now());

        bia.sweep_stale_deposits();

        let deposits = relay.deposits();
        assert_eq!(deposits.len(), 2);
        assert_eq!(text_of(&mut ana, &deposits[1].blob), "oi");
    }

    /// P21: antes do prazo a varredura não faz nada, mesmo com depósito velho.
    #[tokio::test]
    async fn the_age_sweep_waits_for_its_deadline() {
        let (mut bia, _ana, _peer, relay, _) =
            deposited_once(Some(std::time::Duration::ZERO)).await;
        bia.sweep_due = Some(Instant::now() + Duration::from_secs(3600));

        bia.sweep_stale_deposits();

        assert_eq!(relay.deposits().len(), 1);
    }

    /// P21: a varredura não deposita para peer conectado (vale o caminho direto).
    #[tokio::test]
    async fn the_age_sweep_skips_a_connected_peer() {
        let (mut bia, _ana, ana_peer, relay, _) =
            deposited_once(Some(std::time::Duration::ZERO)).await;
        connect_peer(&mut bia, ana_peer);
        bia.sweep_due = Some(Instant::now());

        bia.sweep_stale_deposits();

        assert_eq!(relay.deposits().len(), 1);
    }

    /// P21: enquanto ainda há depósito pendente a varredura se rearma; sem nenhum, ela se desarma.
    #[tokio::test]
    async fn the_age_sweep_rearms_while_deposits_remain_and_stops_after() {
        let week = std::time::Duration::from_secs(7 * 24 * 3600);
        let (mut bia, _ana, ana_peer, _relay, id) = deposited_once(Some(week)).await;
        bia.sweep_due = Some(Instant::now());

        bia.sweep_stale_deposits();
        let again = bia.sweep_due.expect("ainda há depósito: rearma");
        assert!(again > Instant::now() + Duration::from_secs(24 * 3600));

        bia.outbox.remove(&ana_peer, &id).unwrap();
        bia.sweep_due = Some(Instant::now());
        bia.sweep_stale_deposits();
        assert!(bia.sweep_due.is_none(), "nada pendente: desarma");
    }

    // ---- P21, correções da auditoria ----

    /// P21, I2: depois de reiniciar (caixa postal ligada com depósitos já pendentes na outbox), a varredura
    /// é armada; antes só o `Deposited` a armava e o depósito envelhecia sem ninguém re-depositar.
    #[tokio::test]
    async fn turning_the_mailbox_on_arms_the_sweep_when_deposits_are_pending() {
        let week = std::time::Duration::from_secs(7 * 24 * 3600);
        let (mut bia, _ana, _peer, relay, _) = deposited_once(Some(week)).await;
        bia.sweep_due = None;

        bia.set_mailbox(Retaining(
            MemoryMailbox::new(&relay, bia.peer_id()),
            Some(week),
        ));

        assert!(bia.sweep_due.is_some());
    }

    /// P21, I2: sem nada na fila, ligar a caixa postal não arma varredura.
    #[tokio::test]
    async fn turning_the_mailbox_on_with_an_empty_queue_arms_nothing() {
        let (mut bia, _ana, _peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        let week = std::time::Duration::from_secs(7 * 24 * 3600);

        bia.set_mailbox(Retaining(
            MemoryMailbox::new(&relay, bia.peer_id()),
            Some(week),
        ));

        assert!(bia.sweep_due.is_none());
    }

    /// P21: uma retenção minúscula não faz a varredura girar mais que uma vez por segundo.
    #[tokio::test]
    async fn the_sweep_interval_has_a_one_second_floor() {
        let (bia, _ana, _peer, _relay, _) = deposited_once(Some(std::time::Duration::ZERO)).await;

        assert_eq!(bia.sweep_interval(), Some(Duration::from_secs(1)));
    }

    /// P21, S4: uma retenção absurda não estoura a conta do prazo (antes: pânico em `Instant + Duration`).
    #[tokio::test]
    async fn an_absurd_retention_does_not_panic_the_sweep() {
        let (mut bia, _ana, _peer, _relay, _) = deposited_once(Some(Duration::MAX)).await;
        bia.sweep_due = None;

        bia.arm_sweep();
    }

    /// P21, I1: a varredura para depois de `sweep_budget` rodadas por peer (teto de gerações MLS).
    #[tokio::test]
    async fn the_sweep_stops_after_its_round_budget() {
        let (mut bia, _ana, _peer, relay, _) =
            deposited_once(Some(std::time::Duration::ZERO)).await;
        bia.sweep_budget = 2;
        for _ in 0..2 {
            bia.sweep_due = Some(Instant::now());
            bia.sweep_stale_deposits();
            let deposited = until(&mut bia, |e| {
                matches!(e, ChatEvent::Deposited { .. }).then_some(())
            })
            .await;
            assert!(deposited.is_some());
        }
        assert_eq!(relay.deposits().len(), 3, "1 do envio + 2 rodadas");

        bia.sweep_due = Some(Instant::now());
        bia.sweep_stale_deposits();

        assert_eq!(relay.deposits().len(), 3, "esgotou: nada mais sai");
        assert!(bia.sweep_due.is_none(), "e não rearma");
    }

    /// P19 (a) e P21 (b): o receptor recusa uma geração mais de `MAX_FORWARD_DISTANCE` à frente (medido no CI: 2000
    /// puladas passam, 2001 não) e cada reenvio ou re-depósito gasta uma geração. O pior caso por peer é o orçamento
    /// direto + o de depósito + (rodadas da varredura x mensagens por rodada), lidos do `Chat` de verdade: o
    /// `deposit_budget` herda `RETRY_BUDGET` só por uma linha de inicialização, e um teste só das constantes não a veria.
    /// É um limite superior (direto e depósito não correm juntos); `Hello`, anúncios e `send` do usuário usam a folga.
    #[tokio::test]
    async fn the_budgets_sum_stays_below_the_forward_distance() {
        let (bia, _ana, _ana_peer) = bia_and_raw_ana();
        let per_round = u32::try_from(MAILBOX_WINDOW).unwrap();

        let worst = bia.retry_budget + bia.deposit_budget + bia.sweep_budget * per_round;

        assert!(
            worst < kin_crypto::MAX_FORWARD_DISTANCE,
            "pior caso de gerações gastas por peer: {worst}, o receptor tolera {}",
            kin_crypto::MAX_FORWARD_DISTANCE
        );
    }

    /// P40 (medido no crypto no P19 a: 2000 puladas passam e 2001 não). No `Chat` o limite vale igual. Os 3 testes
    /// a seguir fixam o estado atual; uma correção do P40 (ligar o erro ao `Stale`/reset, ADR 0041) inverte o 2 e o 3.
    #[tokio::test]
    async fn a_message_2000_generations_ahead_is_received() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        for _ in 0..2000 {
            wire(&mut ana, "perdida");
        }
        let far = wire(&mut ana, "chegou");

        bia.on_envelope(ana_peer, Envelope::Mls(far));

        let seen = events(&mut bia);
        assert_eq!(received_texts(&seen), ["chegou"], "{seen:?}");
    }

    /// P40: além do limite o `Chat` descarta a mensagem com um `Dropped` (um por mensagem), sem `Stale` e sem
    /// abandonar a conversa. O teste confere a variante do evento, não o texto do motivo (vem do openmls).
    #[tokio::test]
    async fn a_message_2001_generations_ahead_is_dropped_and_the_conversation_stays() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        for _ in 0..2001 {
            wire(&mut ana, "perdida");
        }
        let far = wire(&mut ana, "longe demais");

        bia.on_envelope(ana_peer, Envelope::Mls(far));

        let seen = events(&mut bia);
        assert!(
            matches!(seen.as_slice(), [ChatEvent::Dropped { peer, .. }] if *peer == ana_peer),
            "esperava só um Dropped, veio {seen:?}"
        );
        assert!(bia.conversations.contains_key(&ana_peer));
    }

    /// P40: o receptor só avança aceitando mensagens, e o remetente só produz gerações mais altas: depois da
    /// recusa a seguinte (ainda mais longe) também cai, até que chegue uma de gap pequeno; aí as mais adiante
    /// voltam a passar (o gap conta a partir do que o receptor já aceitou).
    #[tokio::test]
    async fn a_stuck_receiver_drops_every_later_message_until_a_nearer_one_arrives() {
        let (mut bia, mut ana, ana_peer) = bia_and_raw_ana();
        let wires: Vec<Vec<u8>> = (0..2003)
            .map(|i| wire(&mut ana, &format!("m{i}")))
            .collect();
        let mut deliver = |index: usize| {
            bia.on_envelope(ana_peer, Envelope::Mls(wires[index].clone()));
            events(&mut bia)
        };

        let first = deliver(2001);
        let second = deliver(2002);
        let nearer = deliver(1);
        let again = deliver(2002);

        let dropped = |seen: &[ChatEvent]| matches!(seen, [ChatEvent::Dropped { peer, .. }] if *peer == ana_peer);
        assert!(dropped(&first), "2001 devia cair: {first:?}");
        assert!(dropped(&second), "2002 devia cair: {second:?}");
        assert_eq!(received_texts(&nearer), ["m1"], "{nearer:?}");
        assert_eq!(received_texts(&again), ["m2002"], "{again:?}");
    }

    /// P21, I1: conectar zera as rodadas da varredura.
    #[tokio::test]
    async fn connecting_resets_the_sweep_rounds() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.sweep_rounds.insert(ana_peer, 5);

        connect_peer(&mut bia, ana_peer);

        assert!(bia.sweep_rounds.is_empty());
    }

    /// P21, I1: o ack zera as rodadas da varredura.
    #[tokio::test]
    async fn an_ack_resets_the_sweep_rounds() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.send(ana_peer, "oi", None).unwrap();
        let id = first_in_flight(&bia);
        bia.sweep_rounds.insert(ana_peer, 5);

        bia.handle(NodeEvent::MessageDelivered { peer: ana_peer, id });

        assert!(bia.sweep_rounds.is_empty());
    }

    /// P21, I3: o aceite de uma mensagem não apaga o agendamento da outra, recusada, do mesmo peer.
    #[tokio::test]
    async fn an_accepted_deposit_keeps_the_retry_of_another_refused_message() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        let first = bia.send(ana_peer, "um", None).unwrap();
        bia.send(ana_peer, "dois", None).unwrap();
        let id_of = |bia: &Chat, wanted: bool| {
            bia.depositing
                .iter()
                .find(|(_, (_, m))| (*m == first) == wanted)
                .map(|(id, _)| *id)
                .unwrap()
        };
        let (accepted, refused) = (id_of(&bia, true), id_of(&bia, false));

        bia.handle_mailbox(MailboxEvent::DepositFailed {
            id: refused,
            reason: "recusado".into(),
        });
        bia.handle_mailbox(MailboxEvent::Deposited { id: accepted });

        assert!(
            bia.deposit_retry.contains_key(&ana_peer),
            "a segunda ainda precisa de novo depósito"
        );
    }

    /// P21, I4: várias recusas na mesma rodada contam UMA tentativa de backoff (a rampa de 2 s a 60 s vale
    /// com a fila cheia) e UMA geração gasta por recusa (o orçamento).
    #[tokio::test]
    async fn a_whole_refused_round_is_one_backoff_step_and_many_spent_generations() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.retry_base = Duration::from_secs(3600);
        let relay = MemoryRelay::default();
        relay.fail_deposits(true);
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        for i in 0..MAILBOX_WINDOW {
            bia.send(ana_peer, i.to_string(), None).unwrap();
        }
        for _ in 0..MAILBOX_WINDOW {
            until_deposit_fails(&mut bia).await;
        }

        assert_eq!(bia.deposit_retry[&ana_peer].attempts, 1);
        assert_eq!(bia.deposit_spent[&ana_peer], MAILBOX_WINDOW as u32);
    }

    /// P21, I4: um aceite zera a conta de gerações gastas.
    #[tokio::test]
    async fn an_accepted_deposit_resets_the_spent_generations() {
        let (mut bia, ana_peer, relay) = bia_with_a_refused_deposit().await;
        assert_eq!(bia.deposit_spent[&ana_peer], 1);
        relay.fail_deposits(false);
        make_deposit_due(&mut bia, ana_peer);
        bia.flush_due_deposits();
        until(&mut bia, |e| {
            matches!(e, ChatEvent::Deposited { .. }).then_some(())
        })
        .await;

        assert!(bia.deposit_spent.is_empty());
    }

    /// P21, S3: uma recusa tardia de um peer que acabou de conectar não cria agendamento.
    #[tokio::test]
    async fn a_late_refusal_for_a_connected_peer_schedules_nothing() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        bia.send(ana_peer, "oi", None).unwrap();
        let id = *bia.depositing.keys().next().unwrap();
        connect_peer(&mut bia, ana_peer);

        bia.handle_mailbox(MailboxEvent::DepositFailed {
            id,
            reason: "tardia".into(),
        });

        assert!(bia.deposit_retry.is_empty());
        assert!(bia.deposit_spent.is_empty());
    }

    // ---- P32: reconexão automática ----

    fn addr(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    /// P32:o peer informa onde escuta (o que o transporte entrega depois do `identify`).
    fn identify(bia: &mut Chat, peer: PeerId, listen: &[&str]) {
        bia.handle(NodeEvent::PeerIdentified {
            peer,
            listen_addrs: listen.iter().map(|a| addr(a)).collect(),
            observed_addr: addr("/ip4/203.0.113.9/tcp/1"),
        });
    }

    /// P32:vence o prazo da rediscagem de `peer` sem esperar.
    fn make_redial_due(bia: &mut Chat, peer: PeerId) {
        bia.redial
            .get_mut(&peer)
            .expect("sem rediscagem agendada")
            .due = Instant::now();
    }

    /// P32:Bia com Ana conectada e uma mensagem na fila (em voo), depois Ana cai.
    fn bia_after_ana_dropped_with_a_queue() -> (Chat, PeerId) {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);
        bia.send(ana_peer, "oi", None).unwrap();
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        (bia, ana_peer)
    }

    const GLOBAL_A: &str = "/ip4/203.0.113.10/tcp/4001";
    const GLOBAL_B: &str = "/ip4/203.0.113.11/tcp/4001";

    /// P32:peer que cai com mensagem na fila agenda a primeira rediscagem.
    #[tokio::test]
    async fn a_dropped_peer_with_a_queue_is_scheduled_for_redial() {
        let (bia, ana_peer) = bia_after_ana_dropped_with_a_queue();

        assert_eq!(bia.redial[&ana_peer].attempts, 1);
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
    }

    /// P32:sem nada na fila não há por que rediscar (só a caixa postal e o mDNS trazem o peer de volta).
    #[tokio::test]
    async fn a_dropped_peer_without_a_queue_is_not_redialed() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        connect_peer(&mut bia, ana_peer);

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));

        assert!(bia.redial.is_empty());
    }

    /// P32:mensagem enfileirada com o peer que nunca conectou nesta execução também agenda.
    #[tokio::test]
    async fn an_offline_send_schedules_a_redial() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();

        bia.send(ana_peer, "oi", None).unwrap();

        assert_eq!(bia.redial[&ana_peer].attempts, 1);
    }

    /// P32:antes do prazo nada é discado; no prazo disca o peer com os endereços que ele informou.
    #[tokio::test]
    async fn the_redial_waits_for_its_deadline_then_dials_the_learned_addresses() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_base = Duration::from_secs(3600);
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();

        bia.flush_due_redials();
        assert!(bia.dial_log.is_empty(), "o prazo não venceu");

        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        assert_eq!(bia.dial_log, [(ana_peer, vec![addr(GLOBAL_A)])]);
        assert_eq!(
            bia.redial[&ana_peer].state,
            RedialState::InFlight,
            "disparou: espera o resultado do dial"
        );
    }

    /// P32:o que o peer informa passa pelo mesmo filtro dos endereços de terceiros (sem loopback, rede
    /// privada nem DNS), no máximo `CONTACT_DIAL_ADDRS`, e a informação nova substitui a velha.
    #[tokio::test]
    async fn learned_addresses_are_filtered_bounded_and_replaced() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(
            &mut bia,
            ana_peer,
            &[
                "/ip4/127.0.0.1/tcp/4001",
                "/ip4/192.168.0.5/tcp/4001",
                "/dnsaddr/example.com",
                "/ip4/203.0.113.1/tcp/1",
                "/ip4/203.0.113.2/tcp/1",
                "/ip4/203.0.113.3/tcp/1",
                "/ip4/203.0.113.4/tcp/1",
                "/ip4/203.0.113.5/tcp/1",
            ],
        );
        assert_eq!(
            bia.redial_targets(&ana_peer),
            [
                addr("/ip4/203.0.113.1/tcp/1"),
                addr("/ip4/203.0.113.2/tcp/1"),
                addr("/ip4/203.0.113.3/tcp/1"),
                addr("/ip4/203.0.113.4/tcp/1"),
            ]
        );

        identify(&mut bia, ana_peer, &[GLOBAL_B]);
        assert_eq!(
            bia.redial_targets(&ana_peer)[0],
            addr(GLOBAL_B),
            "a informação nova vai na frente"
        );
        assert!(bia.redial_targets(&ana_peer).len() <= CONTACT_DIAL_ADDRS);
    }

    /// P32:peer sem conversa não entra em `peer_addrs` (memória limitada pelo número de contatos).
    #[tokio::test]
    async fn addresses_of_a_peer_without_a_conversation_are_ignored() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let stranger = PeerId::random();

        identify(&mut bia, stranger, &[GLOBAL_A]);

        assert!(bia.peer_addrs.is_empty());
    }

    /// P32:o `identify` chega com a conexão, antes de a conversa existir (quem disca com `dial` não tem
    /// `expected`). O endereço informado nessa janela tem de valer na rediscagem depois da queda.
    #[tokio::test]
    async fn addresses_told_before_the_conversation_exists_are_used_to_redial() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let conversation = bia.conversations.remove(&ana_peer).unwrap();
        bia.connected.insert(ana_peer);

        identify(&mut bia, ana_peer, &[GLOBAL_A]);

        bia.conversations.insert(ana_peer, conversation);
        bia.send(ana_peer, "oi", None).unwrap();
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();

        assert_eq!(bia.dial_log, [(ana_peer, vec![addr(GLOBAL_A)])]);
    }

    /// P32:estranho conectado só ocupa vaga em `peer_addrs` enquanto a conexão durar.
    #[tokio::test]
    async fn addresses_of_a_connected_stranger_are_dropped_when_it_disconnects() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let stranger = PeerId::random();
        bia.connected.insert(stranger);

        identify(&mut bia, stranger, &[GLOBAL_A]);
        assert!(bia.peer_addrs.contains_key(&stranger), "conectado: guarda");

        bia.handle(NodeEvent::PeerDisconnected(stranger));
        assert!(bia.peer_addrs.is_empty(), "caiu sem conversa: esquece");
    }

    /// P32:com o mapa no teto, estranho conectado não entra (e quem já estava continua).
    #[tokio::test]
    async fn a_connected_stranger_cannot_push_past_the_cap() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_B]);
        for _ in 1..MAX_KNOWN_DEVICES {
            bia.peer_addrs
                .insert(PeerId::random(), vec![addr(GLOBAL_A)]);
        }
        let stranger = PeerId::random();
        bia.connected.insert(stranger);

        identify(&mut bia, stranger, &[GLOBAL_A]);

        assert_eq!(bia.peer_addrs.len(), MAX_KNOWN_DEVICES);
        assert!(!bia.peer_addrs.contains_key(&stranger));
        assert!(bia.peer_addrs.contains_key(&ana_peer));
    }

    /// P32 (auditoria #1): estranhos conectados enchem o mapa primeiro; o contato com conversa que informa o
    /// endereço depois despeja um estranho em vez de ser descartado.
    #[tokio::test]
    async fn a_contact_evicts_a_stranger_when_the_map_is_full() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let strangers: Vec<PeerId> = (0..MAX_KNOWN_DEVICES).map(|_| PeerId::random()).collect();
        for stranger in &strangers {
            bia.connected.insert(*stranger);
            identify(&mut bia, *stranger, &[GLOBAL_A]);
        }
        assert_eq!(bia.peer_addrs.len(), MAX_KNOWN_DEVICES, "mapa cheio");

        identify(&mut bia, ana_peer, &[GLOBAL_B]);

        assert_eq!(bia.redial_targets(&ana_peer), [addr(GLOBAL_B)]);
        assert_eq!(bia.peer_addrs.len(), MAX_KNOWN_DEVICES, "o teto vale");
        assert_eq!(
            strangers
                .iter()
                .filter(|s| bia.peer_addrs.contains_key(s))
                .count(),
            MAX_KNOWN_DEVICES - 1,
            "um estranho saiu"
        );
    }

    /// P32 (auditoria #3): peer com handshake esperado (`expected`) que cai antes da conversa nascer mantém o
    /// endereço aprendido (como antes de a janela pré-conversa existir).
    #[tokio::test]
    async fn an_expected_peer_keeps_its_addresses_when_it_drops_before_the_handshake() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let peer = PeerId::random();
        let identity = invite_for(&StandaloneIdentity::generate())
            .identity()
            .clone();
        bia.expected.insert(peer, identity);
        bia.connected.insert(peer);
        identify(&mut bia, peer, &[GLOBAL_A]);

        bia.handle(NodeEvent::PeerDisconnected(peer));

        assert!(bia.peer_addrs.contains_key(&peer));
    }

    /// P32:estranho conectado que só anuncia IP privado ou loopback não deixa nada (mesmo filtro).
    #[tokio::test]
    async fn a_connected_stranger_with_only_private_addresses_leaves_nothing() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let stranger = PeerId::random();
        bia.connected.insert(stranger);

        identify(
            &mut bia,
            stranger,
            &["/ip4/127.0.0.1/tcp/4001", "/ip4/192.168.0.5/tcp/4001"],
        );

        assert!(bia.peer_addrs.is_empty());
    }

    /// P32 a: o endereço que um contato com conversa informa vai também para o banco.
    #[tokio::test]
    async fn a_learned_address_of_a_contact_is_written_to_the_outbox() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();

        identify(&mut bia, ana_peer, &[GLOBAL_A]);

        assert_eq!(bia.outbox.peer_addrs(&ana_peer).unwrap(), [addr(GLOBAL_A)]);
    }

    /// P32 a (auditoria #1): o mesmo endereço informado de novo é gravado de novo, então uma gravação que
    /// falhou (disco cheio, banco ocupado) é refeita no próximo `identify` em vez de ficar só na memória.
    #[tokio::test]
    async fn an_unchanged_address_is_written_again_on_the_next_identify() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.outbox.forget_peer(&ana_peer).unwrap(); // some com a linha, como uma gravação que falhou
        assert!(bia.outbox.peer_addrs(&ana_peer).unwrap().is_empty());

        identify(&mut bia, ana_peer, &[GLOBAL_A]);

        assert_eq!(bia.outbox.peer_addrs(&ana_peer).unwrap(), [addr(GLOBAL_A)]);
    }

    /// P32 a: o endereço da janela pré-conversa (só em memória) vai para o banco quando a conversa nasce.
    #[tokio::test]
    async fn an_address_told_before_the_conversation_is_written_when_it_is_born() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        let conversation = bia.conversations.remove(&ana_peer).unwrap();
        bia.connected.insert(ana_peer);
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        assert!(
            bia.outbox.peer_addrs(&ana_peer).unwrap().is_empty(),
            "sem conversa, nada no disco"
        );

        bia.ready(ana_peer, conversation).unwrap();

        assert_eq!(bia.outbox.peer_addrs(&ana_peer).unwrap(), [addr(GLOBAL_A)]);
    }

    /// P32 a: estranho conectado (sem conversa) nunca escreve no disco.
    #[tokio::test]
    async fn the_address_of_a_stranger_is_never_written() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let stranger = PeerId::random();
        bia.connected.insert(stranger);

        identify(&mut bia, stranger, &[GLOBAL_A]);

        assert!(bia.outbox.peer_addrs(&stranger).unwrap().is_empty());
    }

    /// P32 a: depois de reiniciar, o contato com fila é rediscado pelo endereço do disco, sem nenhum envio
    /// novo, e o que o filtro não aceita (rede privada gravada à mão) não é discado.
    #[tokio::test]
    async fn after_a_restart_a_contact_with_a_queue_is_redialed_from_the_stored_address() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.outbox
            .set_peer_addrs(
                &ana_peer,
                &[addr(GLOBAL_A), addr("/ip4/192.168.0.5/tcp/4001")],
            )
            .unwrap();
        bia.outbox
            .enqueue(&ana_peer, &Message::new("oi".into(), None))
            .unwrap();
        assert!(
            bia.peer_addrs.is_empty(),
            "memória vazia, como depois de reiniciar"
        );

        bia.restore_peer_addrs();

        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        assert_eq!(bia.dial_log, [(ana_peer, vec![addr(GLOBAL_A)])]);
    }

    /// P32 a: reaberto com a fila vazia, o endereço volta para a memória mas nada é agendado.
    #[tokio::test]
    async fn after_a_restart_an_empty_queue_schedules_no_redial() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.outbox
            .set_peer_addrs(&ana_peer, &[addr(GLOBAL_A)])
            .unwrap();

        bia.restore_peer_addrs();

        assert_eq!(bia.redial_targets(&ana_peer), [addr(GLOBAL_A)]);
        assert!(bia.redial.is_empty());
    }

    /// P32 a: linha de peer sem conversa (sobra de um peer esquecido) não volta para a memória.
    #[tokio::test]
    async fn after_a_restart_the_stored_address_of_a_peer_without_a_conversation_is_ignored() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let gone = PeerId::random();
        bia.outbox.set_peer_addrs(&gone, &[addr(GLOBAL_A)]).unwrap();

        bia.restore_peer_addrs();

        assert!(!bia.peer_addrs.contains_key(&gone));
    }

    /// P32:sem endereço informado, valem os do convite do contato.
    #[tokio::test]
    async fn the_contact_invite_addresses_are_the_fallback() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.contact_devices
            .insert(ana_peer, invite_for(&StandaloneIdentity::generate()));

        assert_eq!(
            bia.redial_targets(&ana_peer),
            [addr("/ip4/203.0.113.1/tcp/1")]
        );
    }

    /// P32:a espera é 2 s, 4 s, 8 s... e para no teto de 5 min; muitas falhas não estouram a conta.
    #[tokio::test]
    async fn the_redial_wait_doubles_up_to_the_cap() {
        let (bia, _ana, _peer) = bia_and_raw_ana();
        let secs = |attempts| bia.redial_backoff(attempts).as_secs();
        let waits: Vec<u64> = (1..=10).map(secs).collect();
        assert_eq!(waits, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        assert_eq!(secs(1000), 300, "sem estouro de aritmética");
    }

    /// P32:o prazo agendado tem jitter de no máximo 20% para cada lado (dois peers não rediscam em sincronia).
    #[tokio::test]
    async fn the_scheduled_deadline_has_a_bounded_jitter() {
        for _ in 0..20 {
            let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
            bia.redial_base = Duration::from_secs(3600);
            bia.redial_cap = Duration::from_secs(86_400); // acima da base, senão o teto corta
            let before = Instant::now();
            bia.send(ana_peer, "oi", None).unwrap();
            let after = Instant::now();

            let due = bia.redial[&ana_peer].due;
            assert!(
                due >= before + Duration::from_secs(2880),
                "jitter abaixo de -20%"
            );
            assert!(
                due <= after + Duration::from_secs(4320),
                "jitter acima de +20%"
            );
        }
    }

    /// P32 (i): o prazo agendado se espalha para os dois lados da espera base; sem jitter, ou com ele
    /// menor que ±15% ou só para um lado, cai. É sorteio: cada lado passa dos 15% em 1 de cada 8 amostras,
    /// então a chance de falhar no código certo é de 2 x (7/8)^200, cerca de 5 em 10^12.
    #[tokio::test]
    async fn the_redial_jitter_spreads_the_deadlines_both_ways() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_base = Duration::from_secs(3600);
        bia.redial_cap = Duration::from_secs(86_400);

        let waits: Vec<Duration> = (0..200)
            .map(|_| {
                let before = Instant::now();
                bia.redial_next(ana_peer, 1);
                bia.redial[&ana_peer].due.duration_since(before)
            })
            .collect();

        let shortest = waits.iter().min().unwrap();
        let longest = waits.iter().max().unwrap();
        assert!(
            *shortest < Duration::from_secs(3060) && *longest > Duration::from_secs(4140),
            "o jitter não chega a 15% nos dois lados de 3600 s: de {shortest:?} a {longest:?}"
        );
        // O teto de ±20% também entra aqui: com 20 sorteios, o teste vizinho só pega um jitter um pouco
        // mais largo por sorte. O segundo a mais cobre o tempo entre o `before` e o `now` do prazo.
        assert!(
            *shortest >= Duration::from_secs(2880) && *longest <= Duration::from_secs(4321),
            "o jitter passa de 20%: de {shortest:?} a {longest:?}"
        );
    }

    /// P32:o dial falhou: agenda o próximo, com espera maior (2 falhas = o dobro da base).
    #[tokio::test]
    async fn a_failed_dial_schedules_the_next_one_with_a_longer_wait() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_base = Duration::from_secs(3600);
        bia.redial_cap = Duration::from_secs(86_400);
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();

        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "sem rota".into(),
        });

        assert_eq!(bia.redial[&ana_peer].attempts, 2);
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
        assert!(
            bia.redial[&ana_peer].due > Instant::now() + Duration::from_secs(5700),
            "2 falhas: ~2 x 3600 s, menos o jitter"
        );
    }

    /// P32:uma falha que chega com a rediscagem ainda esperando o prazo (dial antigo) não dobra a espera.
    #[tokio::test]
    async fn a_late_failure_while_waiting_does_not_double_the_wait() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.send(ana_peer, "oi", None).unwrap();

        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "antiga".into(),
        });

        assert_eq!(bia.redial[&ana_peer].attempts, 1);
    }

    /// P32:depois de `redial_budget` tentativas o registro esgota: sem timer, e o orçamento de 3 dá exatamente
    /// 2 dials (a tentativa 1 é a primeira espera; a 3ª é a que esgota). Falha avulsa de outro dial não conta.
    #[tokio::test]
    async fn the_redial_budget_stops_the_timer_and_the_dials() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_budget = 3;
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        for _ in 1..=2 {
            make_redial_due(&mut bia, ana_peer);
            bia.flush_due_redials();
            bia.handle(NodeEvent::DialFailed {
                peer: Some(ana_peer),
                reason: "sem rota".into(),
            });
        }

        assert_eq!(bia.redial[&ana_peer].state, RedialState::Exhausted);
        assert_eq!(bia.redial[&ana_peer].attempts, 3);
        assert_eq!(bia.dial_log.len(), 2);
        assert_eq!(bia.wake_in(), None);

        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "de outro dial".into(),
        });
        assert_eq!(bia.dial_log.len(), 2, "esgotado: nada mais é discado");
        assert_eq!(
            bia.redial[&ana_peer].attempts, 3,
            "e a falha avulsa não conta"
        );
    }

    /// P32,I2: esgotado o orçamento, uma mensagem nova rearma UMA tentativa; depois dela volta a esgotar.
    #[tokio::test]
    async fn a_new_message_rearms_one_attempt_after_the_budget_is_exhausted() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_budget = 2;
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "um", None).unwrap();
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "sem rota".into(),
        });
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Exhausted);

        bia.send(ana_peer, "dois", None).unwrap();
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting, "rearmou");
        assert!(bia.wake_in().is_some());

        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "sem rota".into(),
        });
        assert_eq!(bia.dial_log.len(), 2, "uma tentativa a mais, não um laço");
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Exhausted);
    }

    /// P32,I2: o dial que não deu notícia (nem `DialFailed` nem conexão) conta como falha no prazo.
    #[tokio::test]
    async fn an_in_flight_dial_that_never_reports_counts_as_a_failure() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        assert_eq!(bia.redial[&ana_peer].state, RedialState::InFlight);
        let left = bia.redial[&ana_peer]
            .due
            .saturating_duration_since(Instant::now());
        assert!(left > Duration::from_secs(50) && left <= REDIAL_INFLIGHT);

        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();

        assert_eq!(bia.redial[&ana_peer].attempts, 2);
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
        assert_eq!(bia.dial_log.len(), 1, "contou a falha sem discar de novo");
    }

    /// P32,S2: a falha da rediscagem de fundo não vira um `ChatEvent::DialFailed` por tentativa.
    #[tokio::test]
    async fn a_background_redial_failure_is_not_surfaced_as_an_event() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        events(&mut bia);
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();

        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "sem rota".into(),
        });

        assert!(
            !events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::DialFailed { .. })),
            "a falha é do registro, não da aplicação"
        );
    }

    /// P32,S1: um `DialFailed` de outro dial (mDNS, `/dial` manual) sem rediscagem em andamento segue
    /// visível para a aplicação e não cria registro.
    #[tokio::test]
    async fn a_failure_of_another_dial_is_still_surfaced() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();

        bia.handle(NodeEvent::DialFailed {
            peer: Some(ana_peer),
            reason: "manual".into(),
        });

        assert!(
            events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::DialFailed { .. }))
        );
        assert!(bia.redial.is_empty());
    }

    /// P32:um dial que falha para peer sem conversa não cria rediscagem.
    #[tokio::test]
    async fn a_failed_dial_to_a_peer_without_a_conversation_schedules_nothing() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();

        bia.handle(NodeEvent::DialFailed {
            peer: Some(PeerId::random()),
            reason: "sem rota".into(),
        });

        assert!(bia.redial.is_empty());
    }

    /// P32:conectar apaga a rediscagem agendada.
    #[tokio::test]
    async fn connecting_clears_the_redial() {
        let (mut bia, ana_peer) = bia_after_ana_dropped_with_a_queue();
        assert!(bia.redial.contains_key(&ana_peer));

        connect_peer(&mut bia, ana_peer);

        assert!(bia.redial.is_empty());
    }

    /// P32:prazo vencido com a fila já vazia (a mensagem saiu por outro caminho) não disca e esquece o registro.
    #[tokio::test]
    async fn a_due_redial_with_an_empty_queue_forgets_and_does_not_dial() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        let message = bia.send(ana_peer, "oi", None).unwrap();
        bia.outbox.remove(&ana_peer, &message).unwrap();
        make_redial_due(&mut bia, ana_peer);

        bia.flush_due_redials();

        assert!(bia.dial_log.is_empty());
        assert!(bia.redial.is_empty());
    }

    /// P32:prazo vencido com o peer já reconectado não disca.
    #[tokio::test]
    async fn a_due_redial_for_a_connected_peer_does_not_dial() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        make_redial_due(&mut bia, ana_peer);
        bia.connected.insert(ana_peer);

        bia.flush_due_redials();

        assert!(bia.dial_log.is_empty());
        assert!(bia.redial.is_empty());
    }

    /// P32,I2: sem nenhum endereço (nem informado nem do convite) não há o que discar: conta como tentativa e
    /// reagenda com espera maior, sem discar; ao aprender um endereço, a próxima tentativa disca.
    #[tokio::test]
    async fn a_due_redial_without_any_address_backs_off_and_dials_once_one_is_learned() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.send(ana_peer, "oi", None).unwrap();
        make_redial_due(&mut bia, ana_peer);

        bia.flush_due_redials();

        assert!(bia.dial_log.is_empty());
        assert_eq!(bia.redial[&ana_peer].attempts, 2);
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
        assert!(bia.wake_in().is_some(), "não ficou preso: tenta de novo");

        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        make_redial_due(&mut bia, ana_peer);
        bia.flush_due_redials();
        assert_eq!(bia.dial_log, [(ana_peer, vec![addr(GLOBAL_A)])]);
    }

    /// P32,I5: a outbox que não responde não é "fila vazia": o registro fica e reagenda.
    #[tokio::test]
    async fn an_unreadable_queue_keeps_the_redial_and_reschedules() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        make_redial_due(&mut bia, ana_peer);
        bia.outbox
            .run_sql("ALTER TABLE kin_outbox RENAME TO kin_outbox_quebrada");

        bia.flush_due_redials();

        assert_eq!(bia.redial[&ana_peer].attempts, 2);
        assert_eq!(bia.redial[&ana_peer].state, RedialState::Waiting);
        assert!(bia.dial_log.is_empty());
    }

    /// P32,I6: depois de `untrust`, a identidade desconfiada deixa de ser rediscada e o registro some.
    #[tokio::test]
    async fn a_distrusted_identity_is_no_longer_redialed() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        let ana = bia
            .sole_identity(&ana_peer)
            .expect("conversa com 1 identidade");
        bia.untrust(&ana).unwrap();
        make_redial_due(&mut bia, ana_peer);

        bia.flush_due_redials();

        assert!(bia.dial_log.is_empty());
        assert!(bia.redial.is_empty());
    }

    /// P32,I3: o `identify` que chega antes de a conversa existir (handshake esperado por `accept`) já vale.
    #[tokio::test]
    async fn addresses_are_learned_for_a_peer_whose_handshake_is_expected() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let invite = invite_for(&StandaloneIdentity::generate());
        let peer = invite.peer_id();
        bia.expected.insert(peer, invite.identity().clone());

        identify(&mut bia, peer, &[GLOBAL_A]);

        assert_eq!(bia.redial_targets(&peer), [addr(GLOBAL_A)]);
    }

    /// P32,I3: o convite aceito vira o último recurso de endereço da rediscagem.
    #[tokio::test]
    async fn an_accepted_invite_keeps_its_addresses_for_the_redial() {
        let (mut bia, _ana, _ana_peer) = bia_and_raw_ana();
        let invite = invite_for(&StandaloneIdentity::generate());

        bia.accept(&invite).unwrap();

        assert_eq!(
            bia.redial_targets(&invite.peer_id()),
            [addr("/ip4/203.0.113.1/tcp/1")]
        );
    }

    /// P32,I3: uma lista que o filtro esvazia (peer na LAN que só anuncia IP privado) não apaga a velha, e a
    /// informação nova vai na frente da velha.
    #[tokio::test]
    async fn learned_addresses_merge_and_an_emptied_list_keeps_the_old_ones() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        identify(&mut bia, ana_peer, &[GLOBAL_A]);

        identify(&mut bia, ana_peer, &["/ip4/192.168.0.5/tcp/4001"]);
        assert_eq!(bia.redial_targets(&ana_peer), [addr(GLOBAL_A)]);

        identify(&mut bia, ana_peer, &[GLOBAL_B]);
        assert_eq!(
            bia.redial_targets(&ana_peer),
            [addr(GLOBAL_B), addr(GLOBAL_A)]
        );
    }

    /// P32,I1: o filtro de endereço de contato não deixa passar IPv4 embutido em IPv6, NAT64, 6to4, Teredo,
    /// multicast nem as faixas reservadas do IPv4, que um contato usaria para me fazer discar a minha rede.
    #[test]
    fn contact_filter_rejects_embedded_and_special_addresses() {
        for bad in [
            "/ip6/::ffff:10.0.0.1/tcp/80",
            "/ip6/::ffff:127.0.0.1/tcp/80",
            "/ip6/::ffff:169.254.169.254/tcp/80",
            "/ip6/::10.0.0.1/tcp/80",
            "/ip6/64:ff9b::a00:1/tcp/80",
            "/ip6/2002:a00:1::1/tcp/80",
            "/ip6/2001:0:4136:e378::1/tcp/80",
            "/ip6/fec0::1/tcp/80",
            "/ip6/ff02::1/tcp/80",
            "/ip4/224.0.0.1/tcp/80",
            "/ip4/240.0.0.1/tcp/80",
            "/ip4/0.1.2.3/tcp/80",
            "/ip4/192.0.0.8/tcp/80",
            "/ip4/198.18.0.1/tcp/80",
        ] {
            assert!(
                !dialable(&bad.parse::<Multiaddr>().unwrap(), false),
                "{bad}"
            );
        }
        for good in ["/ip6/2606:4700::1111/tcp/443", "/ip4/8.8.8.8/tcp/443"] {
            assert!(
                dialable(&good.parse::<Multiaddr>().unwrap(), false),
                "{good}"
            );
        }
    }

    /// P32,I4: de irmão vale quase tudo, mas nunca "qualquer endereço" nem multicast, e há teto de quantidade.
    #[test]
    fn sibling_filter_rejects_unspecified_and_multicast_and_is_bounded() {
        let ok = |s: &str| s.parse::<Multiaddr>().unwrap();
        assert!(!dialable(&ok("/ip4/0.0.0.0/tcp/1"), true));
        assert!(!dialable(&ok("/ip6/::/tcp/1"), true));
        assert!(!dialable(&ok("/ip4/224.0.0.1/tcp/1"), true));
        assert!(!dialable(&ok("/ip6/ff02::1/tcp/1"), true));
        let many: Vec<Multiaddr> = (1..=40)
            .map(|n| ok(&format!("/ip4/203.0.113.{n}/tcp/1")))
            .collect();
        assert_eq!(dial_addrs(&many, true).len(), SIBLING_DIAL_ADDRS);
    }

    /// P32:esquecer o peer (conversa caiu) apaga a rediscagem e os endereços dele.
    #[tokio::test]
    async fn dropping_a_peer_clears_its_redial_and_addresses() {
        let mut r = revoked_ana();
        r.bia.redial.insert(
            r.ana_peer,
            Redial {
                attempts: 1,
                due: Instant::now(),
                state: RedialState::Waiting,
            },
        );
        r.bia.peer_addrs.insert(r.ana_peer, vec![addr(GLOBAL_A)]);
        r.bia.invite_addrs.insert(r.ana_peer, vec![addr(GLOBAL_B)]);

        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        assert!(!r.bia.is_ready(&r.ana_peer), "a conversa caiu");
        assert!(!r.bia.redial.contains_key(&r.ana_peer));
        assert!(!r.bia.peer_addrs.contains_key(&r.ana_peer));
        assert!(!r.bia.invite_addrs.contains_key(&r.ana_peer));
    }

    /// P32:o relógio acorda no prazo da rediscagem.
    #[tokio::test]
    async fn the_clock_wakes_for_the_redial_deadline() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_base = Duration::from_secs(3600);
        bia.redial_cap = Duration::from_secs(86_400); // acima da base, senão o teto corta
        assert_eq!(bia.wake_in(), None);

        bia.send(ana_peer, "oi", None).unwrap();

        let wake = bia.wake_in().expect("com rediscagem agendada, acorda");
        assert!(wake <= Duration::from_secs(4320) && wake > Duration::from_secs(2800));
    }

    /// P32:o laço do `next_event` de fato acorda no prazo e rediscaa sozinho, sem tráfego algum.
    #[tokio::test]
    async fn next_event_redials_by_itself() {
        let (mut bia, _ana, ana_peer) = bia_and_raw_ana();
        bia.redial_base = Duration::from_millis(10);
        identify(&mut bia, ana_peer, &[GLOBAL_A]);
        bia.send(ana_peer, "oi", None).unwrap();
        events(&mut bia); // o `Queued` do envio sairia já, sem o laço esperar o relógio

        let _ = tokio::time::timeout(Duration::from_millis(500), bia.next_event()).await;

        assert!(
            bia.dial_log.iter().any(|(peer, _)| *peer == ana_peer),
            "o Tick não rediscou"
        );
    }

    /// Caixa postal que só anota as listas de relays que o `Chat` lhe ensina.
    type Learned = std::sync::Arc<std::sync::Mutex<Vec<(PeerId, Vec<String>)>>>;

    struct Taught(Learned);

    impl Mailbox for Taught {
        fn attach(&mut self, _events: futures::channel::mpsc::UnboundedSender<MailboxEvent>) {}

        fn deposit(&mut self, _to: PeerId, _blob: Vec<u8>) -> DepositId {
            DepositId(0)
        }

        fn learn_relays(&mut self, peer: PeerId, relays: Vec<String>) {
            self.0.lock().unwrap().push((peer, relays));
        }
    }

    fn taught_bia() -> (Chat, Conversation, PeerId, Learned) {
        let (mut bia, ana, ana_peer) = bia_and_raw_ana();
        let taught = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        bia.set_mailbox(Taught(taught.clone()));
        (bia, ana, ana_peer, taught)
    }

    fn relay_list_wire(ana: &mut Conversation, relays: &[&str]) -> Vec<u8> {
        let relays = relays.iter().map(|s| (*s).to_string()).collect();
        ana.encrypt(&Payload::RelayList(relays).encode()).unwrap()
    }

    /// P23: uma lista válida do contato é guardada, ensinada à caixa postal e não vira mensagem.
    #[tokio::test]
    async fn a_valid_relay_list_is_stored_taught_and_not_shown_as_a_message() {
        let (mut bia, mut ana, ana_peer, taught) = taught_bia();
        let wire = relay_list_wire(&mut ana, &["wss://a.example", "wss://b.example"]);

        bia.on_mls(ana_peer, &wire).unwrap();

        let expected = vec!["wss://a.example".to_string(), "wss://b.example".to_string()];
        assert_eq!(*taught.lock().unwrap(), [(ana_peer, expected.clone())]);
        assert_eq!(
            bia.outbox.peer_relays(&ana_peer).unwrap(),
            Some(expected.clone())
        );
        assert_eq!(
            events(&mut bia),
            [ChatEvent::PeerRelays {
                peer: ana_peer,
                relays: expected
            }]
        );
    }

    /// P23: lista hostil (host local, itens demais, lixo) é recusada e nada muda.
    #[tokio::test]
    async fn a_hostile_relay_list_is_refused_and_changes_nothing() {
        for hostile in [
            vec!["ws://localhost:7777"],
            vec!["wss://127.0.0.1"],
            vec![
                "wss://a.example",
                "wss://b.example",
                "wss://c.example",
                "wss://d.example",
            ],
            vec![],
        ] {
            let (mut bia, mut ana, ana_peer, taught) = taught_bia();
            let wire = relay_list_wire(&mut ana, &hostile);

            assert!(bia.on_mls(ana_peer, &wire).is_err(), "aceitou {hostile:?}");

            assert!(taught.lock().unwrap().is_empty(), "ensinou {hostile:?}");
            assert_eq!(bia.outbox.peer_relays(&ana_peer).unwrap(), None);
        }
    }

    /// P23: uma lista inválida depois de uma válida não apaga a válida.
    #[tokio::test]
    async fn a_bad_list_after_a_good_one_keeps_the_good_one() {
        let (mut bia, mut ana, ana_peer, taught) = taught_bia();
        let good = relay_list_wire(&mut ana, &["wss://a.example"]);
        let bad = relay_list_wire(&mut ana, &["ws://localhost:7777"]);

        bia.on_mls(ana_peer, &good).unwrap();
        assert!(bia.on_mls(ana_peer, &bad).is_err());

        assert_eq!(taught.lock().unwrap().len(), 1);
        assert_eq!(
            bia.outbox.peer_relays(&ana_peer).unwrap(),
            Some(vec!["wss://a.example".to_string()])
        );
    }

    /// P23: a última lista válida vence a anterior.
    #[tokio::test]
    async fn the_latest_valid_list_replaces_the_previous_one() {
        let (mut bia, mut ana, ana_peer, taught) = taught_bia();
        let first = relay_list_wire(&mut ana, &["wss://velho.example"]);
        let second = relay_list_wire(&mut ana, &["wss://novo.example"]);

        bia.on_mls(ana_peer, &first).unwrap();
        bia.on_mls(ana_peer, &second).unwrap();

        assert_eq!(
            taught.lock().unwrap().last().unwrap().1,
            ["wss://novo.example"]
        );
        assert_eq!(
            bia.outbox.peer_relays(&ana_peer).unwrap(),
            Some(vec!["wss://novo.example".to_string()])
        );
    }

    /// P23: o payload de controle truncado é malformado, não pânico.
    #[tokio::test]
    async fn a_truncated_relay_list_payload_is_malformed() {
        let (mut bia, mut ana, ana_peer, taught) = taught_bia();
        let mut plaintext = Payload::RelayList(vec!["wss://a.example".into()]).encode();
        plaintext.truncate(plaintext.len() - 3);
        let wire = ana.encrypt(&plaintext).unwrap();

        let err = bia.on_mls(ana_peer, &wire).unwrap_err();

        assert!(matches!(err, Error::Malformed), "{err:?}");
        assert!(taught.lock().unwrap().is_empty());
    }

    /// Adiciona a `bia` um device novo de `identity` (conversa pronta) e devolve o Peer ID dele e a
    /// ponta crua da conversa, para ler o que a Bia cifrar.
    fn add_device_of(bia: &mut Chat, identity: &StandaloneIdentity) -> (PeerId, Conversation) {
        let (peer, raw, _) = add_device_with_invite(bia, identity);
        (peer, raw)
    }

    /// Como [`add_device_of`], e devolve também o convite que esse device anunciaria de si (com o
    /// certificado real e um endereço global de teste).
    fn add_device_with_invite(
        bia: &mut Chat,
        identity: &StandaloneIdentity,
    ) -> (PeerId, Conversation, Invite) {
        let device_key = DeviceKey::generate();
        add_device_with_key_and_invite(bia, identity, &device_key)
    }

    fn add_device_with_key_and_invite(
        bia: &mut Chat,
        identity: &StandaloneIdentity,
        device_key: &DeviceKey,
    ) -> (PeerId, Conversation, Invite) {
        let device = CryptoDevice::new(
            identity,
            &device_key.public_key(),
            &device_key.nostr_public_key(),
            1,
        )
        .unwrap();
        let mut raw = Conversation::create(&device).unwrap();
        let invite = raw
            .invite(&bia.device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let joined =
            Conversation::join(&bia.device, &invite.welcome, &Expected::default()).unwrap();
        bia.conversations.insert(device_key.peer_id(), joined);
        let own_invite = Invite::new(
            device.certificate().clone(),
            vec!["/ip4/203.0.113.1/tcp/1".parse().unwrap()],
        );
        (device_key.peer_id(), raw, own_invite)
    }

    fn message_of(raw: &mut Conversation, blob: &[u8]) -> Message {
        match raw.decrypt(&mls_of(blob)).unwrap() {
            Decrypted::Message { plaintext, .. } => Message::decode(&plaintext).unwrap(),
            other => panic!("esperava mensagem, veio {other:?}"),
        }
    }

    /// Bia conversa com 2 devices da Ana e 1 da Cléo; devolve também a identidade da Ana.
    type RawDevice = (PeerId, Conversation);

    fn bia_with_two_ana_devices_and_one_cleo() -> (Chat, IdentityId, [RawDevice; 2], RawDevice) {
        let (ana, cleo) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let a1 = add_device_of(&mut bia, &ana);
        let a2 = add_device_of(&mut bia, &ana);
        let c1 = add_device_of(&mut bia, &cleo);
        (bia, ana.id(), [a1, a2], c1)
    }

    /// 3.5: os devices de uma identidade saem das conversas (certificados), sem incluir os de outra.
    #[tokio::test]
    async fn devices_of_lists_exactly_the_devices_of_that_identity() {
        let (bia, ana, [(a1, _), (a2, _)], (c1, _)) = bia_with_two_ana_devices_and_one_cleo();

        let mut devices = bia.devices_of(&ana);
        devices.sort();

        let mut expected = vec![a1, a2];
        expected.sort();
        assert_eq!(devices, expected);
        assert!(!devices.contains(&c1));
    }

    /// 3.5: identidade sem nenhuma conversa não tem devices.
    #[tokio::test]
    async fn devices_of_an_unknown_identity_is_empty() {
        let (bia, _, _, _) = bia_with_two_ana_devices_and_one_cleo();

        assert!(
            bia.devices_of(&StandaloneIdentity::generate().id())
                .is_empty()
        );
    }

    /// 3.5: `send_to` põe a MESMA mensagem na fila de cada device da identidade e de mais ninguém.
    #[tokio::test]
    async fn send_to_queues_the_same_message_for_every_device_of_the_identity() {
        let (mut bia, ana, [(a1, _), (a2, _)], (c1, _)) = bia_with_two_ana_devices_and_one_cleo();

        let id = bia.send_to(&ana, "oi, ana", None).unwrap();

        assert_eq!(
            (bia.queued(&a1), bia.queued(&a2), bia.queued(&c1)),
            (1, 1, 0)
        );
        for device in [a1, a2] {
            let entries = bia.outbox.entries(&device).unwrap();
            assert_eq!(entries[0].id, id, "mesmo MessageId nas duas cópias");
            assert_eq!(entries[0].text, "oi, ana");
        }
    }

    /// 3.5: com os devices offline e uma caixa postal, cada um recebe o próprio depósito, cifrado
    /// na conversa dele, com o mesmo `MessageId` e o mesmo `parent`.
    #[tokio::test]
    async fn send_to_deposits_one_copy_per_device_with_the_same_id_and_parent() {
        let (mut bia, ana, [(a1, mut raw1), (a2, mut raw2)], (c1, _)) =
            bia_with_two_ana_devices_and_one_cleo();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));
        let parent = Message::new("pai".into(), None).id;

        let id = bia.send_to(&ana, "oi", Some(parent)).unwrap();
        for _ in 0..2 {
            until(&mut bia, |e| {
                matches!(e, ChatEvent::Deposited { .. }).then_some(())
            })
            .await
            .expect("depósito confirmado");
        }

        let deposits = relay.deposits();
        let mut targets: Vec<_> = deposits.iter().map(|d| d.to).collect();
        targets.sort();
        let mut expected = vec![a1, a2];
        expected.sort();
        assert_eq!(
            targets, expected,
            "um depósito por device, nenhum para a Cléo"
        );
        assert!(!targets.contains(&c1));
        for deposit in &deposits {
            let raw = if deposit.to == a1 {
                &mut raw1
            } else {
                &mut raw2
            };
            let message = message_of(raw, &deposit.blob);
            assert_eq!((message.id, message.parent), (id, Some(parent)));
        }
    }

    /// 3.5: sem conversa com a identidade, `send_to` falha e não enfileira nada.
    #[tokio::test]
    async fn send_to_an_identity_without_conversations_is_an_error() {
        let (mut bia, _, [(a1, _), _], _) = bia_with_two_ana_devices_and_one_cleo();
        let stranger = StandaloneIdentity::generate().id();

        let err = bia.send_to(&stranger, "oi", None).unwrap_err();

        assert!(matches!(err, Error::UnknownIdentity(_)), "{err:?}");
        assert_eq!(bia.queued(&a1), 0);
        assert!(events(&mut bia).is_empty());
    }

    /// Bia com um device irmão (outro device da própria identidade) e um device da Ana.
    struct Household {
        bia: Chat,
        bia_identity: IdentityId,
        ana: IdentityId,
        sibling: RawDevice,
        ana_device: RawDevice,
        bia_key: StandaloneIdentity,
        ana_key: StandaloneIdentity,
    }

    fn household() -> Household {
        let (bia_key, ana_key) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&bia_key, &DeviceKey::generate());
        let sibling = add_device_of(&mut bia, &bia_key);
        let ana_device = add_device_of(&mut bia, &ana_key);
        Household {
            bia,
            bia_identity: bia_key.id(),
            ana: ana_key.id(),
            sibling,
            ana_device,
            bia_key,
            ana_key,
        }
    }

    /// Convite de um device novo de `identity` (certificado válido) com um endereço de teste.
    fn invite_for(identity: &StandaloneIdentity) -> Invite {
        let device = DeviceKey::generate();
        let certificate = identity
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        Invite::new(
            certificate,
            vec!["/ip4/203.0.113.1/tcp/1".parse::<Multiaddr>().unwrap()],
        )
    }

    /// Certificado válido de um device novo de `identity`.
    fn certificate_for(identity: &StandaloneIdentity) -> DeviceCertificate {
        let device = DeviceKey::generate();
        identity
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap()
    }

    /// P16: sem `lost_state`, um `KeyPackage` de quem já tem conversa continua ignorado (nenhum reset não
    /// solicitado); com ele, o `KeyPackage` a substitui, mas **só** com a identidade da conversa antiga, e
    /// uma recusa deixa a conversa antiga intacta.
    #[tokio::test]
    async fn a_peer_that_lost_its_state_replaces_the_conversation_only_with_the_same_identity() {
        let (id_a, id_t, id_x) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package_of = |identity: &StandaloneIdentity| {
            CryptoDevice::new(identity, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap()
        };
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package_of(&id_t)).unwrap();
        assert!(ana.is_ready(&b));
        let old = ana.conversations.get(&b).unwrap().id();
        events(&mut ana);

        // Sem `lost_state`: ignorado, a conversa é a mesma e ninguém é avisado.
        ana.on_key_package(b, &key_package_of(&id_t)).unwrap();
        assert!(ana.conversations.get(&b).unwrap().id() == old);
        assert!(events(&mut ana).is_empty());

        // Com `lost_state`, identidade diferente: recusada, e a conversa antiga fica.
        ana.lost_state.insert(b);
        let err = ana.on_key_package(b, &key_package_of(&id_x)).unwrap_err();
        assert!(
            matches!(err, Error::Crypto(CryptoError::UnexpectedIdentity)),
            "{err:?}"
        );
        assert!(ana.conversations.get(&b).unwrap().id() == old);
        assert!(!events(&mut ana).iter().any(is_reset));
        assert!(!ana.lost_state.contains(&b), "a recusa consome a suspeita");

        // Com `lost_state`, a mesma identidade: troca, avisa antes do `ConversationReady`.
        ana.lost_state.insert(b);
        ana.on_key_package(b, &key_package_of(&id_t)).unwrap();
        assert!(ana.conversations.get(&b).unwrap().id() != old);
        let seen = events(&mut ana);
        let reset = seen
            .iter()
            .position(is_reset)
            .expect("sem ConversationReset");
        let ready = seen
            .iter()
            .position(|e| matches!(e, ChatEvent::ConversationReady { .. }))
            .expect("sem ConversationReady");
        assert!(reset < ready, "{seen:?}");
        assert!(!ana.lost_state.contains(&b), "consumido pela troca");
    }

    /// P16 (auditoria, médio 2): um reset por conexão. Depois da troca, outro `Hello` "não tenho conversa" na
    /// mesma conexão não marca `lost_state` de novo: sem o limite, um contato repetiria o ciclo (KeyPackage,
    /// invite, remember, delete, eventos) sem parar.
    #[tokio::test]
    async fn a_second_reset_in_the_same_connection_is_not_started() {
        let (id_a, id_t) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package = || {
            CryptoDevice::new(&id_t, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap()
        };
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package()).unwrap();
        ana.lost_state.insert(b);
        ana.on_key_package(b, &key_package()).unwrap();
        assert!(
            events(&mut ana).iter().any(is_reset),
            "o 1º reset aconteceu"
        );

        // `hello_pending` de volta (P35: sem ele o `Hello` nem seria candidato): só o `reset_done` barra.
        ana.hello_pending.insert(b);
        ana.on_hello(b, None, None, Some(Presence::of(false)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b), "o 2º reset na mesma conexão");
    }

    /// P35: um `Hello` "não tenho conversa" montado antes de a conversa existir pode chegar depois dela
    /// (substreams sem ordem). Numa conversa formada **nesta** conexão (sem `hello_pending`) ele é velho, não
    /// prova perda de banco: marcar `lost_state` travaria a fila do peer até a conexão cair.
    #[tokio::test]
    async fn a_late_hello_without_conversation_does_not_mark_a_new_conversation() {
        let (id_a, id_t) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package =
            CryptoDevice::new(&id_t, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap();
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package).unwrap();
        assert!(ana.is_ready(&b));
        assert!(!ana.hello_pending.contains(&b), "conversa criada agora");

        ana.on_hello(b, None, None, Some(Presence::of(false)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b), "o Hello era velho");
    }

    /// P35 (guarda do P16): numa conversa que já existia quando a conexão abriu (`hello_pending`), o `Hello`
    /// "não tenho conversa" continua marcando `lost_state`.
    #[tokio::test]
    async fn a_hello_without_conversation_still_marks_a_loaded_conversation() {
        let (id_a, id_t) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package =
            CryptoDevice::new(&id_t, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap();
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package).unwrap();
        // Como o `PeerConnected` de uma conversa carregada do banco.
        ana.hello_pending.insert(b);

        ana.on_hello(b, None, None, Some(Presence::of(false)))
            .unwrap();
        assert!(ana.lost_state.contains(&b), "o peer perdeu o banco");
        assert!(!ana.hello_pending.contains(&b));
    }

    const ID_OLD: [u8; 16] = [1; 16];
    const ID_NEW: [u8; 16] = [2; 16];

    fn hello_of(has_conversation: bool, state_id: Option<[u8; 16]>) -> Option<Presence> {
        Some(Presence {
            has_conversation,
            state_id,
        })
    }

    /// `ana` (de menor Peer ID que `b`) com uma conversa 1:1 formada com `b`, **sem** `hello_pending` (como numa
    /// 2ª conexão). Se `first` é `Some`, o `Hello` de `b` com esse `state_id` chegou **antes** da conversa
    /// (é assim que o `a` descobre a referência: o `b` ainda não tinha conversa quando o `Hello` saiu).
    fn ana_with_conversation(first: Option<[u8; 16]>) -> (Chat, PeerId) {
        let (id_a, id_t) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package =
            CryptoDevice::new(&id_t, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap();
        let mut ana = chat(&id_a, &dev_a);
        if first.is_some() {
            ana.on_hello(b, None, None, hello_of(false, first)).unwrap();
        }
        ana.on_key_package(b, &key_package).unwrap();
        assert!(ana.is_ready(&b));
        assert!(!ana.hello_pending.contains(&b), "conversa criada agora");
        (ana, b)
    }

    /// P36 (ADR 0044): `ana` (de menor Peer ID) com conversa pronta com `b`, conectada como numa reconexão normal
    /// (o `Hello` já chegou; a rota da 1ª conexão já passou), e um 2º `KeyPackage` de `b` (mesma identidade) para
    /// o reset. A janela da conexão extra **não** está aberta.
    fn ana_connected_for_replay() -> (Chat, PeerId, Vec<u8>) {
        let (id_a, id_t) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let (dev_a, dev_b) = loop {
            let keys = (DeviceKey::generate(), DeviceKey::generate());
            if keys.0.peer_id() < keys.1.peer_id() {
                break keys;
            }
        };
        let b = dev_b.peer_id();
        let key_package = || {
            CryptoDevice::new(&id_t, &dev_b.public_key(), &dev_b.nostr_public_key(), 1)
                .unwrap()
                .key_package()
                .unwrap()
        };
        let mut ana = chat(&id_a, &dev_a);
        ana.on_key_package(b, &key_package()).unwrap();
        connect_peer(&mut ana, b);
        // O `Node` emite a rota da 1ª conexão logo depois do `PeerConnected` (`node.rs`): não é conexão extra.
        ana.handle(NodeEvent::PeerRoute {
            peer: b,
            relayed: false,
        });
        events(&mut ana);
        (ana, b, key_package())
    }

    /// Manda `text`, o transporte do outro lado confirma (ack) e devolve o que a aplicação viu.
    fn send_and_ack(ana: &mut Chat, b: PeerId, text: &str) -> Vec<ChatEvent> {
        ana.send(b, text, None).unwrap();
        let id = first_in_flight(ana);
        events(ana);
        ana.handle(NodeEvent::MessageDelivered { peer: b, id });
        events(ana)
    }

    fn open_extra_connection(ana: &mut Chat, b: PeerId) {
        ana.handle(NodeEvent::PeerRoute {
            peer: b,
            relayed: false,
        });
    }

    /// P36 (ADR 0044): `b` perdeu o banco: o `Hello` dele marca `lost_state` e o `KeyPackage` troca a conversa.
    fn reset_conversation(ana: &mut Chat, b: PeerId, key_package: &[u8]) {
        ana.lost_state.insert(b);
        ana.on_key_package(b, key_package).unwrap();
        assert!(events(ana).iter().any(is_reset), "o reset não aconteceu");
    }

    fn outbox_texts(ana: &Chat, b: PeerId) -> Vec<String> {
        ana.outbox
            .entries(&b)
            .unwrap()
            .into_iter()
            .map(|m| m.text)
            .collect()
    }

    /// P36 (ADR 0044): o que recebeu ack **dentro** da janela da conexão extra pode ter ido a um `b` trocado: ao
    /// refazer a conversa volta à outbox, com o mesmo `MessageId`, e sai de novo pela conversa nova.
    #[tokio::test]
    async fn a_message_acked_in_the_extra_connection_window_comes_back_after_the_reset() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        send_and_ack(&mut ana, b, "no limbo");
        assert_eq!(ana.replay[&b].len(), 1, "o ack na janela não foi guardado");
        assert_eq!(ana.queued(&b), 0, "o ack tirou da outbox");

        reset_conversation(&mut ana, b, &key_package);
        assert_eq!(outbox_texts(&ana, b), ["no limbo"]);
    }

    /// P36 (ADR 0044): o que recebeu ack **antes** da conexão extra aparecer não é reenviado (não há como saber
    /// se foi perdido, e reenviar história antiga repetiria o que o `b` já tem).
    #[tokio::test]
    async fn a_message_acked_before_the_extra_connection_is_not_replayed() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        send_and_ack(&mut ana, b, "antes");
        open_extra_connection(&mut ana, b);
        send_and_ack(&mut ana, b, "dentro");

        reset_conversation(&mut ana, b, &key_package);
        assert_eq!(outbox_texts(&ana, b), ["dentro"]);
    }

    /// P36 (ADR 0044): a 1ª `PeerRoute` depois do `PeerConnected` é a da própria 1ª conexão: não abre a janela.
    /// Sem este teste, toda conexão normal guardaria tudo o que fosse confirmado.
    #[tokio::test]
    async fn the_route_of_the_first_connection_does_not_open_the_window() {
        let (mut ana, b, _key_package) = ana_connected_for_replay();
        send_and_ack(&mut ana, b, "normal");
        assert!(
            ana.replay.get(&b).is_none_or(|q| q.is_empty()),
            "a rota da 1ª conexão abriu a janela"
        );
        // Controle: a rota seguinte (conexão extra) abre.
        open_extra_connection(&mut ana, b);
        send_and_ack(&mut ana, b, "extra");
        assert_eq!(ana.replay[&b].len(), 1);
    }

    /// P36 (ADR 0044): no máximo `MAX_REPLAY` por peer, e ficam as mais novas.
    #[tokio::test]
    async fn only_the_newest_messages_up_to_the_cap_are_replayed() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        let total = MAX_REPLAY + 2;
        for i in 0..total {
            send_and_ack(&mut ana, b, &format!("m{i}"));
        }
        reset_conversation(&mut ana, b, &key_package);
        let expected: Vec<String> = (2..total).map(|i| format!("m{i}")).collect();
        assert_eq!(outbox_texts(&ana, b), expected);
    }

    /// P36 (ADR 0044): passada a idade máxima, a mensagem guardada vale nada; a recente volta.
    #[tokio::test]
    async fn a_message_older_than_the_max_age_is_not_replayed() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        send_and_ack(&mut ana, b, "velha");
        send_and_ack(&mut ana, b, "nova");
        let old = Instant::now()
            .checked_sub(REPLAY_MAX_AGE + Duration::from_secs(1))
            .unwrap();
        if let Some(queue) = ana.replay.get_mut(&b) {
            queue.front_mut().unwrap().2 = old;
        }
        reset_conversation(&mut ana, b, &key_package);
        assert_eq!(outbox_texts(&ana, b), ["nova"]);
    }

    /// P36 (ADR 0044): a janela e o buffer são da conexão: `PeerDisconnected` apaga os dois, e a conexão
    /// seguinte começa fechada (sem herdar o que foi guardado).
    #[tokio::test]
    async fn a_disconnect_clears_the_window_and_the_buffer() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        send_and_ack(&mut ana, b, "no limbo");
        assert_eq!(ana.replay[&b].len(), 1, "controle: guardou");

        ana.handle(NodeEvent::PeerDisconnected(b));
        events(&mut ana);
        assert!(!ana.replay.contains_key(&b));
        assert!(!ana.extra_connection.contains(&b));

        connect_peer(&mut ana, b);
        ana.handle(NodeEvent::PeerRoute {
            peer: b,
            relayed: false,
        });
        send_and_ack(&mut ana, b, "nova conexão");
        reset_conversation(&mut ana, b, &key_package);
        assert!(
            outbox_texts(&ana, b).is_empty(),
            "herdou da conexão anterior"
        );
    }

    /// P36 (ADR 0044): decisão do dono, reenvio silencioso: o ack da mensagem reenviada tira da outbox e **não**
    /// emite `Delivered` de novo (a aplicação já viu um).
    #[tokio::test]
    async fn the_ack_of_a_replayed_message_does_not_emit_delivered_again() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        let first = send_and_ack(&mut ana, b, "no limbo");
        assert!(
            first
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. })),
            "o 1º ack emite Delivered (já visto pela aplicação)"
        );
        reset_conversation(&mut ana, b, &key_package);
        assert_eq!(outbox_texts(&ana, b), ["no limbo"], "controle: voltou");

        let id = first_in_flight(&ana);
        events(&mut ana);
        ana.handle(NodeEvent::MessageDelivered { peer: b, id });
        let seen = events(&mut ana);
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. })),
            "Delivered duplicado: {seen:?}"
        );
        assert_eq!(ana.queued(&b), 0);
    }

    /// P36 (ADR 0044, auditoria médio 2): uma mensagem **em voo** (cifrada na conversa antiga, sem ack) quando a
    /// conversa é refeita pode ser confirmada depois por um `b` trocado. O ack tardio a recoloca na outbox, e
    /// como a aplicação **nunca** viu `Delivered` dela, esse ack não o emite (o do reenvio emitirá).
    #[tokio::test]
    async fn a_message_in_flight_at_the_reset_is_replayed_when_its_late_ack_arrives() {
        let (mut ana, b, key_package) = ana_connected_for_replay();
        open_extra_connection(&mut ana, b);
        ana.send(b, "em voo", None).unwrap();
        let id = first_in_flight(&ana);
        events(&mut ana);

        reset_conversation(&mut ana, b, &key_package);
        ana.handle(NodeEvent::MessageDelivered { peer: b, id });
        let seen = events(&mut ana);
        assert!(
            !seen
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. })),
            "o ack tardio é do b trocado, não é entrega: {seen:?}"
        );
        assert_eq!(
            outbox_texts(&ana, b),
            ["em voo"],
            "o ack tardio perdeu a mensagem"
        );

        // O ack do reenvio, esse sim, é a entrega: a aplicação ainda não tinha visto nenhuma.
        let again = first_in_flight(&ana);
        ana.handle(NodeEvent::MessageDelivered { peer: b, id: again });
        assert!(
            events(&mut ana)
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. }))
        );
        assert_eq!(ana.queued(&b), 0);
    }

    /// P36 (ADR 0044, auditoria médio 1): o reenvio de um device não pode engolir o `Delivered` de outro device
    /// da mesma identidade que recebeu a mesma `MessageId`: a marca é por (peer, mensagem).
    #[tokio::test]
    async fn the_replay_mark_of_one_device_does_not_silence_another_devices_delivered() {
        let (mut ana, b, _key_package) = ana_connected_for_replay();
        let id = ana.send(b, "para dois devices", None).unwrap();
        let other = DeviceKey::generate().peer_id();
        ana.replayed.insert((other, id));
        events(&mut ana);
        ana.handle(NodeEvent::MessageDelivered {
            peer: b,
            id: first_in_flight(&ana),
        });
        assert!(
            events(&mut ana)
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. })),
            "a marca do outro device engoliu o Delivered"
        );
        assert!(
            ana.replayed.contains(&(other, id)),
            "a marca do outro device se perdeu"
        );
    }

    /// P36 (ADR 0043): o `Hello` "não tenho conversa" com um `state_id` **diferente** do que o `a` gravou ao
    /// formar a conversa prova que o `b` perdeu o banco, **em qualquer conexão** (sem `hello_pending`): é o
    /// caso da conexão antiga ainda de pé.
    #[tokio::test]
    async fn a_hello_with_a_different_state_id_marks_lost_state_without_hello_pending() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        ana.on_hello(b, None, None, hello_of(false, Some(ID_NEW)))
            .unwrap();
        assert!(ana.lost_state.contains(&b), "o b trocou de banco");
    }

    /// P36: quem tem o **menor** Peer ID não responde com `KeyPackage`, e na 2ª conexão ele não mandou `Hello`
    /// (só sai em `PeerConnected`): sem um `Hello` dele, o `b` (maior) nunca manda o `KeyPackage`. Ao marcar
    /// `lost_state` o `a` manda o `Hello` (era a lacuna **antiga** do P36, a de menor Peer ID).
    #[tokio::test]
    async fn the_lower_peer_sends_its_hello_when_it_marks_lost_state() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        ana.handshake.clear();
        ana.on_hello(b, None, None, hello_of(false, Some(ID_NEW)))
            .unwrap();
        assert!(
            ana.handshake
                .values()
                .any(|e| matches!(e, Envelope::Hello(..))),
            "o a não mandou o Hello"
        );
    }

    /// P35 (guarda de não-regressão): o `Hello` velho (montado antes de a conversa existir, mesma instância)
    /// traz o **mesmo** `state_id` que o `a` gravou: continua ignorado, mesmo sem `hello_pending`.
    #[tokio::test]
    async fn a_late_hello_with_the_same_state_id_does_not_mark_lost_state() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        ana.on_hello(b, None, None, hello_of(false, Some(ID_OLD)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b), "mesma instância, Hello velho");
    }

    /// P36: sem referência gravada (conversa de antes do P36), o `Hello` com `state_id` **grava** o id e não
    /// marca; o seguinte, com o mesmo id, também não marca. Não confia no 1º `Hello` para decidir nada.
    #[tokio::test]
    async fn without_a_recorded_state_id_the_first_one_is_recorded_and_marks_nothing() {
        let (mut ana, b) = ana_with_conversation(None);
        assert_eq!(ana.outbox.peer_state(&b).unwrap(), None);
        ana.on_hello(b, None, None, hello_of(false, Some(ID_OLD)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b));
        assert_eq!(ana.outbox.peer_state(&b).unwrap(), Some(ID_OLD));
        ana.on_hello(b, None, None, hello_of(false, Some(ID_OLD)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b));
    }

    /// P36: a referência é gravada em disco quando a conversa nasce (`ready`), não só na memória.
    #[tokio::test]
    async fn the_state_id_seen_before_the_conversation_is_persisted_when_it_is_formed() {
        let (ana, b) = ana_with_conversation(Some(ID_OLD));
        assert_eq!(ana.outbox.peer_state(&b).unwrap(), Some(ID_OLD));
    }

    /// P36: id diferente **com** "tenho conversa" não é perda de banco (um banco novo não tem conversa), e um
    /// `Hello` no formato antigo (sem `state_id`) fora do `hello_pending` segue ignorado como no P35.
    #[tokio::test]
    async fn only_a_hello_without_conversation_and_with_a_different_id_marks_lost_state() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        ana.on_hello(b, None, None, hello_of(true, Some(ID_NEW)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b), "tem conversa: não perdeu");
        ana.on_hello(b, None, None, hello_of(false, None)).unwrap();
        assert!(
            !ana.lost_state.contains(&b),
            "formato antigo, sem hello_pending"
        );
        ana.on_hello(b, None, None, None).unwrap();
        assert!(!ana.lost_state.contains(&b), "tags 0 e 4 nunca disparam");
    }

    /// P36 (auditoria prevista): o limite de um reset por conexão vale também para o caminho do `state_id`: um
    /// contato que repete `Hello` com ids novos não refaz a conversa a cada um.
    #[tokio::test]
    async fn a_new_state_id_does_not_start_a_second_reset_in_the_same_connection() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        ana.reset_done.insert(b);
        ana.on_hello(b, None, None, hello_of(false, Some(ID_NEW)))
            .unwrap();
        assert!(!ana.lost_state.contains(&b));
    }

    /// P36 (auditoria, baixo 1): o `reset_done` só é gravado quando a troca **dá certo**. Um contato que manda
    /// `Hello(false, id novo)` e depois um `KeyPackage` recusado (a tentativa falha e limpa o `lost_state`) não
    /// pode repetir o ciclo sem fim na mesma conexão: o caminho do `state_id` marca no máximo
    /// `MAX_STATE_ID_MARKS` vezes por conexão.
    #[tokio::test]
    async fn failed_resets_by_state_id_are_limited_per_connection() {
        let (mut ana, b) = ana_with_conversation(Some(ID_OLD));
        let mut marks = 0;
        for i in 0..(MAX_STATE_ID_MARKS as usize + 3) {
            ana.on_hello(b, None, None, hello_of(false, Some([10 + i as u8; 16])))
                .unwrap();
            if ana.lost_state.remove(&b) {
                marks += 1; // a tentativa de troca falhou e consumiu a suspeita
            }
        }
        assert_eq!(marks, MAX_STATE_ID_MARKS as usize);
        // Reconectar zera o limite.
        ana.handle(NodeEvent::PeerDisconnected(b));
        ana.on_hello(b, None, None, hello_of(false, Some([99; 16])))
            .unwrap();
        assert!(ana.lost_state.contains(&b), "conexão nova, limite novo");
    }

    fn is_reset(event: &ChatEvent) -> bool {
        matches!(event, ChatEvent::ConversationReset { .. })
    }

    fn not_admitted(events: &[ChatEvent], peer: PeerId) -> usize {
        events
            .iter()
            .filter(|e| matches!(e, ChatEvent::NotAdmitted { peer: p } if *p == peer))
            .count()
    }

    /// P34: estranho sem token com o portão ligado gera um aviso, uma vez por conexão; ao reconectar avisa de
    /// novo. Token que não vive (nunca emitido) também.
    #[tokio::test]
    async fn a_refused_stranger_is_announced_once_per_connection() {
        let mut ana = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        ana.set_require_invite(true);
        let stranger = PeerId::random();

        ana.on_hello(stranger, None, None, None).unwrap();
        ana.on_hello(stranger, None, None, None).unwrap();
        assert_eq!(
            not_admitted(&events(&mut ana), stranger),
            1,
            "uma por conexão"
        );

        ana.handle(NodeEvent::PeerDisconnected(stranger));
        ana.on_hello(stranger, Some([7; 16]), None, None).unwrap();
        assert_eq!(
            not_admitted(&events(&mut ana), stranger),
            1,
            "token nunca emitido, nova conexão"
        );
    }

    /// P34: quem o portão admite (aberto, `dial` com Peer ID) não gera aviso.
    #[tokio::test]
    async fn an_admitted_peer_is_not_announced() {
        let mut open = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let peer = PeerId::random();
        open.on_hello(peer, None, None, None).unwrap();
        assert_eq!(not_admitted(&events(&mut open), peer), 0, "portão aberto");

        let mut closed = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        closed.set_require_invite(true);
        closed.dialed.insert(peer);
        closed.on_hello(peer, None, None, None).unwrap();
        assert_eq!(
            not_admitted(&events(&mut closed), peer),
            0,
            "dial com Peer ID"
        );
    }

    /// P34: o teto de peers avisados vale; acima dele, recusa sem aviso (como `hello_certificate`).
    #[tokio::test]
    async fn the_announced_set_is_capped() {
        let mut ana = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        ana.set_require_invite(true);
        let strangers: Vec<PeerId> = (0..MAX_NOT_ADMITTED_NOTIFIED + 10)
            .map(|_| PeerId::random())
            .collect();
        for peer in &strangers {
            ana.on_hello(*peer, None, None, None).unwrap();
        }
        let total = events(&mut ana)
            .iter()
            .filter(|e| matches!(e, ChatEvent::NotAdmitted { .. }))
            .count();
        assert_eq!(total, MAX_NOT_ADMITTED_NOTIFIED);

        // Desconectar um peer avisado libera a vaga: o próximo recusado volta a ser avisado.
        ana.handle(NodeEvent::PeerDisconnected(strangers[0]));
        let late = strangers[MAX_NOT_ADMITTED_NOTIFIED + 5];
        ana.on_hello(late, None, None, None).unwrap();
        assert_eq!(not_admitted(&events(&mut ana), late), 1, "vaga liberada");
    }

    /// P18 PR 3: o certificado do `Hello` só vale para o Peer ID que ele certifica. Repetir o de uma
    /// identidade confiável numa conexão de outro peer é recusado e não grava identidade nenhuma.
    #[tokio::test]
    async fn a_hello_certificate_of_another_peer_is_refused() {
        let Household {
            mut bia, ana_key, ..
        } = household();
        let certificate = certificate_for(&ana_key);
        let owner = certificate.network_peer_id();

        let forged = bia.on_hello(PeerId::random(), None, Some(certificate.to_bytes()), None);
        assert!(matches!(forged, Err(Error::Malformed)), "{forged:?}");
        assert!(bia.hello_certificate.is_empty());

        bia.on_hello(owner, None, Some(certificate.to_bytes()), None)
            .unwrap();
        assert_eq!(
            bia.hello_certificate
                .get(&owner)
                .map(DeviceCertificate::identity),
            Some(&ana_key.id())
        );
    }

    /// P18 PR 3: certificado de bytes inválidos é recusado, sem pânico.
    #[tokio::test]
    async fn a_hello_certificate_with_garbage_bytes_is_refused() {
        let Household { mut bia, .. } = household();
        for bytes in [vec![], vec![0; 8], vec![0xFF; 4096]] {
            let peer = PeerId::random();
            let result = bia.on_hello(peer, None, Some(bytes), None);
            assert!(matches!(result, Err(Error::Malformed)), "{result:?}");
            assert!(bia.hello_certificate.is_empty());
        }
    }

    /// Certificado de `identity` para o device `device` (o Peer ID de rede é o dele).
    fn certificate_of(identity: &StandaloneIdentity, device: &DeviceKey) -> DeviceCertificate {
        identity
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap()
    }

    /// Uma Bia com portão e aprovação ligados e `n` links vivos; devolve os tokens.
    fn bia_with_links(n: usize) -> (Chat, Vec<[u8; 16]>) {
        let mut bia = household().bia;
        bia.set_require_invite(true);
        bia.set_require_approval(true);
        let tokens = (0..n)
            .map(|_| {
                let link = bia.invite_link(vec![], Duration::from_secs(3600)).unwrap();
                Invite::from_link(&link).unwrap().token().unwrap()
            })
            .collect();
        (bia, tokens)
    }

    /// P18 (d, auditoria, baixo 1): o pedido guarda a identidade que o dono viu. Um 2º `Hello` do mesmo Peer
    /// ID com outro certificado válido não a troca (senão o dono aprovaria X e a conversa nasceria com Y).
    #[tokio::test]
    async fn a_pending_request_keeps_the_identity_it_showed() {
        let (mut bia, tokens) = bia_with_links(1);
        let (x, y) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let device = DeviceKey::generate();
        let peer = device.peer_id();
        let (cert_x, cert_y) = (certificate_of(&x, &device), certificate_of(&y, &device));

        bia.on_hello(peer, Some(tokens[0]), Some(cert_x.to_bytes()), None)
            .unwrap();
        bia.on_hello(peer, Some(tokens[0]), Some(cert_y.to_bytes()), None)
            .unwrap();

        assert_eq!(bia.pending_approvals(), vec![(peer, x.id())]);
        assert_eq!(
            bia.hello_certificate
                .get(&peer)
                .map(DeviceCertificate::identity),
            Some(&x.id())
        );
        let asked = events(&mut bia)
            .into_iter()
            .filter(|e| matches!(e, ChatEvent::AdmissionRequested { .. }))
            .count();
        assert_eq!(asked, 1, "um pedido por conexão");
    }

    /// P18 (d, auditoria, baixo 2): a aprovação vale pelo token apresentado. Depois de `approve`, um novo
    /// `Hello` com outro token vivo (de outro convite) não troca o token do peer: o `ready` gastaria o
    /// errado e deixaria o aprovado vivo.
    #[tokio::test]
    async fn an_approved_peer_keeps_the_token_it_was_approved_with() {
        let (mut bia, tokens) = bia_with_links(2);
        let x = StandaloneIdentity::generate();
        let device = DeviceKey::generate();
        let peer = device.peer_id();
        let cert = certificate_of(&x, &device).to_bytes();

        bia.on_hello(peer, Some(tokens[0]), Some(cert.clone()), None)
            .unwrap();
        assert!(bia.approve(peer).unwrap());
        bia.on_hello(peer, Some(tokens[1]), Some(cert), None)
            .unwrap();

        assert_eq!(bia.admitted.get(&peer), Some(&tokens[0]));
    }

    /// P18 (d, auditoria, médio): revogar o convite leva junto os pedidos pendentes dele. Quem recebeu um
    /// link vazado e abriu várias conexões não deixa a fila cheia depois que o dono o revoga.
    #[tokio::test]
    async fn revoking_a_link_drops_its_pending_requests() {
        let (mut bia, tokens) = bia_with_links(2);
        let x = StandaloneIdentity::generate();
        let (leaker, other) = (DeviceKey::generate(), DeviceKey::generate());
        for (device, token) in [(&leaker, tokens[0]), (&other, tokens[1])] {
            let cert = certificate_of(&x, device).to_bytes();
            bia.on_hello(device.peer_id(), Some(token), Some(cert), None)
                .unwrap();
        }
        assert_eq!(bia.pending_approvals().len(), 2);

        let revoked = bia.invites().into_iter().find(|i| {
            let prefix = i.id.clone();
            bia.admitted
                .get(&leaker.peer_id())
                .is_some_and(|t| invite_id(t) == prefix)
        });
        let id = revoked.expect("convite do vazador").id;
        assert!(bia.revoke_invite(&id).unwrap());

        let left: Vec<PeerId> = bia.pending_approvals().iter().map(|(p, _)| *p).collect();
        assert_eq!(left, vec![other.peer_id()]);
        assert!(!bia.approve(leaker.peer_id()).unwrap());
    }

    /// P18 PR 3: com o portão ligado, a identidade autenticada só admite se for a minha ou uma aceita.
    #[tokio::test]
    async fn the_gate_admits_an_authenticated_identity_only_if_it_is_mine_or_trusted() {
        let Household {
            mut bia,
            ana_key,
            bia_key,
            ..
        } = household();
        bia.set_require_invite(true);
        let (ana_cert, own_cert) = (certificate_for(&ana_key), certificate_for(&bia_key));
        let (ana_peer, own_peer) = (ana_cert.network_peer_id(), own_cert.network_peer_id());
        bia.on_hello(ana_peer, None, Some(ana_cert.to_bytes()), None)
            .unwrap();
        bia.on_hello(own_peer, None, Some(own_cert.to_bytes()), None)
            .unwrap();

        assert!(!bia.admits(&ana_peer).unwrap(), "desconhecida sem token");
        assert!(bia.admits(&own_peer).unwrap(), "minha identidade");
        bia.trust(ana_key.id()).unwrap();
        assert!(bia.admits(&ana_peer).unwrap(), "aceita por trust");
        bia.untrust(&ana_key.id()).unwrap();
        assert!(!bia.admits(&ana_peer).unwrap(), "untrust fecha de novo");
    }

    fn device_list_wire(raw: &mut Conversation, invites: Vec<Invite>) -> Vec<u8> {
        raw.encrypt(&Payload::DeviceList(invites).encode()).unwrap()
    }

    /// 3.5 etapa 5: a lista de devices de um contato faz este device discar o que ele ainda não
    /// conhece, exigindo no handshake a identidade do contato.
    #[tokio::test]
    async fn a_contacts_device_list_makes_me_dial_her_unknown_device_expecting_her_identity() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let second = invite_for(&ana_key);
        bia.trust(ana.clone()).unwrap();

        let wire = device_list_wire(&mut ana_raw, vec![second.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert_eq!(bia.expected.get(&second.peer_id()), Some(&ana));
        assert!(
            bia.household.is_empty(),
            "lista de contato não vira família"
        );
    }

    /// 3.5 etapa 5 (segurança): um item de OUTRA identidade recusa a lista inteira, e nada é discado.
    /// Senão um contato me faria discar endereços de terceiros.
    #[tokio::test]
    async fn a_device_list_with_another_identitys_device_is_refused_whole() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let (genuine, stranger) = (
            invite_for(&ana_key),
            invite_for(&StandaloneIdentity::generate()),
        );
        bia.trust(ana_key.id()).unwrap();

        let wire = device_list_wire(&mut ana_raw, vec![genuine.clone(), stranger.clone()]);
        let err = bia.on_mls(ana_peer, &wire).unwrap_err();

        assert!(matches!(err, Error::InvalidDeviceList(_)), "{err:?}");
        assert!(bia.expected.is_empty(), "nem o item legítimo é discado");
    }

    /// 3.5 etapa 5: a lista de um irmão é guardada (para eu repassá-la aos contatos), e ele também é
    /// discado se for desconhecido; meu próprio device na lista é ignorado.
    #[tokio::test]
    async fn a_siblings_device_list_is_kept_as_my_household_and_skips_myself() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let third = invite_for(&bia_key);
        let myself = bia.invite(vec![]);

        let wire = device_list_wire(&mut sibling_raw, vec![third.clone(), myself]);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(bia.household.get(&third.peer_id()), Some(&third));
        assert_eq!(bia.household.len(), 1, "eu não entro na minha família");
        assert!(bia.expected.contains_key(&third.peer_id()));
        assert!(!bia.expected.contains_key(&bia.peer_id()));
    }

    /// Um convite como a `DeviceList` o carrega, para um certificado que já tem tombstone gravado em `bia`.
    fn revoked_invite_in(bia: &mut Chat, owner: &StandaloneIdentity) -> Invite {
        let (revocation, certificate) = revocation_by(owner);
        bia.device.store_revocation(&revocation).unwrap();
        assert!(bia.is_revoked(&certificate).unwrap(), "o tombstone existe");
        Invite::new(
            certificate,
            vec!["/ip4/203.0.113.9/tcp/1".parse::<Multiaddr>().unwrap()],
        )
    }

    /// P31 (ar): a lista de um contato com um device já revogado não o guarda nem o disca; o device legítimo
    /// da mesma lista continua sendo aprendido (a recusa é por item, não da lista).
    #[tokio::test]
    async fn a_contacts_device_list_skips_a_revoked_device_and_keeps_the_rest() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let revoked = revoked_invite_in(&mut bia, &ana_key);
        let genuine = invite_for(&ana_key);

        let wire = device_list_wire(&mut ana_raw, vec![revoked.clone(), genuine.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert!(!bia.contact_devices.contains_key(&revoked.peer_id()));
        assert!(!bia.expected.contains_key(&revoked.peer_id()));
        // De um contato, só o device que é o remetente entra em `contact_devices`; os outros itens só
        // viram discagem (`expected`).
        assert_eq!(
            bia.expected.get(&genuine.peer_id()),
            Some(&ana_key.id()),
            "o legítimo da mesma lista é discado"
        );
    }

    /// P31 (ar): a lista de um irmão com um device meu já revogado não o põe em `household` nem o disca.
    #[tokio::test]
    async fn a_siblings_device_list_skips_a_revoked_device_of_my_identity() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let revoked = revoked_invite_in(&mut bia, &bia_key);
        let genuine = invite_for(&bia_key);

        let wire = device_list_wire(&mut sibling_raw, vec![revoked.clone(), genuine.clone()]);
        bia.on_mls(sibling, &wire).unwrap();

        assert!(!bia.household.contains_key(&revoked.peer_id()));
        assert!(!bia.expected.contains_key(&revoked.peer_id()));
        assert_eq!(bia.household.get(&genuine.peer_id()), Some(&genuine));
    }

    /// P31 (ar): o device de um irmão que lista um contato revogado (repasse) também é ignorado, e a
    /// confiança herdada do irmão não é dada por causa dele.
    #[tokio::test]
    async fn a_sibling_relaying_a_revoked_contact_device_does_not_trust_its_owner() {
        let Household {
            mut bia,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let dani = StandaloneIdentity::generate();
        let revoked = revoked_invite_in(&mut bia, &dani);

        let wire = device_list_wire(&mut sibling_raw, vec![revoked.clone()]);
        bia.on_mls(sibling, &wire).unwrap();

        assert!(!bia.contact_devices.contains_key(&revoked.peer_id()));
        assert!(!bia.expected.contains_key(&revoked.peer_id()));
        assert!(!bia.is_trusted(&dani.id()));
    }

    /// P31 B1: `accept` de um convite de device com tombstone é recusado e não grava nada: nem confiança
    /// na identidade, nem identidade esperada, nem endereços. Começa pelo tombstone existir.
    #[tokio::test]
    async fn accepting_an_invite_of_a_revoked_device_is_refused_and_records_nothing() {
        let Household { mut bia, .. } = household();
        let dani = StandaloneIdentity::generate();
        let revoked = revoked_invite_in(&mut bia, &dani);

        let result = bia.accept(&revoked);

        assert!(matches!(result, Err(Error::RevokedInvite)), "{result:?}");
        assert!(!bia.is_trusted(&dani.id()), "não confiou na identidade");
        assert!(!bia.expected.contains_key(&revoked.peer_id()));
        assert!(!bia.invite_addrs.contains_key(&revoked.peer_id()));
        assert!(!bia.hello_tokens.contains_key(&revoked.peer_id()));
    }

    /// P31 B1 (controle): o convite de um device SEM tombstone da mesma identidade é aceito e grava o que a
    /// recusa acima não gravou (as asserções de ausência não são vazias).
    #[tokio::test]
    async fn accepting_an_invite_of_a_device_without_tombstone_records_it() {
        let Household { mut bia, .. } = household();
        let dani = StandaloneIdentity::generate();
        let _revoked = revoked_invite_in(&mut bia, &dani);
        let genuine = Invite::new(
            certificate_for(&dani),
            vec!["/ip4/203.0.113.9/tcp/1".parse::<Multiaddr>().unwrap()],
        );

        bia.accept(&genuine).unwrap();

        assert!(bia.is_trusted(&dani.id()));
        assert_eq!(bia.expected.get(&genuine.peer_id()), Some(&dani.id()));
        assert!(bia.invite_addrs.contains_key(&genuine.peer_id()));
    }

    /// P31 B1: um `Invite::new` com o certificado adulterado (assinatura trocada) é `InvalidInvite`: `accept`
    /// confere o certificado antes de consultar o store (`is_revoked` só vale para certificado verificado).
    #[tokio::test]
    async fn accepting_an_invite_with_a_tampered_certificate_is_invalid() {
        let Household { mut bia, .. } = household();
        let dani = StandaloneIdentity::generate();
        let mut bytes = certificate_for(&dani).to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = DeviceCertificate::from_bytes(&bytes).unwrap();
        assert!(tampered.verify().is_err(), "a adulteração é real");
        let invite = Invite::new(
            tampered,
            vec!["/ip4/203.0.113.9/tcp/1".parse::<Multiaddr>().unwrap()],
        );

        let result = bia.accept(&invite);

        assert!(matches!(result, Err(Error::InvalidInvite)), "{result:?}");
        assert!(!bia.is_trusted(&dani.id()));
    }

    /// 3.5 etapa 5 (auditoria I3): um item da lista não sobrescreve a identidade que EU já exigi para
    /// aquele Peer ID (ex.: por `accept`). Senão uma identidade poderia reivindicar o Peer ID de um
    /// device alheio e travar o handshake legítimo dele.
    #[tokio::test]
    async fn a_device_list_never_overwrites_an_identity_i_already_required() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let claimed = invite_for(&ana_key);
        let cleo = StandaloneIdentity::generate().id();
        bia.trust(ana_key.id()).unwrap();
        bia.expected.insert(claimed.peer_id(), cleo.clone());

        let wire = device_list_wire(&mut ana_raw, vec![claimed.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert_eq!(bia.expected.get(&claimed.peer_id()), Some(&cleo));
    }

    /// 3.5 etapa 5 (auditoria I1): de um contato (não irmão) só a primeira lista por conexão dispara
    /// discagens; listas seguintes são ignoradas até a conexão cair. Limita a amplificação.
    #[tokio::test]
    async fn only_the_first_device_list_per_connection_from_a_contact_is_acted_on() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let (first, second, third) = (
            invite_for(&ana_key),
            invite_for(&ana_key),
            invite_for(&ana_key),
        );
        bia.trust(ana_key.id()).unwrap();

        for invite in [&first, &second] {
            let wire = device_list_wire(&mut ana_raw, vec![invite.clone()]);
            bia.on_mls(ana_peer, &wire).unwrap();
        }
        assert!(bia.expected.contains_key(&first.peer_id()));
        assert!(!bia.expected.contains_key(&second.peer_id()), "2ª ignorada");

        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        let wire = device_list_wire(&mut ana_raw, vec![third.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();
        assert!(bia.expected.contains_key(&third.peer_id()), "nova conexão");
    }

    /// 3.5 etapa 5 (auditoria I1): irmão não é limitado (é a minha própria identidade).
    #[tokio::test]
    async fn a_sibling_may_send_device_lists_repeatedly() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let (first, second) = (invite_for(&bia_key), invite_for(&bia_key));

        for invite in [&first, &second] {
            let wire = device_list_wire(&mut sibling_raw, vec![invite.clone()]);
            bia.on_mls(sibling, &wire).unwrap();
        }

        assert!(bia.household.contains_key(&first.peer_id()));
        assert!(bia.household.contains_key(&second.peer_id()));
    }

    fn feed_list(bia: &mut Chat, peer: PeerId, raw: &mut Conversation, invites: &[Invite]) {
        let wire = device_list_wire(raw, invites.to_vec());
        bia.on_mls(peer, &wire).unwrap();
    }

    /// `n` convites de devices novos de `identity`, em ordem de Peer ID.
    fn invites_by_peer_id(identity: &StandaloneIdentity, n: usize) -> Vec<Invite> {
        let mut invites: Vec<Invite> = (0..n).map(|_| invite_for(identity)).collect();
        invites.sort_by_key(Invite::peer_id);
        invites
    }

    fn peer_ids(map: &HashMap<PeerId, Invite>) -> Vec<PeerId> {
        let mut ids: Vec<PeerId> = map.keys().copied().collect();
        ids.sort();
        ids
    }

    /// P24: `household` guarda no máximo `MAX_KNOWN_DEVICES`; com o mapa cheio, o que fica são os
    /// maiores Peer IDs (nenhum tem conversa), seja qual for a ordem em que chegaram.
    #[tokio::test]
    async fn my_household_stops_growing_at_the_cap_and_keeps_the_largest_peer_ids() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        // Do menor para o maior: sem despejo ficariam os 8 primeiros, não os 8 maiores.
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);

        for chunk in invites.chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }

        let largest: Vec<PeerId> = invites[1..].iter().map(Invite::peer_id).collect();
        assert_eq!(peer_ids(&bia.household), largest);
    }

    /// P24: o mesmo teto e a mesma regra valem para os devices de contatos repassados por um irmão.
    #[tokio::test]
    async fn contact_devices_stop_growing_at_the_cap_and_keep_the_largest_peer_ids() {
        let Household {
            mut bia,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let cleo = StandaloneIdentity::generate();
        let invites = invites_by_peer_id(&cleo, MAX_KNOWN_DEVICES + 1);

        for chunk in invites.chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }

        let largest: Vec<PeerId> = invites[1..].iter().map(Invite::peer_id).collect();
        assert_eq!(peer_ids(&bia.contact_devices), largest);
    }

    /// P24 (despejo): cheio, um Peer ID maior que o menor sem conversa entra e o menor sai (e deixa de
    /// ser repassado). Se o novo é discado já depende de `expected` ter vaga (outro teto, liberado por
    /// `DialFailed`), e não é fixado aqui.
    #[tokio::test]
    async fn a_full_household_evicts_the_smallest_peer_id_for_a_larger_newcomer() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        feed_list(&mut bia, sibling, &mut raw, &invites[..3]);
        feed_list(&mut bia, sibling, &mut raw, &invites[3..6]);
        feed_list(&mut bia, sibling, &mut raw, &invites[6..MAX_KNOWN_DEVICES]);
        assert_eq!(bia.household.len(), MAX_KNOWN_DEVICES);

        feed_list(&mut bia, sibling, &mut raw, &invites[MAX_KNOWN_DEVICES..]);

        let newcomer = invites[MAX_KNOWN_DEVICES].peer_id();
        assert_eq!(bia.household.len(), MAX_KNOWN_DEVICES);
        assert!(bia.household.contains_key(&newcomer), "o maior entrou");
        assert!(
            !bia.household.contains_key(&invites[0].peer_id()),
            "o menor saiu"
        );
        assert!(
            bia.device_list()
                .iter()
                .all(|invite| invite.peer_id() != invites[0].peer_id()),
            "o despejado não é mais repassado"
        );
    }

    /// P24 (despejo): um Peer ID menor que todos os sem conversa é ignorado por inteiro (nem guardado,
    /// nem discado) e o mapa não muda.
    #[tokio::test]
    async fn a_newcomer_smaller_than_every_unprotected_entry_is_ignored() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        for chunk in invites[1..].chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }
        let before = peer_ids(&bia.household);

        feed_list(&mut bia, sibling, &mut raw, &invites[..1]);

        assert_eq!(peer_ids(&bia.household), before);
        assert!(!bia.expected.contains_key(&invites[0].peer_id()));
    }

    /// P24 (despejo): quem tem conversa ou conexão nunca é despejado; o despejado sai só entre os demais.
    #[tokio::test]
    async fn an_entry_with_a_connection_is_never_evicted() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        for chunk in invites[..MAX_KNOWN_DEVICES].chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }
        bia.connected.insert(invites[0].peer_id());
        bia.connected.insert(invites[1].peer_id());

        feed_list(&mut bia, sibling, &mut raw, &invites[MAX_KNOWN_DEVICES..]);

        assert!(bia.household.contains_key(&invites[0].peer_id()));
        assert!(bia.household.contains_key(&invites[1].peer_id()));
        assert!(
            !bia.household.contains_key(&invites[2].peer_id()),
            "o menor sem conexão saiu"
        );
        assert!(
            bia.household
                .contains_key(&invites[MAX_KNOWN_DEVICES].peer_id())
        );
    }

    /// P24 (despejo): um novo com conexão entra mesmo sendo o menor Peer ID: sai o menor dos que não
    /// têm conversa nem conexão.
    #[tokio::test]
    async fn a_connected_newcomer_displaces_an_unreachable_entry_even_if_it_is_the_smallest() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        for chunk in invites[1..].chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }
        bia.connected.insert(invites[0].peer_id());

        feed_list(&mut bia, sibling, &mut raw, &invites[..1]);

        assert_eq!(bia.household.len(), MAX_KNOWN_DEVICES);
        assert!(
            bia.household.contains_key(&invites[0].peer_id()),
            "o conectado entrou"
        );
        assert!(
            !bia.household.contains_key(&invites[1].peer_id()),
            "saiu o menor sem conexão"
        );
    }

    /// P24 (despejo): com todas as entradas protegidas, nada sai e o novo é ignorado.
    #[tokio::test]
    async fn a_household_full_of_connected_devices_ignores_the_newcomer() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        for chunk in invites[..MAX_KNOWN_DEVICES].chunks(3) {
            feed_list(&mut bia, sibling, &mut raw, chunk);
        }
        for invite in &invites[..MAX_KNOWN_DEVICES] {
            bia.connected.insert(invite.peer_id());
        }
        let before = peer_ids(&bia.household);

        feed_list(&mut bia, sibling, &mut raw, &invites[MAX_KNOWN_DEVICES..]);

        assert_eq!(peer_ids(&bia.household), before);
        assert!(
            !bia.expected
                .contains_key(&invites[MAX_KNOWN_DEVICES].peer_id())
        );
    }

    /// P24 (despejo): dois devices que recebem as mesmas entradas em ordens diferentes terminam com o
    /// mesmo conjunto: sem isso, irmãos trocando listas despejariam as entradas uns dos outros sem fim.
    #[tokio::test]
    async fn the_kept_set_does_not_depend_on_the_arrival_order() {
        let cleo = StandaloneIdentity::generate();
        let invites = invites_by_peer_id(&cleo, 2 * MAX_KNOWN_DEVICES);
        let mut sets = Vec::new();
        for ascending in [true, false] {
            let Household {
                mut bia,
                sibling: (sibling, mut raw),
                ..
            } = household();
            let mut order = invites.clone();
            if !ascending {
                order.reverse();
            }
            for chunk in order.chunks(3) {
                feed_list(&mut bia, sibling, &mut raw, chunk);
            }
            sets.push(peer_ids(&bia.contact_devices));
        }
        let mut largest: Vec<PeerId> = invites[MAX_KNOWN_DEVICES..]
            .iter()
            .map(Invite::peer_id)
            .collect();
        largest.sort();
        assert_eq!(sets[0], sets[1]);
        assert_eq!(sets[0], largest);
    }

    /// P24: `expected` também tem teto contra listas de contato em conexões sucessivas; mas o `accept`
    /// (decisão explícita do usuário) nunca é cortado por ele.
    #[tokio::test]
    async fn expected_stops_growing_at_the_cap_but_accept_is_never_refused() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();

        for _ in 0..2 {
            let invites: Vec<Invite> = (0..MAX_KNOWN_DEVICES)
                .map(|_| invite_for(&ana_key))
                .collect();
            feed_list(&mut bia, ana_peer, &mut ana_raw, &invites);
            bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        }
        assert_eq!(bia.expected.len(), MAX_KNOWN_DEVICES);

        let wanted = invite_for(&StandaloneIdentity::generate());
        bia.accept(&wanted).unwrap();
        assert!(bia.expected.contains_key(&wanted.peer_id()));
    }

    /// P24: discagem que falhou libera a vaga em `expected`; falha sem peer não mexe em nada.
    #[tokio::test]
    async fn a_failed_dial_frees_its_slot_in_expected() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, _),
            ..
        } = household();
        let other = PeerId::random();
        bia.expected.insert(ana_peer, ana.clone());
        bia.expected.insert(other, ana);

        bia.handle(NodeEvent::DialFailed {
            peer: None,
            reason: "sem peer".to_string(),
        });
        assert_eq!(bia.expected.len(), 2, "sem peer, nada a limpar");

        bia.handle(NodeEvent::DialFailed {
            peer: Some(other),
            reason: "fora do ar".to_string(),
        });
        assert!(!bia.expected.contains_key(&other));
        assert!(bia.expected.contains_key(&ana_peer), "só o peer que falhou");
    }

    /// P24 (frescor): discagem que falhou a um device de `household` ou de `contact_devices`, sem
    /// conversa e sem conexão, apaga a entrada; o item some também da lista que repasso.
    #[tokio::test]
    async fn a_failed_dial_forgets_an_unreachable_device_in_both_maps() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let cleo = StandaloneIdentity::generate();
        let (mine, hers) = (invite_for(&bia_key), invite_for(&cleo));
        feed_list(&mut bia, sibling, &mut raw, &[mine.clone(), hers.clone()]);
        assert!(bia.household.contains_key(&mine.peer_id()));
        assert!(bia.contact_devices.contains_key(&hers.peer_id()));

        for invite in [&mine, &hers] {
            bia.handle(NodeEvent::DialFailed {
                peer: Some(invite.peer_id()),
                reason: "fora do ar".to_string(),
            });
        }

        assert!(bia.household.is_empty());
        assert!(bia.contact_devices.is_empty());
        let forwarded: Vec<PeerId> = bia.device_list().iter().map(Invite::peer_id).collect();
        assert_eq!(forwarded, vec![bia.peer_id()], "só o meu próprio convite");
    }

    /// P24 (frescor): o que a falha NÃO apaga: device com conversa, device conectado, falha sem peer
    /// e peer que não está nos mapas.
    #[tokio::test]
    async fn a_failed_dial_keeps_devices_that_have_a_conversation_or_a_connection() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();
        let connected = invite_for(&bia_key);
        bia.household.insert(sibling, invite_for(&bia_key));
        bia.contact_devices.insert(ana_peer, invite_for(&bia_key));
        bia.household.insert(connected.peer_id(), connected.clone());
        bia.connected.insert(connected.peer_id());

        for peer in [
            Some(sibling),
            Some(ana_peer),
            Some(connected.peer_id()),
            None,
        ] {
            bia.handle(NodeEvent::DialFailed {
                peer,
                reason: "fora do ar".to_string(),
            });
        }
        bia.handle(NodeEvent::DialFailed {
            peer: Some(PeerId::random()),
            reason: "desconhecido".to_string(),
        });

        assert_eq!(bia.household.len(), 2, "com conversa e conectado ficam");
        assert_eq!(bia.contact_devices.len(), 1, "com conversa fica");
    }

    /// P24 (frescor): com o mapa cheio, a falha libera a vaga e um Peer ID novo passa a caber.
    #[tokio::test]
    async fn a_failed_dial_frees_a_slot_in_a_full_household() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        // O novo é o menor Peer ID: cheio, o despejo o ignora (ele seria o primeiro a sair).
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        let newcomer = invites[0].peer_id();
        let dead = invites[1].peer_id();
        feed_list(&mut bia, sibling, &mut raw, &invites[1..4]);
        feed_list(&mut bia, sibling, &mut raw, &invites[4..]);
        feed_list(&mut bia, sibling, &mut raw, &invites[..1]);
        assert!(!bia.household.contains_key(&newcomer), "cheio: ignorado");

        bia.handle(NodeEvent::DialFailed {
            peer: Some(dead),
            reason: "fora do ar".to_string(),
        });
        feed_list(&mut bia, sibling, &mut raw, &invites[..1]);

        assert_eq!(bia.household.len(), MAX_KNOWN_DEVICES);
        assert!(bia.household.contains_key(&newcomer));
        assert!(!bia.household.contains_key(&dead));
    }

    /// `household` cheio com o irmão conectado e o intervalo de re-anúncio zerado: qualquer
    /// aprendizado que conte como novo sairia na hora, então `pending` revela se `learned` disparou.
    fn full_household_with_connected_sibling() -> (Chat, StandaloneIdentity, RawDevice, Vec<Invite>)
    {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let invites = invites_by_peer_id(&bia_key, MAX_KNOWN_DEVICES + 1);
        feed_list(&mut bia, sibling, &mut raw, &invites[1..4]);
        feed_list(&mut bia, sibling, &mut raw, &invites[4..]);
        assert_eq!(bia.household.len(), MAX_KNOWN_DEVICES);
        bia.connected.insert(sibling);
        bia.sibling_announce_gap = Duration::ZERO;
        // Anuncia antes: assim o `on_mls` não anuncia por conta própria e só o re-anúncio é contado.
        bia.announce_devices(sibling);
        (bia, bia_key, (sibling, raw), invites)
    }

    /// P24 (`learned`): um Peer ID novo ignorado por o mapa estar cheio não é aprendizado; não
    /// dispara re-anúncio aos irmãos.
    #[tokio::test]
    async fn an_ignored_newcomer_in_a_full_household_is_not_re_announced() {
        let (mut bia, _key, (sibling, mut raw), invites) = full_household_with_connected_sibling();
        let newcomer = invites[0].peer_id();
        let sent = bia.pending.len();

        feed_list(&mut bia, sibling, &mut raw, &invites[..1]);

        assert!(!bia.household.contains_key(&newcomer), "cheio: ignorado");
        assert_eq!(bia.pending.len(), sent, "ignorado não é aprendizado");
        assert!(bia.sibling_pending.is_empty());
    }

    /// P24 (`learned`): a mesma lista de novo (nada mudou) também não dispara re-anúncio.
    #[tokio::test]
    async fn an_unchanged_list_from_a_sibling_is_not_re_announced() {
        let (mut bia, _key, (sibling, mut raw), invites) = full_household_with_connected_sibling();
        let sent = bia.pending.len();

        feed_list(&mut bia, sibling, &mut raw, &invites[1..4]);

        assert_eq!(bia.pending.len(), sent, "nada mudou, nada a anunciar");
        assert!(bia.sibling_pending.is_empty());
    }

    /// P24 (`learned`), contraprova: um Peer ID novo que cabe (maior que o menor guardado, com o mapa
    /// cheio) é aprendizado e sai na hora; sem isto os dois testes acima passariam por não anunciar nunca.
    #[tokio::test]
    async fn a_newcomer_that_displaces_another_in_a_full_household_is_re_announced() {
        let (mut bia, bia_key, (sibling, mut raw), _invites) =
            full_household_with_connected_sibling();
        let sent = bia.pending.len();
        // Maior que todos os guardados: entra e despeja o menor.
        let bigger = invites_by_peer_id(&bia_key, 64).pop().unwrap();
        let smallest = bia.household.keys().min().copied().unwrap();
        assert!(bigger.peer_id() > smallest);

        feed_list(&mut bia, sibling, &mut raw, std::slice::from_ref(&bigger));

        assert!(bia.household.contains_key(&bigger.peer_id()));
        assert_eq!(
            bia.pending.len(),
            sent + 1,
            "o despejo conta como aprendizado"
        );
    }

    /// P24: re-anúncio ao irmão tem intervalo mínimo; o que chega dentro dele fica pendente e sai no
    /// próximo evento depois do prazo, sem perder a atualização.
    #[tokio::test]
    async fn re_announcing_to_a_sibling_is_rate_limited_and_the_rest_waits() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.connected.insert(sibling);
        bia.sibling_announce_gap = Duration::from_secs(3600);
        let sent = |bia: &Chat| bia.pending.len();
        let listening = || NodeEvent::Listening("/ip4/127.0.0.1/tcp/1".parse().unwrap());

        // Anuncia antes: assim o `on_mls` não anuncia por conta própria e só o re-anúncio é contado.
        bia.announce_devices(sibling);
        let before = sent(&bia);
        feed_list(&mut bia, sibling, &mut raw, &[invite_for(&bia_key)]);
        assert_eq!(sent(&bia), before + 1, "o 1º aprendizado anuncia na hora");
        assert!(bia.sibling_pending.is_empty());

        feed_list(&mut bia, sibling, &mut raw, &[invite_for(&bia_key)]);
        assert_eq!(sent(&bia), before + 1, "dentro do intervalo: nada sai");
        assert!(bia.sibling_pending.contains(&sibling));
        assert_eq!(bia.household.len(), 2, "mas o aprendido não se perde");

        bia.handle(listening());
        assert!(bia.sibling_pending.contains(&sibling), "prazo não passou");
        assert_eq!(sent(&bia), before + 1);

        bia.sibling_announce_gap = Duration::ZERO;
        bia.handle(listening());
        assert!(bia.sibling_pending.is_empty());
        assert_eq!(sent(&bia), before + 2, "o pendente saiu");
    }

    /// P24: envio de controle (handshake/anúncio, sem mensagem na outbox) que falha libera os anúncios
    /// do peer para o próximo gatilho; falha de mensagem de chat não mexe neles.
    #[tokio::test]
    async fn a_failed_control_send_lets_the_announcements_repeat() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        bia.announced.insert(ana_peer);
        bia.devices_announced.insert(ana_peer);

        bia.transmit(ana_peer, &Envelope::Hello(None, None, None));
        let chat_id = *bia.pending.keys().next().unwrap();
        bia.pending.insert(
            chat_id,
            PendingSend {
                peer: ana_peer,
                message: Some(MessageId::from_bytes([7; 16])),
            },
        );
        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id: chat_id,
            reason: "x".to_string(),
        });
        assert!(bia.announced.contains(&ana_peer), "mensagem de chat");
        assert!(bia.devices_announced.contains(&ana_peer));

        bia.transmit(ana_peer, &Envelope::Hello(None, None, None));
        let control_id = *bia.pending.keys().next().unwrap();
        bia.handle(NodeEvent::SendFailed {
            peer: ana_peer,
            id: control_id,
            reason: "x".to_string(),
        });
        assert!(!bia.announced.contains(&ana_peer));
        assert!(!bia.devices_announced.contains(&ana_peer));
    }

    /// O único envio em voo de `bia` (o `Hello` que o `PeerConnected` acabou de mandar).
    fn only_pending(bia: &Chat) -> SendId {
        assert_eq!(bia.pending.len(), 1, "esperava só o Hello em voo");
        *bia.pending.keys().next().unwrap()
    }

    fn fail_send(bia: &mut Chat, peer: PeerId, id: SendId) {
        bia.handle(NodeEvent::SendFailed {
            peer,
            id,
            reason: "Connection was closed before a response was received".to_string(),
        });
    }

    /// P25: o `Hello` que falha com o peer ainda conectado e sem conversa é reenviado (a outra conexão
    /// do dial simultâneo segue de pé; sem isto os dois esperam para sempre).
    #[tokio::test]
    async fn a_failed_hello_is_resent_while_the_peer_is_connected_without_a_conversation() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        connect_peer(&mut bia, peer);
        let first = only_pending(&bia);

        fail_send(&mut bia, peer, first);

        let second = only_pending(&bia);
        assert_ne!(second, first, "é um envio novo");
    }

    /// P25: sem conexão com o peer, ou com a conversa já feita, não há o que reenviar.
    #[tokio::test]
    async fn a_failed_hello_is_not_resent_without_a_connection_or_with_a_conversation() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        let gone = PeerId::random();
        connect_peer(&mut bia, gone);
        let id = only_pending(&bia);
        bia.handle(NodeEvent::PeerDisconnected(gone));
        fail_send(&mut bia, gone, id);
        assert!(bia.pending.is_empty(), "peer desconectado: sem reenvio");

        connect_peer(&mut bia, ana_peer);
        let id = only_pending(&bia);
        fail_send(&mut bia, ana_peer, id);
        assert!(bia.pending.is_empty(), "já há conversa: sem reenvio");
    }

    /// P25: no máximo 3 reenvios por conexão; reconectar zera a conta.
    #[tokio::test]
    async fn hello_resends_stop_at_three_per_connection_and_reset_on_reconnect() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        connect_peer(&mut bia, peer);

        for _ in 0..3 {
            let id = only_pending(&bia);
            fail_send(&mut bia, peer, id);
        }
        let last = only_pending(&bia);
        fail_send(&mut bia, peer, last);
        assert!(
            bia.pending.is_empty(),
            "o 4º envio que falha não é reenviado"
        );

        bia.handle(NodeEvent::PeerDisconnected(peer));
        connect_peer(&mut bia, peer);
        let id = only_pending(&bia);
        fail_send(&mut bia, peer, id);
        only_pending(&bia);
    }

    /// P25: só o handshake (`Hello`, `KeyPackage`, `Welcome`) é reenviado; outro envio de controle
    /// (mensagem MLS de anúncio) que falha não vira reenvio.
    #[tokio::test]
    async fn a_failed_mls_control_send_is_not_resent() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        bia.connected.insert(peer);
        bia.transmit(peer, &Envelope::Mls(vec![1]));
        let id = only_pending(&bia);

        fail_send(&mut bia, peer, id);

        assert!(bia.pending.is_empty());
    }

    /// P25 (d): o `KeyPackage` que falha com o peer conectado e sem conversa é reenviado (sem ele o
    /// convidador espera para sempre).
    #[tokio::test]
    async fn a_failed_key_package_is_resent_while_connected_without_a_conversation() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        bia.connected.insert(peer);
        bia.transmit(peer, &Envelope::KeyPackage(vec![1]));
        let first = only_pending(&bia);

        fail_send(&mut bia, peer, first);

        assert_ne!(only_pending(&bia), first, "é um envio novo");
    }

    /// P25 (d): sem conexão, ou com a conversa já feita, o `KeyPackage` não é reenviado.
    #[tokio::test]
    async fn a_failed_key_package_is_not_resent_without_a_connection_or_with_a_conversation() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        let gone = PeerId::random();
        bia.transmit(gone, &Envelope::KeyPackage(vec![1]));
        let id = only_pending(&bia);
        fail_send(&mut bia, gone, id);
        assert!(bia.pending.is_empty(), "peer desconectado: sem reenvio");

        bia.connected.insert(ana_peer);
        bia.transmit(ana_peer, &Envelope::KeyPackage(vec![1]));
        let id = only_pending(&bia);
        fail_send(&mut bia, ana_peer, id);
        assert!(bia.pending.is_empty(), "já há conversa: sem reenvio");
    }

    /// P25 (d): o `Welcome` que falha com o peer conectado é reenviado. Quem o manda já tem a
    /// conversa (`ready`), então a conversa existente NÃO impede o reenvio.
    #[tokio::test]
    async fn a_failed_welcome_is_resent_while_connected_even_with_a_conversation() {
        let Household {
            mut bia,
            ana_device: (ana_peer, _),
            ..
        } = household();
        bia.connected.insert(ana_peer);
        bia.transmit(ana_peer, &Envelope::Welcome(vec![1]));
        let first = only_pending(&bia);

        fail_send(&mut bia, ana_peer, first);

        assert_ne!(only_pending(&bia), first, "é um envio novo");
    }

    /// P25 (d): sem conexão, o `Welcome` não é reenviado.
    #[tokio::test]
    async fn a_failed_welcome_is_not_resent_without_a_connection() {
        let Household { mut bia, .. } = household();
        let gone = PeerId::random();
        bia.transmit(gone, &Envelope::Welcome(vec![1]));
        let id = only_pending(&bia);

        fail_send(&mut bia, gone, id);

        assert!(bia.pending.is_empty());
    }

    /// P25 (d): `KeyPackage` e `Welcome` também páram em 3 reenvios por conexão, e reconectar zera.
    #[tokio::test]
    async fn key_package_and_welcome_resends_stop_at_three_per_connection() {
        for envelope in [Envelope::KeyPackage(vec![1]), Envelope::Welcome(vec![1])] {
            let Household {
                mut bia,
                ana_device: (with_conversation, _),
                ..
            } = household();
            // O `Welcome` só é reenviado com conversa (quem o manda já a tem); o `KeyPackage`, sem.
            let peer = if matches!(envelope, Envelope::Welcome(_)) {
                with_conversation
            } else {
                PeerId::random()
            };
            bia.connected.insert(peer);
            bia.transmit(peer, &envelope);

            for _ in 0..3 {
                let id = only_pending(&bia);
                fail_send(&mut bia, peer, id);
            }
            let last = only_pending(&bia);
            fail_send(&mut bia, peer, last);
            assert!(
                bia.pending.is_empty(),
                "{envelope:?}: o 4º que falha não é reenviado"
            );

            bia.handle(NodeEvent::PeerDisconnected(peer));
            bia.connected.insert(peer);
            bia.transmit(peer, &envelope);
            let id = only_pending(&bia);
            fail_send(&mut bia, peer, id);
            only_pending(&bia);
        }
    }

    /// P25 (d): o teto é por tipo. Gastar as 3 tentativas do `Hello` não tira as do `KeyPackage`
    /// nem as do `Welcome`.
    #[tokio::test]
    async fn the_resend_cap_is_per_kind_of_handshake_message() {
        let Household {
            mut bia,
            ana_device: (with_conversation, _),
            ..
        } = household();
        let peer = PeerId::random();
        connect_peer(&mut bia, peer);
        bia.connected.insert(with_conversation);
        for _ in 0..4 {
            let id = only_pending(&bia);
            fail_send(&mut bia, peer, id);
        }
        assert!(bia.pending.is_empty(), "o Hello esgotou as 3 tentativas");

        for envelope in [Envelope::KeyPackage(vec![1]), Envelope::Welcome(vec![1])] {
            // O `Welcome` só é reenviado com conversa: vai para o peer que a tem.
            let peer = if matches!(envelope, Envelope::Welcome(_)) {
                with_conversation
            } else {
                peer
            };
            bia.transmit(peer, &envelope);
            let id = only_pending(&bia);
            fail_send(&mut bia, peer, id);
            assert_eq!(bia.pending.len(), 1, "{envelope:?} ainda tem as suas");
            let again = only_pending(&bia);
            bia.pending.remove(&again);
        }
    }

    /// P25 (d): o reenvio leva os MESMOS bytes (um `Welcome` só abre para o `KeyPackage` que o gerou).
    #[tokio::test]
    async fn a_resent_handshake_message_carries_the_same_bytes() {
        let Household {
            mut bia,
            ana_device: (with_conversation, _),
            ..
        } = household();
        bia.connected.insert(with_conversation);
        for envelope in [Envelope::KeyPackage(vec![7, 8]), Envelope::Welcome(vec![9])] {
            // O `Welcome` só é reenviado com conversa; o `KeyPackage`, sem.
            let peer = if matches!(envelope, Envelope::Welcome(_)) {
                with_conversation
            } else {
                PeerId::random()
            };
            bia.connected.insert(peer);
            bia.transmit(peer, &envelope);
            let first = only_pending(&bia);
            fail_send(&mut bia, peer, first);
            let second = only_pending(&bia);
            assert_eq!(bia.handshake.get(&second), Some(&envelope));
            bia.pending.remove(&second);
        }
    }

    /// P25 (d): o ack do `Welcome` encerra o envio; uma falha tardia do mesmo id não reenvia.
    #[tokio::test]
    async fn a_delivered_welcome_is_not_resent_by_a_late_failure() {
        let Household { mut bia, .. } = household();
        let peer = PeerId::random();
        bia.connected.insert(peer);
        bia.transmit(peer, &Envelope::Welcome(vec![1]));
        let id = only_pending(&bia);

        bia.handle(NodeEvent::MessageDelivered { peer, id });
        fail_send(&mut bia, peer, id);

        assert!(bia.pending.is_empty());
    }

    /// 3.5 etapa 5 (auditoria I1): de um contato aceitam-se poucos endereços por device; de irmão, todos.
    #[test]
    fn a_contacts_device_gets_few_dial_addresses_and_a_siblings_gets_all() {
        let addrs: Vec<Multiaddr> = (1..=10)
            .map(|port| format!("/ip4/203.0.113.1/tcp/{port}").parse().unwrap())
            .collect();

        assert_eq!(dial_addrs(&addrs, false).len(), CONTACT_DIAL_ADDRS);
        assert_eq!(dial_addrs(&addrs, false), addrs[..CONTACT_DIAL_ADDRS]);
        assert_eq!(dial_addrs(&addrs, true), addrs);
    }

    /// 3.5 etapa 5: o que eu anuncio é o meu convite (primeiro) mais os irmãos que conheço.
    #[tokio::test]
    async fn my_device_list_is_my_invite_first_then_my_siblings() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let third = invite_for(&bia_key);
        let wire = device_list_wire(&mut sibling_raw, vec![third.clone()]);
        bia.on_mls(sibling, &wire).unwrap();

        let list = bia.device_list();

        assert_eq!(list.len(), 2);
        assert_eq!(list[0].peer_id(), bia.peer_id());
        assert_eq!(list[1], third);
    }

    /// 3.5 etapa 5: os endereços anunciados podem ser fixados à mão (IP fixo, port-forward, teste).
    #[tokio::test]
    async fn advertised_addresses_override_the_nodes_own() {
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        assert!(bia.own_invite().addrs().is_empty());
        let addr: Multiaddr = "/ip4/203.0.113.9/tcp/4001".parse().unwrap();

        bia.set_advertised_addrs(vec![addr.clone()]);

        assert_eq!(bia.own_invite().addrs(), [addr]);
    }

    /// 3.5 etapa 5 (consentimento): a lista de um peer que eu NÃO aceitei é ignorada em silêncio: nada
    /// é discado nem guardado. Quem apenas conectou não me faz discar endereços dele.
    #[tokio::test]
    async fn a_device_list_from_a_peer_i_did_not_accept_is_ignored() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let second = invite_for(&ana_key);

        let wire = device_list_wire(&mut ana_raw, vec![second]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert!(bia.expected.is_empty());
        assert!(bia.contact_devices.is_empty());
    }

    /// 3.5 etapa 5 (consentimento): aceitar um convite aceita a identidade dele.
    #[tokio::test]
    async fn accepting_an_invite_trusts_its_identity() {
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let ana = StandaloneIdentity::generate();
        let invite = invite_for(&ana);

        bia.accept(&invite).unwrap();

        assert!(bia.is_trusted(&ana.id()));
        assert!(!bia.is_trusted(&StandaloneIdentity::generate().id()));
    }

    /// P24: a confiança sobrevive a reabrir o `Chat` no mesmo banco.
    #[tokio::test]
    async fn trust_survives_reopening_the_chat() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bia.db");
        let (bia_key, bia_device) = (StandaloneIdentity::generate(), DeviceKey::generate());
        let (ana, cleo) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let mut bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
            bia.trust(ana.clone()).unwrap();
        }

        let bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();

        assert!(bia.is_trusted(&ana));
        assert!(!bia.is_trusted(&cleo));
    }

    /// P31 (ax): rótulo salvo cujo grupo não carrega mais (ex.: `drop_peer` apagou o grupo e falhou em
    /// esquecer o rótulo) é esquecido ao abrir, em vez de ficar para sempre.
    #[tokio::test]
    async fn reopening_forgets_a_dangling_conversation_label() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bia.db");
        let (bia_key, bia_device) = (StandaloneIdentity::generate(), DeviceKey::generate());
        let orphan = PeerId::random().to_string();
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let _bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
        }
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT INTO kin_conversations (label, group_id) VALUES (?1, ?2)",
                rusqlite::params![orphan, vec![0u8; 16]],
            )
            .unwrap();

        let bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();

        assert!(bia.device.remembered().unwrap().is_empty());
    }

    /// P31 (ax): rótulo salvo que aponta para o grupo de outro peer é esquecido ao abrir (o grupo não é
    /// apagado; só o rótulo errado sai, para não ser relido em toda abertura).
    #[tokio::test]
    async fn reopening_forgets_a_label_of_another_peers_group() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_a, dev_b] = keys;
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        let group_id = {
            let mut ana = Chat::open(&id_a, &dev_a, config(), &db, None).unwrap();
            ana.trust(owner.id()).unwrap();
            let crypto = device_for(&owner, &dev_b);
            ana.on_key_package(dev_b.peer_id(), &crypto.key_package().unwrap())
                .unwrap();
            assert!(ana.conversations.contains_key(&dev_b.peer_id()), "premissa");
            ana.conversations[&dev_b.peer_id()].id()
        };
        let other = PeerId::random().to_string();
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("UPDATE kin_conversations SET label = ?1", [&other])
            .unwrap();

        let ana = Chat::open(&id_a, &dev_a, config(), &db, None).unwrap();

        assert!(ana.device.remembered().unwrap().is_empty());
        assert!(ana.conversations.is_empty());
        assert!(
            Conversation::load(&ana.device, &group_id)
                .unwrap()
                .is_some(),
            "o grupo MLS não pode ser apagado"
        );
    }

    /// P31 (ax), falha fechada: se esquecer o rótulo órfão falha, a abertura sobe `OpenConversation`
    /// com o peer do rótulo e o rótulo continua no banco.
    #[tokio::test]
    async fn reopening_reports_a_dangling_label_it_cannot_forget() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bia.db");
        let (bia_key, bia_device) = (StandaloneIdentity::generate(), DeviceKey::generate());
        let orphan = PeerId::random();
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let _bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
        }
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute(
                "INSERT INTO kin_conversations (label, group_id) VALUES (?1, ?2)",
                rusqlite::params![orphan.to_string(), vec![0u8; 16]],
            )
            .unwrap();
            conn.execute_batch(
                "CREATE TRIGGER refuse_label_delete BEFORE DELETE ON kin_conversations \
                 BEGIN SELECT RAISE(ABORT, 'falha'); END;",
            )
            .unwrap();
        }

        let err = match Chat::open(&bia_key, &bia_device, config(), &db, None) {
            Ok(_) => panic!("abriu sem esquecer o rótulo"),
            Err(e) => e,
        };

        assert!(matches!(err, Error::OpenConversation { peer, .. } if peer == orphan));
        let conn = rusqlite::Connection::open(&db).unwrap();
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM kin_conversations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// P31 (ax), falha fechada: se esquecer o rótulo de outro peer falha, a abertura sobe
    /// `OpenConversation` com o peer do rótulo, e o rótulo e o grupo ficam no banco.
    #[tokio::test]
    async fn reopening_reports_a_label_of_another_peers_group_it_cannot_forget() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("ana.db");
        let (id_a, owner) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut keys = [DeviceKey::generate(), DeviceKey::generate()];
        keys.sort_by_key(|key| key.peer_id());
        let [dev_a, dev_b] = keys;
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let mut ana = Chat::open(&id_a, &dev_a, config(), &db, None).unwrap();
            ana.trust(owner.id()).unwrap();
            let crypto = device_for(&owner, &dev_b);
            ana.on_key_package(dev_b.peer_id(), &crypto.key_package().unwrap())
                .unwrap();
        }
        let other = PeerId::random();
        let other_label = other.to_string();
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute("UPDATE kin_conversations SET label = ?1", [&other_label])
                .unwrap();
            conn.execute_batch(
                "CREATE TRIGGER refuse_label_delete BEFORE DELETE ON kin_conversations \
                 BEGIN SELECT RAISE(ABORT, 'falha'); END;",
            )
            .unwrap();
        }

        let err = match Chat::open(&id_a, &dev_a, config(), &db, None) {
            Ok(_) => panic!("abriu sem esquecer o rótulo"),
            Err(e) => e,
        };

        assert!(matches!(err, Error::OpenConversation { peer, .. } if peer == other));
        let conn = rusqlite::Connection::open(&db).unwrap();
        let labels: i64 = conn
            .query_row("SELECT COUNT(*) FROM kin_conversations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(labels, 1);
        let groups: i64 = conn
            .query_row("SELECT COUNT(*) FROM openmls_group_data", [], |r| r.get(0))
            .unwrap();
        assert!(groups > 0, "o grupo MLS não pode ser apagado");
    }

    /// P24 (`untrust`): deixar de confiar tira a confiança e grava a lista negra.
    #[tokio::test]
    async fn untrust_withdraws_the_trust_and_remembers_the_distrust() {
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let ana = StandaloneIdentity::generate().id();
        bia.trust(ana.clone()).unwrap();

        bia.untrust(&ana).unwrap();

        assert!(!bia.is_trusted(&ana));
        assert!(bia.is_distrusted(&ana));
        assert!(bia.outbox.trusted_identities().unwrap().is_empty());
        assert_eq!(bia.outbox.distrusted_identities().unwrap(), vec![ana]);
    }

    /// P24 (`untrust`): a desconfiança sobrevive a reabrir o `Chat`; confiar de propósito depois a
    /// apaga, e isso também sobrevive.
    #[tokio::test]
    async fn distrust_survives_reopening_and_an_explicit_trust_clears_it_for_good() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bia.db");
        let (bia_key, bia_device) = (StandaloneIdentity::generate(), DeviceKey::generate());
        let (ana, cleo) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let mut bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
            bia.trust(ana.clone()).unwrap();
            bia.untrust(&ana).unwrap();
        }
        {
            let mut bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
            assert!(!bia.is_trusted(&ana));
            assert!(bia.is_distrusted(&ana));
            assert!(!bia.is_distrusted(&cleo));
            bia.trust(ana.clone()).unwrap();
        }

        let bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();

        assert!(bia.is_trusted(&ana));
        assert!(!bia.is_distrusted(&ana));
    }

    /// P24 (`untrust`): se um `untrust` caiu no meio (a lista negra gravada, a confiança ainda no banco), a
    /// desconfiança vence ao reabrir.
    #[tokio::test]
    async fn a_half_done_untrust_reopens_as_distrusted() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bia.db");
        let (bia_key, bia_device) = (StandaloneIdentity::generate(), DeviceKey::generate());
        let ana = StandaloneIdentity::generate().id();
        let config = || NodeConfig {
            mdns: false,
            ..Default::default()
        };
        {
            let mut bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();
            bia.trust(ana.clone()).unwrap();
            bia.outbox.add_distrusted(&ana).unwrap();
        }

        let bia = Chat::open(&bia_key, &bia_device, config(), &db, None).unwrap();

        assert!(bia.is_distrusted(&ana));
        assert!(!bia.is_trusted(&ana));
    }

    /// P24 (`untrust`): aceitar o convite da identidade (ato explícito) volta a confiar nela.
    #[tokio::test]
    async fn accepting_an_invite_after_untrust_trusts_again() {
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let ana = StandaloneIdentity::generate();
        bia.trust(ana.id()).unwrap();
        bia.untrust(&ana.id()).unwrap();

        bia.accept(&invite_for(&ana)).unwrap();

        assert!(bia.is_trusted(&ana.id()));
        assert!(!bia.is_distrusted(&ana.id()));
    }

    /// P24 (`untrust`): os meus devices são família, não contatos: recusa e nada muda.
    #[tokio::test]
    async fn untrust_refuses_my_own_identity() {
        let key = StandaloneIdentity::generate();
        let mut bia = chat(&key, &DeviceKey::generate());

        let result = bia.untrust(&key.id());

        assert!(matches!(result, Err(Error::OwnIdentity)));
        assert!(bia.is_trusted(&key.id()));
        assert!(!bia.is_distrusted(&key.id()));
    }

    /// P24 (`untrust`): um irmão que repassa um device da identidade desconfiada não a faz ser confiada
    /// de novo, nem guardada, nem discada.
    #[tokio::test]
    async fn a_sibling_forwarding_a_distrusted_identity_does_not_bring_the_trust_back() {
        let Household {
            mut bia,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let cleo = StandaloneIdentity::generate();
        bia.trust(cleo.id()).unwrap();
        bia.untrust(&cleo.id()).unwrap();
        let forwarded = invite_for(&cleo);

        feed_list(
            &mut bia,
            sibling,
            &mut raw,
            std::slice::from_ref(&forwarded),
        );

        assert!(!bia.is_trusted(&cleo.id()));
        assert!(bia.contact_devices.is_empty(), "não guardou");
        assert!(
            !bia.expected.contains_key(&forwarded.peer_id()),
            "nem discou"
        );
    }

    /// P24 (`untrust`): a lista negra é por identidade: outra identidade repassada pelo irmão segue
    /// sendo confiada, guardada e discada.
    #[tokio::test]
    async fn distrusting_one_identity_does_not_affect_another_forwarded_by_a_sibling() {
        let Household {
            mut bia,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let (cleo, dora) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        bia.untrust(&cleo.id()).unwrap();
        let forwarded = invite_for(&dora);

        feed_list(
            &mut bia,
            sibling,
            &mut raw,
            std::slice::from_ref(&forwarded),
        );

        assert!(bia.is_trusted(&dora.id()));
        assert!(bia.contact_devices.contains_key(&forwarded.peer_id()));
        assert!(bia.expected.contains_key(&forwarded.peer_id()));
    }

    /// P24 (`untrust`): esquece os devices da identidade em `contact_devices` e `expected`, sem mexer nos
    /// de outras identidades nem na conversa já existente com ela.
    #[tokio::test]
    async fn untrust_forgets_that_identitys_devices_but_keeps_its_conversation() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, _),
            sibling: (sibling, mut raw),
            ..
        } = household();
        let dora = StandaloneIdentity::generate();
        let (ana_other, dora_device) = (invite_for(&ana_key), invite_for(&dora));
        bia.trust(ana_key.id()).unwrap();
        feed_list(
            &mut bia,
            sibling,
            &mut raw,
            &[ana_other.clone(), dora_device.clone()],
        );
        assert!(bia.contact_devices.contains_key(&ana_other.peer_id()));
        assert!(bia.expected.contains_key(&ana_other.peer_id()));

        bia.untrust(&ana_key.id()).unwrap();

        assert!(!bia.contact_devices.contains_key(&ana_other.peer_id()));
        assert!(!bia.expected.contains_key(&ana_other.peer_id()));
        assert!(bia.contact_devices.contains_key(&dora_device.peer_id()));
        assert!(bia.expected.contains_key(&dora_device.peer_id()));
        assert!(
            bia.conversations.contains_key(&ana_peer),
            "a conversa segue"
        );
    }

    /// P24: confiar DEPOIS de a conversa ficar pronta faz o anúncio que antes foi calado (a lista só
    /// saía quando a conversa ficava pronta); confiar em outra identidade não anuncia a este peer.
    #[tokio::test]
    async fn trusting_after_the_conversation_is_ready_announces_my_device() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, _),
            ..
        } = household();
        bia.connected.insert(ana_peer);
        bia.announce_devices(ana_peer);
        assert!(
            !bia.devices_announced.contains(&ana_peer),
            "não aceita: nada"
        );

        bia.trust(StandaloneIdentity::generate().id()).unwrap();
        assert!(
            !bia.devices_announced.contains(&ana_peer),
            "outra identidade"
        );

        bia.trust(ana).unwrap();
        assert!(bia.devices_announced.contains(&ana_peer));
    }

    /// 3.5 etapa 5 (privacidade, I4): irmão recebe a lista completa; contato aceito, só o meu
    /// convite; quem não aceitei, nada.
    #[tokio::test]
    async fn what_i_announce_depends_on_who_is_asking() {
        let Household {
            mut bia,
            ana,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ana_device: (ana_peer, _),
            ..
        } = household();
        let third = invite_for(&bia_key);
        let wire = device_list_wire(&mut sibling_raw, vec![third.clone()]);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(bia.device_list_for(&ana_peer), None, "não aceita: nada");

        bia.trust(ana).unwrap();
        let to_contact = bia.device_list_for(&ana_peer).unwrap();
        assert_eq!(to_contact.len(), 1, "contato aceito: só o meu convite");
        assert_eq!(to_contact[0].peer_id(), bia.peer_id());

        let to_sibling = bia.device_list_for(&sibling).unwrap();
        assert!(to_sibling.len() >= 2, "irmão: eu e os irmãos");
        assert!(to_sibling.contains(&third));
    }

    /// 3.5 etapa 5: o convite que um contato aceito anuncia de si é guardado e repassado aos meus
    /// irmãos (que assim o acham sem o contato listar nada a mais).
    #[tokio::test]
    async fn a_trusted_contacts_own_invite_is_kept_and_passed_on_to_my_siblings() {
        let bia_key = StandaloneIdentity::generate();
        let ana_key = StandaloneIdentity::generate();
        let mut bia = chat(&bia_key, &DeviceKey::generate());
        let (sibling, _) = add_device_of(&mut bia, &bia_key);
        let (ana_peer, mut ana_raw, ana_own) = add_device_with_invite(&mut bia, &ana_key);
        bia.trust(ana_key.id()).unwrap();

        let wire = device_list_wire(&mut ana_raw, vec![ana_own.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert_eq!(bia.contact_devices.get(&ana_peer), Some(&ana_own));
        let to_sibling = bia.device_list_for(&sibling).unwrap();
        assert!(
            to_sibling.contains(&ana_own),
            "irmão recebe o convite da Ana"
        );
        assert!(
            !bia.expected.contains_key(&ana_peer),
            "já tem conversa: não disca"
        );
    }

    /// 3.5 etapa 5: um irmão que repassa o convite de um device de contato faz este device discar o
    /// contato, exigindo a identidade DO ITEM, e passar a confiar nela (a família compartilha a confiança).
    #[tokio::test]
    async fn a_contact_invite_forwarded_by_a_sibling_is_dialed_and_trusted() {
        let Household {
            mut bia,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let cleo = StandaloneIdentity::generate();
        let forwarded = invite_for(&cleo);

        let wire = device_list_wire(&mut sibling_raw, vec![forwarded.clone()]);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(
            bia.expected.get(&forwarded.peer_id()),
            Some(&cleo.id()),
            "exige a identidade do item, não a do irmão"
        );
        assert!(bia.is_trusted(&cleo.id()));
        assert_eq!(
            bia.contact_devices.get(&forwarded.peer_id()),
            Some(&forwarded)
        );
        assert!(bia.household.is_empty(), "contato não vira família");
    }

    /// 3.5 etapa 5 (I2): de um contato só se discam endereços globais por tcp/quic ou circuito por
    /// relay global; de irmão, tudo menos /dnsaddr.
    #[test]
    fn contact_addresses_must_be_global_ip_over_tcp_quic_or_a_circuit() {
        let ok = |s: &str| s.parse::<Multiaddr>().unwrap();
        for good in [
            "/ip4/203.0.113.7/tcp/4001",
            "/ip4/8.8.8.8/udp/4001/quic-v1",
            "/ip6/2001:db8::1/tcp/4001",
            "/ip4/203.0.113.7/tcp/4001/p2p-circuit",
        ] {
            assert!(dialable(&ok(good), false), "{good}");
        }
        for bad in [
            "/ip4/127.0.0.1/tcp/22",
            "/ip4/10.0.0.5/tcp/4001",
            "/ip4/192.168.1.2/tcp/4001",
            "/ip4/169.254.169.254/tcp/80",
            "/ip4/100.64.0.1/tcp/4001",
            "/ip6/::1/tcp/4001",
            "/ip6/fe80::1/tcp/4001",
            "/dns4/atacante.example/tcp/443",
            "/dnsaddr/atacante.example",
            "/ip4/0.0.0.0/tcp/1",
        ] {
            assert!(!dialable(&ok(bad), false), "{bad}");
        }
        assert!(dialable(&ok("/ip4/127.0.0.1/tcp/1"), true));
        assert!(dialable(&ok("/dns4/relay.example/tcp/443"), true));
        assert!(!dialable(&ok("/dnsaddr/atacante.example"), true));
    }

    /// 3.5 etapa 5 (I2): um device de contato que só tem endereço recusado pelo filtro não é discado.
    #[tokio::test]
    async fn a_contacts_device_with_only_private_addresses_is_not_dialed() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana).unwrap();
        let device = DeviceKey::generate();
        let certificate = ana_key
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        let private = Invite::new(certificate, vec!["/ip4/10.0.0.5/tcp/4001".parse().unwrap()]);

        let wire = device_list_wire(&mut ana_raw, vec![private.clone()]);
        bia.on_mls(ana_peer, &wire).unwrap();

        assert!(!bia.expected.contains_key(&private.peer_id()));
    }

    fn payload_of(raw: &mut Conversation, blob: &[u8]) -> Payload {
        match raw.decrypt(&mls_of(blob)).unwrap() {
            Decrypted::Message { plaintext, .. } => Payload::decode(&plaintext).unwrap(),
            other => panic!("esperava mensagem, veio {other:?}"),
        }
    }

    /// 3.5 etapa 4: ao enviar a um contato, cada device irmão recebe um espelho `Sent` com a MESMA
    /// mensagem, e o device do contato recebe a mensagem comum.
    #[tokio::test]
    async fn send_to_mirrors_the_message_to_my_other_devices_and_sends_it_plain_to_the_contact() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let relay = MemoryRelay::default();
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        let id = bia.send_to(&ana, "oi, ana", None).unwrap();
        for _ in 0..2 {
            until(&mut bia, |e| {
                matches!(e, ChatEvent::Deposited { .. }).then_some(())
            })
            .await
            .expect("depósito confirmado");
        }

        let deposits = relay.deposits();
        assert_eq!(deposits.len(), 2);
        for deposit in &deposits {
            if deposit.to == sibling {
                let Payload::Sent { to, message } = payload_of(&mut sibling_raw, &deposit.blob)
                else {
                    panic!("o irmão deveria receber um espelho");
                };
                assert_eq!(
                    (to, message.id, message.text),
                    (ana.clone(), id, "oi, ana".into())
                );
            } else {
                assert_eq!(deposit.to, ana_peer);
                let Payload::Message(message) = payload_of(&mut ana_raw, &deposit.blob) else {
                    panic!("a Ana deveria receber a mensagem comum");
                };
                assert_eq!(message.id, id);
            }
        }
    }

    /// 3.5 etapa 4: o espelho espera na outbox do irmão, marcado com a identidade de destino.
    #[tokio::test]
    async fn the_mirror_waits_in_the_siblings_outbox_marked_with_the_destination() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();

        let id = bia.send_to(&ana, "oi", None).unwrap();

        assert_eq!((bia.queued(&sibling), bia.queued(&ana_peer)), (1, 1));
        assert_eq!(
            bia.outbox.entry_kind(&sibling, &id).unwrap(),
            EntryKind::Mirror(ana)
        );
        assert_eq!(
            bia.outbox.entry_kind(&ana_peer, &id).unwrap(),
            EntryKind::Plain
        );
    }

    /// P24: o ack de um device IRMÃO (espelho) só libera a fila: quem diz "entregue" é o device do
    /// destinatário. O ack do device do contato continua emitindo `Delivered`.
    #[tokio::test]
    async fn a_siblings_ack_frees_the_queue_without_reporting_delivery() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();
        connect_peer(&mut bia, sibling);
        let id = bia.send_to(&ana, "oi", None).unwrap();
        events(&mut bia);

        bia.handle(NodeEvent::MessageDelivered {
            peer: sibling,
            id: first_in_flight(&bia),
        });

        assert_eq!(bia.queued(&sibling), 0, "saiu da fila");
        let after_sibling = events(&mut bia);
        assert!(
            !after_sibling
                .iter()
                .any(|e| matches!(e, ChatEvent::Delivered { .. })),
            "irmão não é entrega: {after_sibling:?}"
        );

        connect_peer(&mut bia, ana_peer);
        bia.handle(NodeEvent::MessageDelivered {
            peer: ana_peer,
            id: first_in_flight(&bia),
        });
        assert!(
            events(&mut bia).contains(&ChatEvent::Delivered {
                peer: ana_peer,
                message: id
            }),
            "o contato entrega"
        );
    }

    /// P24: uma entrada de espelho com destino corrompido não trava a fila do peer: é apagada, avisada
    /// com `Dropped`, e a próxima mensagem sai.
    #[tokio::test]
    async fn a_corrupt_mirror_entry_is_dropped_and_does_not_block_the_queue() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, _),
            ..
        } = household();
        let broken = bia.send_to(&ana, "quebrada", None).unwrap();
        let healthy = bia.send_to(&ana, "boa", None).unwrap();
        bia.outbox.corrupt_destination(&sibling, &broken);
        events(&mut bia);

        connect_peer(&mut bia, sibling);

        let all = events(&mut bia);
        assert!(
            all.iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == sibling)),
            "avisa: {all:?}"
        );
        assert_eq!(
            bia.outbox.entry_kind(&sibling, &broken).unwrap(),
            EntryKind::Missing,
            "a entrada ruim foi apagada"
        );
        assert_eq!(bia.queued(&sibling), 1, "só a boa resta");
        assert_eq!(in_flight(&bia), 1, "e ela já saiu");
        assert_eq!(bia.in_flight[&sibling].iter().next(), Some(&healthy));
    }

    /// P24: um espelho "para a minha própria identidade" nunca sai de um irmão honesto (`send_to` o
    /// pula); se chegar, é defeito ou ataque e não vira `SentElsewhere`.
    #[tokio::test]
    async fn a_mirror_addressed_to_my_own_identity_is_refused() {
        let Household {
            mut bia,
            bia_identity,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let payload = Payload::Sent {
            to: bia_identity,
            message: Message::new("para mim".into(), None),
        };
        let wire = sibling_raw.encrypt(&payload.encode()).unwrap();

        let err = bia.on_mls(sibling, &wire).unwrap_err();

        assert!(matches!(err, Error::Malformed), "{err:?}");
        assert!(
            !events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::SentElsewhere { .. }))
        );
    }

    /// 3.5 etapa 4: mensagem para a própria identidade ("notas para mim") não é espelhada: o irmão
    /// já a recebe como mensagem comum, e um espelho a duplicaria.
    #[tokio::test]
    async fn sending_to_my_own_identity_is_not_mirrored() {
        let Household {
            mut bia,
            bia_identity,
            sibling: (sibling, _),
            ..
        } = household();

        let id = bia.send_to(&bia_identity, "nota", None).unwrap();

        assert_eq!(bia.queued(&sibling), 1, "uma cópia só");
        assert_eq!(
            bia.outbox.entry_kind(&sibling, &id).unwrap(),
            EntryKind::Plain
        );
        let queued = events(&mut bia)
            .into_iter()
            .filter(|e| matches!(e, ChatEvent::Queued { peer, .. } if *peer == sibling))
            .count();
        assert_eq!(queued, 1, "um aviso só, não um por alvo repetido");
    }

    /// 3.5 etapa 4: `send` a um device específico continua sendo só aquilo, sem espelho.
    #[tokio::test]
    async fn sending_to_a_single_device_does_not_mirror() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();

        bia.send(ana_peer, "oi", None).unwrap();

        assert_eq!(bia.queued(&sibling), 0);
    }

    /// 3.5 etapa 4: um espelho vindo de um device da MINHA identidade vira `SentElsewhere`, não
    /// `Received`, e reentrega não duplica o evento.
    #[tokio::test]
    async fn a_mirror_from_my_own_device_becomes_sent_elsewhere_once() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let message = Message::new("oi, ana".into(), None);
        let payload = Payload::Sent {
            to: ana.clone(),
            message: message.clone(),
        };

        for _ in 0..2 {
            let wire = sibling_raw.encrypt(&payload.encode()).unwrap();
            bia.on_mls(sibling, &wire).unwrap();
        }

        assert_eq!(
            events(&mut bia),
            [ChatEvent::SentElsewhere {
                peer: sibling,
                to: ana,
                message
            }]
        );
    }

    fn history_texts(chat: &Chat, contact: &IdentityId) -> Vec<(bool, String)> {
        chat.history(contact, None, 100)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.outgoing, entry.message.text))
            .collect()
    }

    /// P10a: a mensagem recebida de Ana entra no histórico de Ana, uma vez, mesmo que o transporte a
    /// reentregue (outros bytes cifrados, mesmo `MessageId`).
    #[tokio::test]
    async fn a_received_message_is_recorded_under_the_sender_identity_once() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let message = Message::new("oi".into(), None);

        for _ in 0..2 {
            let wire = ana_raw.encrypt(&message.encode()).unwrap();
            bia.on_mls(ana_peer, &wire).unwrap();
        }

        let history = bia.history(&ana, None, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert!(!history[0].outgoing);
        assert_eq!(history[0].message, message);
    }

    /// P10a: "notas para mim" vindas de um irmão ficam sob a minha própria identidade.
    #[tokio::test]
    async fn a_message_from_a_sibling_is_recorded_under_my_own_identity() {
        let Household {
            mut bia,
            bia_identity,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();

        let wire = sibling_raw
            .encrypt(&Message::new("nota".into(), None).encode())
            .unwrap();
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(
            history_texts(&bia, &bia_identity),
            [(false, "nota".to_string())]
        );
    }

    /// P10a: `send_to` põe uma cópia na fila de cada device de Ana, mas o histórico guarda a mensagem
    /// lógica uma vez, e só na conversa de Ana.
    #[tokio::test]
    async fn sending_to_an_identity_records_one_line_not_one_per_device() {
        let (mut bia, ana, [_, _], (_, _)) = bia_with_two_ana_devices_and_one_cleo();
        let stranger = StandaloneIdentity::generate().id();

        bia.send_to(&ana, "tudo bem?", None).unwrap();

        assert_eq!(history_texts(&bia, &ana), [(true, "tudo bem?".to_string())]);
        assert!(history_texts(&bia, &stranger).is_empty());
    }

    /// P29 b: pela API do `Chat`, `history_tail` devolve as últimas linhas daquela conversa.
    #[tokio::test]
    async fn chat_history_tail_returns_the_newest_lines_of_the_conversation() {
        let Household { mut bia, ana, .. } = household();
        for n in 1..=4 {
            bia.send_to(&ana, format!("msg {n}"), None).unwrap();
        }

        let texts: Vec<String> = bia
            .history_tail(&ana, 2)
            .unwrap()
            .into_iter()
            .map(|entry| entry.message.text)
            .collect();

        assert_eq!(texts, ["msg 3", "msg 4"]);
    }

    /// P26a: o teto vale pela API do `Chat`: depois de 5 envios com teto 3, o histórico tem os 3 últimos.
    #[tokio::test]
    async fn chat_history_respects_the_configured_limit() {
        let Household { mut bia, ana, .. } = household();
        bia.set_history_limit(std::num::NonZeroUsize::new(3));

        for n in 1..=5 {
            bia.send_to(&ana, format!("msg {n}"), None).unwrap();
        }

        assert_eq!(
            history_texts(&bia, &ana),
            [
                (true, "msg 3".to_string()),
                (true, "msg 4".to_string()),
                (true, "msg 5".to_string())
            ]
        );
    }

    /// Os avisos `HistoryPruned` entre `events`, como `(contato, teto)`.
    fn pruned_notices(events: &[ChatEvent]) -> Vec<(IdentityId, usize)> {
        events
            .iter()
            .filter_map(|e| match e {
                ChatEvent::HistoryPruned { contact, limit } => Some((contact.clone(), *limit)),
                _ => None,
            })
            .collect()
    }

    /// P26a: com teto 3, as 3 primeiras mensagens não avisam nada; a 4ª, a primeira que apaga, avisa
    /// uma vez (contato Ana, teto 3); a 5ª e a 6ª, que também apagam, não repetem o aviso.
    #[tokio::test]
    async fn the_first_prune_of_a_contact_is_announced_once() {
        let Household { mut bia, ana, .. } = household();
        bia.set_history_limit(std::num::NonZeroUsize::new(3));
        events(&mut bia);

        for n in 1..=3 {
            bia.send_to(&ana, format!("msg {n}"), None).unwrap();
        }
        assert!(
            pruned_notices(&events(&mut bia)).is_empty(),
            "no teto não apaga"
        );

        bia.send_to(&ana, "msg 4", None).unwrap();
        assert_eq!(pruned_notices(&events(&mut bia)), [(ana.clone(), 3)]);

        bia.send_to(&ana, "msg 5", None).unwrap();
        bia.send_to(&ana, "msg 6", None).unwrap();
        assert!(
            pruned_notices(&events(&mut bia)).is_empty(),
            "já avisado nesta execução"
        );
    }

    /// P26a: o aviso é por contato: depois de avisar Ana, a primeira poda da conversa com Cleo avisa
    /// de novo, com o contato certo.
    #[tokio::test]
    async fn each_contact_gets_its_own_prune_notice() {
        let (mut bia, ana, [_, _], (c1, _)) = bia_with_two_ana_devices_and_one_cleo();
        let cleo = bia.sole_identity(&c1).unwrap();
        bia.set_history_limit(std::num::NonZeroUsize::new(1));
        events(&mut bia);

        bia.send_to(&ana, "a1", None).unwrap();
        bia.send_to(&ana, "a2", None).unwrap();
        assert_eq!(pruned_notices(&events(&mut bia)), [(ana.clone(), 1)]);

        bia.send_to(&cleo, "c1", None).unwrap();
        bia.send_to(&cleo, "c2", None).unwrap();
        assert_eq!(pruned_notices(&events(&mut bia)), [(cleo.clone(), 1)]);
    }

    /// P26a: sem teto nunca avisa, mesmo com muitas linhas.
    #[tokio::test]
    async fn without_a_limit_no_prune_is_announced() {
        let Household { mut bia, ana, .. } = household();
        bia.set_history_limit(None);
        events(&mut bia);

        for n in 1..=5 {
            bia.send_to(&ana, format!("msg {n}"), None).unwrap();
        }

        assert!(pruned_notices(&events(&mut bia)).is_empty());
    }

    /// P26a: a poda por importação do histórico de um irmão (a de perda em massa) também avisa, uma
    /// vez, mesmo apagando várias linhas de uma página (teto 2, 5 linhas importadas).
    #[tokio::test]
    async fn importing_from_a_sibling_past_the_limit_announces_the_prune_once() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.set_history_limit(std::num::NonZeroUsize::new(2));
        asking(&mut bia, sibling);
        events(&mut bia);
        let items = (1..=5)
            .map(|n| history_item(&ana, true, &format!("h{n}")))
            .collect();

        let wire = chunk_wire(&mut raw, items, 5, true);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(pruned_notices(&events(&mut bia)), [(ana.clone(), 2)]);
    }

    /// P26a (caracterização): `history_limit()` devolve o que está em vigor. Um `Chat` novo tem o
    /// padrão; depois de `set_history_limit(None)` devolve `None`; depois de
    /// `set_history_limit(Some(3))`, `Some(3)`. Duas asserções cobrem o padrão: a 1ª (contra
    /// `DEFAULT_HISTORY_LIMIT`) protege contra um getter errado (que devolva outra coisa que não o
    /// campo); a 2ª (o literal 10_000) protege contra o valor da constante mudar sem querer.
    /// Falharia se `Outbox::init` (que `Chat::new` usa via `Outbox::memory`) iniciasse
    /// `history_limit` com outro valor que não `DEFAULT_HISTORY_LIMIT` (ex.: `None`), se a
    /// constante mudasse de valor (a 2ª asserção pega), ou se `Chat::set_history_limit` não
    /// repassasse o valor ao `Outbox`.
    #[tokio::test]
    async fn chat_history_limit_getter_reports_the_default_and_the_configured_value() {
        let Household { mut bia, .. } = household();

        assert_eq!(
            bia.history_limit(),
            std::num::NonZeroUsize::new(crate::outbox::DEFAULT_HISTORY_LIMIT)
        );
        assert_eq!(bia.history_limit(), std::num::NonZeroUsize::new(10_000));

        bia.set_history_limit(None);
        assert_eq!(bia.history_limit(), None);

        bia.set_history_limit(std::num::NonZeroUsize::new(3));
        assert_eq!(bia.history_limit(), std::num::NonZeroUsize::new(3));
    }

    /// P26a: um irmão que importa mais linhas que o teto fica com as últimas, e o cursor salvo é o
    /// `next` da página (podar não faz puxar de novo).
    #[tokio::test]
    async fn importing_from_a_sibling_keeps_the_newest_within_the_limit_and_the_cursor() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.set_history_limit(std::num::NonZeroUsize::new(3));
        asking(&mut bia, sibling);
        let items = (1..=5)
            .map(|n| history_item(&ana, true, &format!("h{n}")))
            .collect();

        let wire = chunk_wire(&mut raw, items, 5, true);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(
            history_texts(&bia, &ana),
            [
                (true, "h3".to_string()),
                (true, "h4".to_string()),
                (true, "h5".to_string())
            ]
        );
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 5);
    }

    /// P10a: `send` a um device específico grava sob a identidade dele.
    #[tokio::test]
    async fn sending_to_a_single_device_records_under_its_identity() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, _),
            ..
        } = household();

        bia.send(ana_peer, "oi", None).unwrap();

        assert_eq!(history_texts(&bia, &ana), [(true, "oi".to_string())]);
    }

    /// P10a: o espelho de um irmão ("enviei isto a Ana") entra como enviada, uma vez, mesmo reentregue.
    #[tokio::test]
    async fn a_mirror_from_a_sibling_is_recorded_as_sent_once() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        let payload = Payload::Sent {
            to: ana.clone(),
            message: Message::new("e aí".into(), None),
        };

        for _ in 0..2 {
            let wire = sibling_raw.encrypt(&payload.encode()).unwrap();
            bia.on_mls(sibling, &wire).unwrap();
        }

        assert_eq!(history_texts(&bia, &ana), [(true, "e aí".to_string())]);
    }

    /// P10a: a mesma mensagem lógica por dois caminhos (eu a enviei e um irmão a espelha com o mesmo
    /// id) vale uma linha.
    #[tokio::test]
    async fn the_same_message_by_direct_send_and_by_mirror_is_one_line() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut sibling_raw),
            ..
        } = household();
        bia.send_to(&ana, "uma só", None).unwrap();
        let message = bia.history(&ana, None, 10).unwrap()[0].message.clone();

        let wire = sibling_raw
            .encrypt(
                &Payload::Sent {
                    to: ana.clone(),
                    message,
                }
                .encode(),
            )
            .unwrap();
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(history_texts(&bia, &ana), [(true, "uma só".to_string())]);
    }

    /// P10a (segurança): um espelho forjado por um contato é recusado e NÃO entra no histórico
    /// ("você enviou isto" falso).
    #[tokio::test]
    async fn a_forged_mirror_does_not_enter_the_history() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let forged = Payload::Sent {
            to: ana.clone(),
            message: Message::new("forjada".into(), None),
        };
        let wire = ana_raw.encrypt(&forged.encode()).unwrap();

        assert!(bia.on_mls(ana_peer, &wire).is_err());

        assert!(history_texts(&bia, &ana).is_empty());
    }

    // Sincronização do histórico entre irmãos (P10a, fatia 2)

    fn chunk_wire(
        raw: &mut Conversation,
        items: Vec<HistoryItem>,
        next: u64,
        done: bool,
    ) -> Vec<u8> {
        raw.encrypt(&Payload::HistoryChunk { items, next, done }.encode())
            .unwrap()
    }

    fn history_item(contact: &IdentityId, outgoing: bool, text: &str) -> HistoryItem {
        HistoryItem {
            contact: contact.clone(),
            outgoing,
            message: Message::new(text.into(), None),
        }
    }

    fn synced(events: &[ChatEvent]) -> Vec<(usize, bool)> {
        events
            .iter()
            .filter_map(|e| match e {
                ChatEvent::HistorySynced { imported, done, .. } => Some((*imported, *done)),
                _ => None,
            })
            .collect()
    }

    /// Bia pede o histórico ao irmão (conectado) e fica à espera da página.
    fn asking(bia: &mut Chat, sibling: PeerId) {
        bia.connected.insert(sibling);
        bia.request_history(sibling);
    }

    /// P10a: `announce_devices` a um irmão também pede o histórico (o mesmo ponto: o outro lado já
    /// tem a conversa); a um contato, não.
    #[tokio::test]
    async fn announcing_devices_to_a_sibling_also_asks_for_its_history() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ..
        } = household();
        bia.connected.insert(sibling);
        let before = bia.pending.len();

        bia.announce_devices(sibling);

        assert_eq!(bia.pending.len(), before + 2, "lista de devices + pedido");
    }

    /// P10a: só se pede histórico a irmão, e uma vez por conexão.
    #[tokio::test]
    async fn history_is_asked_of_siblings_only_and_once_per_connection() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ana_device: (ana_peer, _),
            ..
        } = household();
        bia.connected.insert(ana_peer);
        let before = bia.pending.len();
        bia.request_history(ana_peer);
        assert_eq!(bia.pending.len(), before, "contato: nada");

        asking(&mut bia, sibling);
        assert_eq!(bia.pending.len(), before + 1);
        bia.request_history(sibling);
        assert_eq!(bia.pending.len(), before + 1, "a mesma conexão: uma vez");

        bia.handle(NodeEvent::PeerDisconnected(sibling));
        bia.connected.insert(sibling);
        bia.request_history(sibling);
        assert_eq!(bia.pending.len(), before + 2, "nova conexão: pede de novo");
    }

    /// P10a: a página de um irmão que eu pedi é importada, cada linha sob o contato e a direção certos,
    /// o cursor é gravado e o evento chega.
    #[tokio::test]
    async fn a_chunk_from_a_sibling_i_asked_is_imported_and_the_cursor_saved() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let cleo = StandaloneIdentity::generate().id();
        asking(&mut bia, sibling);
        events(&mut bia);

        let wire = chunk_wire(
            &mut raw,
            vec![
                history_item(&ana, true, "enviei a ana"),
                history_item(&cleo, false, "recebi de cleo"),
            ],
            5,
            true,
        );
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(
            history_texts(&bia, &ana),
            [(true, "enviei a ana".to_string())]
        );
        assert_eq!(
            history_texts(&bia, &cleo),
            [(false, "recebi de cleo".to_string())]
        );
        assert_eq!(synced(&events(&mut bia)), [(2, true)]);
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 5);
    }

    /// P10a: o que eu já tinha não é importado de novo nem conta no evento.
    #[tokio::test]
    async fn lines_i_already_have_are_not_imported_again() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        let known = history_item(&ana, false, "já tinha");
        bia.outbox
            .record_history(&known.contact, known.outgoing, &known.message)
            .unwrap();
        asking(&mut bia, sibling);
        events(&mut bia);

        let wire = chunk_wire(
            &mut raw,
            vec![known, history_item(&ana, true, "nova")],
            2,
            true,
        );
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(bia.history(&ana, None, 10).unwrap().len(), 2);
        assert_eq!(synced(&events(&mut bia)), [(1, true)]);
    }

    /// P10a: página que não é final faz pedir a seguinte; a final encerra a sessão.
    #[tokio::test]
    async fn a_non_final_chunk_asks_for_the_next_page_and_the_final_one_ends_the_session() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        asking(&mut bia, sibling);
        // Anuncia antes: assim o `on_mls` não anuncia por conta própria e só o pedido seguinte é contado.
        bia.announce_devices(sibling);
        let after_request = bia.pending.len();

        let first = chunk_wire(&mut raw, vec![history_item(&ana, true, "p1")], 3, false);
        bia.on_mls(sibling, &first).unwrap();
        assert_eq!(bia.pending.len(), after_request + 1, "pediu a seguinte");

        let last = chunk_wire(&mut raw, vec![history_item(&ana, true, "p2")], 6, true);
        bia.on_mls(sibling, &last).unwrap();
        assert_eq!(
            bia.pending.len(),
            after_request + 1,
            "a final não pede mais"
        );

        let late = chunk_wire(&mut raw, vec![history_item(&ana, true, "p3")], 9, true);
        assert!(matches!(
            bia.on_mls(sibling, &late),
            Err(Error::UnauthorizedHistory)
        ));
        assert_eq!(
            history_texts(&bia, &ana),
            [(true, "p1".to_string()), (true, "p2".to_string())]
        );
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 6);
    }

    fn all_sends(bia: &Chat) -> std::collections::HashSet<SendId> {
        bia.pending.keys().copied().collect()
    }

    /// Os envios que saíram depois de `before`.
    fn sent_since(bia: &Chat, before: &std::collections::HashSet<SendId>) -> Vec<SendId> {
        bia.pending
            .keys()
            .copied()
            .filter(|id| !before.contains(id))
            .collect()
    }

    /// P27a: o envio do `HistoryRequest` falha com o irmão conectado: a sessão fecha e o estado do
    /// pedido é liberado; o próximo `announce_devices` pede de novo.
    #[tokio::test]
    async fn a_failed_history_request_is_asked_again_on_the_next_announce() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ..
        } = household();
        let before = all_sends(&bia);
        asking(&mut bia, sibling);
        let request = sent_since(&bia, &before);
        assert_eq!(request.len(), 1, "só o pedido saiu");

        fail_send(&mut bia, sibling, request[0]);

        assert!(!bia.history_requested.contains(&sibling));
        assert!(!bia.history_sessions.contains_key(&sibling));
        bia.announce_devices(sibling);
        assert!(bia.history_requested.contains(&sibling), "pediu de novo");
        assert!(bia.history_sessions.contains_key(&sibling));
    }

    /// P27a: a falha de outro envio de controle (o anúncio de devices) não fecha a sessão de histórico.
    #[tokio::test]
    async fn a_failed_device_list_does_not_close_the_history_session() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ..
        } = household();
        asking(&mut bia, sibling);
        let before = all_sends(&bia);
        bia.announce_devices(sibling);
        let list = sent_since(&bia, &before);
        assert_eq!(list.len(), 1, "só o anúncio saiu (o pedido já existe)");

        fail_send(&mut bia, sibling, list[0]);

        assert!(bia.history_sessions.contains_key(&sibling));
        assert!(bia.history_requested.contains(&sibling));
    }

    /// P27a: o pedido da PRÓXIMA página também pode se perder; a sessão fecha, o cursor salvo fica e o
    /// próximo gatilho pede de novo a partir dele.
    #[tokio::test]
    async fn a_failed_next_page_request_closes_the_session_and_resumes_from_the_saved_cursor() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        asking(&mut bia, sibling);
        // Anuncia antes: assim o `on_mls` não anuncia por conta própria e só o pedido seguinte sai.
        bia.announce_devices(sibling);
        let before = all_sends(&bia);
        let first = chunk_wire(&mut raw, vec![history_item(&ana, true, "p1")], 3, false);
        bia.on_mls(sibling, &first).unwrap();
        let next_request = sent_since(&bia, &before);
        assert_eq!(next_request.len(), 1, "pediu a seguinte");

        fail_send(&mut bia, sibling, next_request[0]);

        assert!(!bia.history_sessions.contains_key(&sibling));
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 3);
        bia.announce_devices(sibling);
        assert!(bia.history_sessions.contains_key(&sibling), "retomou");
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 3);
    }

    /// P27a: o id do pedido sai da lista quando ele é entregue (não vaza).
    #[tokio::test]
    async fn a_delivered_history_request_leaves_the_in_flight_list() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ..
        } = household();
        let before = all_sends(&bia);
        asking(&mut bia, sibling);
        let request = sent_since(&bia, &before)[0];
        assert!(bia.history_requests.contains_key(&request));

        bia.handle(NodeEvent::MessageDelivered {
            peer: sibling,
            id: request,
        });

        assert!(bia.history_requests.is_empty());
    }

    /// P27a: ao desconectar, os ids de pedido em voo daquele peer saem da lista.
    #[tokio::test]
    async fn disconnecting_forgets_the_in_flight_history_requests() {
        let Household {
            mut bia,
            sibling: (sibling, _),
            ..
        } = household();
        asking(&mut bia, sibling);
        assert!(!bia.history_requests.is_empty());

        bia.handle(NodeEvent::PeerDisconnected(sibling));

        assert!(bia.history_requests.is_empty());
    }

    /// P27d: a checagem de `sender` do `HistoryChunk` vale por si, não só pela de sessão: com a sessão
    /// aberta, uma página assinada por OUTRA identidade é recusada e nada é gravado.
    #[tokio::test]
    async fn a_chunk_from_another_identity_is_refused_even_with_the_session_open() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, _),
            ..
        } = household();
        asking(&mut bia, sibling);
        let stranger = StandaloneIdentity::generate().id();

        let result = bia.on_history_chunk(
            sibling,
            &stranger,
            vec![history_item(&ana, true, "intrusa")],
            5,
            true,
        );

        assert!(matches!(result, Err(Error::UnauthorizedHistory)));
        assert!(history_texts(&bia, &ana).is_empty());
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 0);
        assert!(bia.history_sessions.contains_key(&sibling));
    }

    /// P10a (segurança): uma página que eu não pedi é recusada e nada é gravado.
    #[tokio::test]
    async fn a_chunk_i_did_not_ask_for_is_refused() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();

        let wire = chunk_wire(&mut raw, vec![history_item(&ana, true, "intrusa")], 1, true);

        assert!(matches!(
            bia.on_mls(sibling, &wire),
            Err(Error::UnauthorizedHistory)
        ));
        assert!(history_texts(&bia, &ana).is_empty());
    }

    /// P10a (segurança): uma página de um CONTATO é recusada mesmo com um pedido em voo para o irmão.
    #[tokio::test]
    async fn a_chunk_from_a_contact_is_refused() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, _),
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        asking(&mut bia, sibling);

        let wire = chunk_wire(
            &mut ana_raw,
            vec![history_item(&ana, true, "forjada")],
            1,
            true,
        );

        assert!(matches!(
            bia.on_mls(ana_peer, &wire),
            Err(Error::UnauthorizedHistory)
        ));
        assert!(history_texts(&bia, &ana).is_empty());
    }

    /// P10a (segurança): um CONTATO pedindo histórico é recusado e nada é enviado.
    #[tokio::test]
    async fn a_history_request_from_a_contact_is_refused_and_nothing_is_sent() {
        let Household {
            mut bia,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.outbox
            .record_history(
                &StandaloneIdentity::generate().id(),
                true,
                &Message::new("segredo".into(), None),
            )
            .unwrap();
        let before = bia.pending.len();

        let wire = ana_raw
            .encrypt(&Payload::HistoryRequest { cursor: 0 }.encode())
            .unwrap();

        assert!(matches!(
            bia.on_mls(ana_peer, &wire),
            Err(Error::UnauthorizedHistory)
        ));
        assert_eq!(bia.pending.len(), before, "nada enviado");
    }

    /// P10a: o pedido de um irmão é respondido (uma página enviada).
    #[tokio::test]
    async fn a_history_request_from_a_sibling_is_answered() {
        let Household {
            mut bia,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.outbox
            .record_history(
                &StandaloneIdentity::generate().id(),
                true,
                &Message::new("a enviar".into(), None),
            )
            .unwrap();
        let before = bia.pending.len();

        let wire = raw
            .encrypt(&Payload::HistoryRequest { cursor: 0 }.encode())
            .unwrap();
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(bia.pending.len(), before + 1);
    }

    /// P10a: o que o respondente monta: todas as conversas, na ordem, e o cursor devolvido avança.
    #[tokio::test]
    async fn the_page_i_serve_has_every_conversation_in_order_and_resumes_after_next() {
        let Household { bia, .. } = household();
        let (ana, cleo) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        for (contact, outgoing, text) in [
            (&ana, true, "um"),
            (&cleo, false, "dois"),
            (&ana, true, "tres"),
        ] {
            bia.outbox
                .record_history(contact, outgoing, &Message::new(text.into(), None))
                .unwrap();
        }

        let Payload::HistoryChunk { items, next, done } = bia.serve_history(0).unwrap() else {
            panic!("esperava uma página");
        };

        let texts: Vec<&str> = items.iter().map(|i| i.message.text.as_str()).collect();
        assert_eq!(texts, ["um", "dois", "tres"]);
        assert!(done);
        assert_eq!(next, bia.outbox.max_history_seq().unwrap());
        assert_eq!(items[1].contact, cleo);
        assert!(!items[1].outgoing);
    }

    /// P10a (anti-laço): uma página que não é a final e não traz nenhum item encerra a sessão (senão um
    /// irmão comprometido giraria o laço de pedidos sem fim, sem gastar o teto de linhas).
    #[tokio::test]
    async fn a_non_final_chunk_without_items_stops_the_session() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        asking(&mut bia, sibling);

        let empty = chunk_wire(&mut raw, vec![], 5, false);

        assert!(matches!(
            bia.on_mls(sibling, &empty),
            Err(Error::HistoryLimit(_))
        ));
        let later = chunk_wire(&mut raw, vec![history_item(&ana, true, "depois")], 9, true);
        assert!(
            matches!(bia.on_mls(sibling, &later), Err(Error::UnauthorizedHistory)),
            "a sessão acabou"
        );
        assert!(history_texts(&bia, &ana).is_empty());
    }

    /// P10a: se o irmão recriou o banco, ele serve do começo e o `next` volta a ser menor que o cursor
    /// que eu tinha salvo; isso é aceito e o cursor passa a ser o novo.
    #[tokio::test]
    async fn a_chunk_below_the_saved_cursor_is_accepted_when_the_sibling_restarted() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.outbox.set_history_cursor(&sibling, 42).unwrap();
        asking(&mut bia, sibling);

        let wire = chunk_wire(&mut raw, vec![history_item(&ana, true, "do zero")], 3, true);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(history_texts(&bia, &ana), [(true, "do zero".to_string())]);
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 3);
    }

    /// P10a: com o cursor salvo em 42, uma página que avança (43) é aceita.
    #[tokio::test]
    async fn a_chunk_that_advances_from_the_saved_cursor_is_accepted() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.outbox.set_history_cursor(&sibling, 42).unwrap();
        asking(&mut bia, sibling);

        let wire = chunk_wire(&mut raw, vec![history_item(&ana, true, "novo")], 43, true);
        bia.on_mls(sibling, &wire).unwrap();

        assert_eq!(history_texts(&bia, &ana), [(true, "novo".to_string())]);
        assert_eq!(bia.outbox.history_cursor(&sibling).unwrap(), 43);
    }

    /// P10a (teto): passar do teto de linhas por sessão para a sincronização.
    #[tokio::test]
    async fn the_session_stops_when_it_passes_the_per_session_cap() {
        let Household {
            mut bia,
            ana,
            sibling: (sibling, mut raw),
            ..
        } = household();
        bia.history_cap = 3;
        asking(&mut bia, sibling);

        let two = chunk_wire(
            &mut raw,
            vec![history_item(&ana, true, "a"), history_item(&ana, true, "b")],
            2,
            false,
        );
        bia.on_mls(sibling, &two).unwrap();
        let over = chunk_wire(
            &mut raw,
            vec![history_item(&ana, true, "c"), history_item(&ana, true, "d")],
            4,
            false,
        );

        assert!(matches!(
            bia.on_mls(sibling, &over),
            Err(Error::HistoryLimit(_))
        ));
        assert_eq!(history_texts(&bia, &ana).len(), 2, "o excedente não entra");
    }

    // ---- P30 4c: prova de frescor recebida pelo canal MLS (ADR 0048) ----

    const PROOF_AT: u64 = 1_700_000_000;

    fn authority_for(owner: &StandaloneIdentity) -> AuthorityIdentity {
        let key = AuthorityKey::generate();
        let cert = owner.certify_authority(&key.public_key(), 1).unwrap();
        AuthorityIdentity::new(key, cert).unwrap()
    }

    /// Um tombstone da autoridade para um device novo.
    fn authority_revocation(authority: &AuthorityIdentity) -> DeviceRevocation {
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

    /// Dois tombstones do **mesmo** device (mesma tripla de chaves) a partir de certificados diferentes: o
    /// store os trata como um só.
    fn two_revocations_of_one_device(
        authority: &AuthorityIdentity,
    ) -> (DeviceRevocation, DeviceRevocation) {
        let device = DeviceKey::generate();
        let signing = DeviceKey::generate().public_key();
        let revoke = |created_at: u64| {
            let certificate = authority
                .authorize_device(
                    &signing,
                    &device.public_key(),
                    &device.nostr_public_key(),
                    created_at,
                )
                .unwrap();
            authority
                .revoke_device(&certificate, created_at + 1)
                .unwrap()
        };
        (revoke(1), revoke(5))
    }

    fn freshness_wire(raw: &mut Conversation, proof: &Freshness) -> Vec<u8> {
        raw.encrypt(&Payload::Freshness(Box::new(proof.clone())).encode())
            .unwrap()
    }

    /// Prova de `authority` emitida agora, com 1 h de validade e o resumo de `revocations`.
    fn fresh_proof(
        authority: &AuthorityIdentity,
        offset: u64,
        revocations: &[DeviceRevocation],
    ) -> Freshness {
        authority
            .issue_freshness(now_secs() + offset, 3600, revocations)
            .unwrap()
    }

    /// `FreshnessReport::of`: o resumo bate quando os tombstones daqui são os da prova.
    #[test]
    fn the_report_matches_when_the_local_tombstones_are_the_proofs() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let one = authority_revocation(&authority);
        let proof = authority
            .issue_freshness(PROOF_AT, 3600, std::slice::from_ref(&one))
            .unwrap();

        let report = FreshnessReport::of(&proof, &[one], PROOF_AT);

        assert_eq!(
            report,
            FreshnessReport {
                issued_at: PROOF_AT,
                not_after: PROOF_AT + 3600,
                expired: false,
                proof_count: 1,
                local_count: 1,
                matches: true,
            }
        );
    }

    #[test]
    fn the_report_diverges_when_a_tombstone_is_missing_here() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let one = authority_revocation(&authority);
        let proof = authority.issue_freshness(PROOF_AT, 3600, &[one]).unwrap();

        let report = FreshnessReport::of(&proof, &[], PROOF_AT);

        assert!(!report.matches);
        assert_eq!((report.proof_count, report.local_count), (1, 0));
    }

    /// Mesma contagem, tombstone diferente: só o `digest` separa. Uma comparação só por `count` passaria.
    #[test]
    fn the_report_diverges_when_the_count_is_equal_but_the_tombstone_differs() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let (mine, other) = (
            authority_revocation(&authority),
            authority_revocation(&authority),
        );
        let proof = authority.issue_freshness(PROOF_AT, 3600, &[mine]).unwrap();

        let report = FreshnessReport::of(&proof, &[other], PROOF_AT);

        assert_eq!((report.proof_count, report.local_count), (1, 1));
        assert!(!report.matches);
    }

    /// Um tombstone reemitido (mesma tripla, outro `cert_hash`) é o mesmo revogado: continua batendo, e as
    /// duas cópias locais contam uma vez.
    #[test]
    fn a_reissued_tombstone_of_the_same_device_still_matches_and_counts_once() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let (first, again) = two_revocations_of_one_device(&authority);
        assert_ne!(
            first.to_bytes(),
            again.to_bytes(),
            "o cenário precisa de dois tombstones"
        );
        let proof = authority
            .issue_freshness(PROOF_AT, 3600, std::slice::from_ref(&first))
            .unwrap();

        let report = FreshnessReport::of(&proof, &[again.clone(), first], PROOF_AT);

        assert!(report.matches);
        assert_eq!((report.proof_count, report.local_count), (1, 1));
    }

    /// `now >= not_after` é vencida: um segundo antes ainda vale.
    #[test]
    fn the_report_marks_the_proof_expired_exactly_at_not_after() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let proof = authority.issue_freshness(PROOF_AT, 3600, &[]).unwrap();

        assert!(!FreshnessReport::of(&proof, &[], PROOF_AT + 3599).expired);
        assert!(FreshnessReport::of(&proof, &[], PROOF_AT + 3600).expired);
    }

    /// P41 (g): `LocalBehind` é certo (falta ao menos um tombstone aqui) sempre que a prova tem o mesmo número
    /// ou mais tombstones e o resumo difere: o resumo deduplica por tripla, então com a mesma cardinalidade e
    /// conjuntos diferentes cada lado tem algo que o outro não tem. `LocalAhead` (a prova tem menos) é
    /// ambíguo: o local pode ser superconjunto, ou a prova ser velha E faltar algo aqui (prova {X}, local
    /// {A, B}). Cada caso monta a prova e os tombstones locais a partir de 4 tombstones verdadeiros
    /// (`t0..t3`); o `assert` acumula os casos errados. Há 2/3 nos dois sentidos e 2/2 e 1/1 com um tombstone
    /// diferente, que não coincidem com o 1/1 igual das outras fixtures.
    #[test]
    fn the_divergence_says_which_side_is_behind_by_the_counts() {
        let authority = authority_for(&StandaloneIdentity::generate());
        let t: Vec<DeviceRevocation> = (0..4).map(|_| authority_revocation(&authority)).collect();
        let pick = |indexes: &[usize]| -> Vec<DeviceRevocation> {
            indexes.iter().map(|&i| t[i].clone()).collect()
        };
        // (nome, tombstones na prova, tombstones daqui, esperado)
        let cases: [(&str, &[usize], &[usize], Divergence); 10] = [
            ("2/2 iguais", &[0, 1], &[0, 1], Divergence::InSync),
            (
                "3/2, local contido",
                &[0, 1, 2],
                &[0, 1],
                Divergence::LocalBehind,
            ),
            (
                "2/3, prova contida",
                &[0, 1],
                &[0, 1, 2],
                Divergence::LocalAhead,
            ),
            (
                "1/2 com local superconjunto",
                &[0],
                &[0, 1],
                Divergence::LocalAhead,
            ),
            (
                "2/2 com um diferente",
                &[0, 1],
                &[0, 3],
                Divergence::LocalBehind,
            ),
            ("1/1 com um diferente", &[0], &[1], Divergence::LocalBehind),
            ("1/0", &[0], &[], Divergence::LocalBehind),
            ("0/1", &[], &[0], Divergence::LocalAhead),
            ("2/1 disjuntos", &[0, 1], &[2], Divergence::LocalBehind),
            ("1/2 disjuntos", &[2], &[0, 1], Divergence::LocalAhead),
        ];

        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(name, in_proof, local, want)| {
                let proof = authority
                    .issue_freshness(PROOF_AT, 3600, &pick(in_proof))
                    .unwrap();
                let report = FreshnessReport::of(&proof, &pick(local), PROOF_AT);
                let counts = (report.proof_count, report.local_count);
                let got = report.divergence();
                // A propriedade que o enum afirma, conferida nos dados do caso: `LocalBehind` só quando a
                // prova tem algo que o local não tem; `LocalAhead` só quando ela conta menos que o local.
                let property_holds = match want {
                    Divergence::InSync => true,
                    Divergence::LocalBehind => !in_proof.iter().all(|i| local.contains(i)),
                    Divergence::LocalAhead => report.proof_count < report.local_count,
                };
                (got != *want
                    || counts != (in_proof.len() as u32, local.len() as u32)
                    || !property_holds)
                    .then(|| {
                        format!(
                            "{name}: {got:?} (queria {want:?}), contagens {counts:?}, \
                             propriedade {property_holds}"
                        )
                    })
            })
            .collect();

        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A prova de uma identidade aceita, vinda de um contato, é gravada e o relatório a devolve.
    #[tokio::test]
    async fn a_proof_of_a_trusted_identity_is_stored_and_reported() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let authority = authority_for(&ana_key);
        let proof = fresh_proof(&authority, 0, &[]);

        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();

        let report = bia.freshness_of(&ana_key.id()).unwrap().unwrap();
        assert_eq!(report.issued_at, proof.issued_at);
        assert!(report.matches && !report.expired);
        assert!(events(&mut bia).is_empty());
    }

    /// A prova de um irmão (a minha identidade) é gravada sem `trust`.
    #[tokio::test]
    async fn a_proof_of_my_own_identity_is_stored() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling_peer, mut sibling_raw),
            ..
        } = household();
        let proof = fresh_proof(&authority_for(&bia_key), 0, &[]);

        bia.on_mls(sibling_peer, &freshness_wire(&mut sibling_raw, &proof))
            .unwrap();

        assert!(bia.freshness_of(&bia_key.id()).unwrap().is_some());
    }

    /// Ter conversa não basta (como no tombstone): a Ana tem conversa, mas a Bia não a aceitou. P41 (h): a
    /// recusa é **silenciosa** (`Ok`, sem `Dropped` nem evento): quem eu não aceito não vira ruído na tela. A
    /// prova NÃO é gravada (lido no store, não por `freshness_of`, que já devolve `None` para quem não é
    /// confiável: a leitura pelo relatório não distinguiria "não gravou" de "não reporta").
    #[tokio::test]
    async fn a_proof_of_an_identity_i_only_have_a_conversation_with_is_refused_silently() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let proof = fresh_proof(&authority_for(&ana_key), 0, &[]);
        let _ = events(&mut bia);

        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();

        assert!(bia.device.freshness(&ana_key.id()).unwrap().is_none());
        assert!(freshness_notices(&events(&mut bia)).is_empty());
    }

    // ---- P30 4f: recusar ao vencer (ADR 0048) ----

    /// Grava em `bia` uma prova de `owner` emitida em `PROOF_AT` com 1 h de validade, aceita pelo relógio de
    /// então e **já vencida** pelo de hoje. Devolve a autoridade, para a prova nova ser da mesma (o store guarda
    /// pelo rank da autoridade).
    fn store_expired_proof(bia: &mut Chat, owner: &StandaloneIdentity) -> AuthorityIdentity {
        let authority = authority_for(owner);
        let proof = authority.issue_freshness(PROOF_AT, 3600, &[]).unwrap();
        let _stored = bia.device.store_freshness(&proof, PROOF_AT).unwrap();
        authority
    }

    fn blocked_notices(events: &[ChatEvent]) -> Vec<(PeerId, IdentityId)> {
        events
            .iter()
            .filter_map(|e| match e {
                ChatEvent::MessageBlockedByFreshness { peer, identity } => {
                    Some((*peer, identity.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// P30 4f: com a prova guardada da Ana vencida, a mensagem dela é **descartada** (não vira `Received`, nem
    /// histórico) e a pessoa é avisada **uma vez** por conexão; a conversa continua de pé. Controle: antes de a
    /// prova vencer, a mesma conversa entrega.
    #[tokio::test]
    async fn a_message_from_an_identity_with_an_expired_proof_is_discarded_and_says_so_once() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "antes")).unwrap();
        assert_eq!(received_texts(&events(&mut bia)), ["antes"]);
        store_expired_proof(&mut bia, &ana_key);

        bia.on_mls(ana_peer, &wire(&mut ana_raw, "depois")).unwrap();
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "de novo"))
            .unwrap();

        let seen = events(&mut bia);
        assert!(received_texts(&seen).is_empty(), "{seen:?}");
        assert_eq!(blocked_notices(&seen), vec![(ana_peer, ana.clone())]);
        assert_eq!(
            bia.history(&ana, None, 10).unwrap().len(),
            1,
            "só a de antes entrou no histórico"
        );
        assert!(bia.is_ready(&ana_peer), "a conversa continua de pé");
    }

    /// P30 4f: a prova **nova** da mesma identidade chega pelo mesmo canal cifrado e é gravada mesmo com a
    /// identidade barrada (a barra é depois do `decrypt`, e só sobre a mensagem); depois dela a conversa volta.
    #[tokio::test]
    async fn a_new_proof_of_the_same_identity_lifts_the_block() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        let authority = store_expired_proof(&mut bia, &ana_key);
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "preso")).unwrap();
        assert_eq!(
            blocked_notices(&events(&mut bia)).len(),
            1,
            "controle: barrou"
        );

        let fresh = fresh_proof(&authority, 0, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &fresh))
            .unwrap();
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "livre")).unwrap();

        assert!(!bia.freshness_of(&ana).unwrap().unwrap().expired);
        let seen = events(&mut bia);
        assert_eq!(received_texts(&seen), ["livre"], "{seen:?}");
        assert!(blocked_notices(&seen).is_empty());
    }

    /// P30 4f: o que não é mensagem continua sendo processado para a identidade barrada: o tombstone dela é
    /// gravado (a barra não pode esconder uma revogação).
    #[tokio::test]
    async fn an_expired_proof_does_not_stop_the_tombstones_of_that_identity() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        let authority = store_expired_proof(&mut bia, &ana_key);
        let revocation = authority_revocation(&authority);

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap();

        let report = bia.freshness_of(&ana).unwrap().unwrap();
        assert!(report.expired, "controle: a prova segue vencida");
        assert_eq!(report.local_count, 1, "o tombstone foi gravado");
    }

    /// P30 4f: o envio a uma identidade com a prova guardada vencida é recusado (`send_to` e `send`), sem
    /// gravar histórico nem enfileirar. Controle: antes de vencer, o mesmo envio sai para a fila.
    #[tokio::test]
    async fn sending_to_an_identity_with_an_expired_proof_is_refused_and_queues_nothing() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, _),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        bia.send_to(&ana, "antes", None).unwrap();
        assert_eq!(bia.queued(&ana_peer), 1);
        store_expired_proof(&mut bia, &ana_key);
        let _ = events(&mut bia);

        let by_identity = bia.send_to(&ana, "depois", None).unwrap_err();
        let by_peer = bia.send(ana_peer, "depois", None).unwrap_err();

        for err in [&by_identity, &by_peer] {
            assert!(
                matches!(err, Error::FreshnessExpired(who) if *who == ana.to_base58()),
                "{err:?}"
            );
        }
        assert!(by_identity.to_string().contains("venceu"), "{by_identity}");
        assert!(
            by_identity
                .to_string()
                .contains(&format!("`/forget-proof {}`", ana.to_base58())),
            "quem só envia vê só este erro, que cita a saída: {by_identity}"
        );
        assert!(
            by_identity
                .to_string()
                .contains(crate::error::FORGET_PROOF_COST),
            "e o custo, inteiro: {by_identity}"
        );
        assert_eq!(bia.queued(&ana_peer), 1, "nada novo na fila");
        assert_eq!(
            bia.history(&ana, None, 10).unwrap().len(),
            1,
            "nem no histórico"
        );
        assert!(events(&mut bia).is_empty());
    }

    /// P30 4f: a identidade **própria** nunca é barrada (os meus devices são família, não contato), mesmo com a
    /// prova dela vencida: o irmão entrega e eu envio a ele.
    #[tokio::test]
    async fn my_own_identity_is_never_blocked_even_with_an_expired_proof() {
        let Household {
            mut bia,
            bia_identity,
            bia_key,
            sibling: (sibling_peer, mut sibling_raw),
            ..
        } = household();
        store_expired_proof(&mut bia, &bia_key);
        assert!(
            bia.freshness_of(&bia_identity).unwrap().unwrap().expired,
            "controle: a prova própria está vencida"
        );
        let _ = events(&mut bia);

        bia.on_mls(sibling_peer, &wire(&mut sibling_raw, "do irmão"))
            .unwrap();

        let seen = events(&mut bia);
        assert_eq!(received_texts(&seen), ["do irmão"], "{seen:?}");
        assert!(blocked_notices(&seen).is_empty());
        bia.send_to(&bia_identity, "para mim", None).unwrap();
    }

    /// P30 4f: uma prova que ainda vale não barra nada (mensagem e envio seguem). A identidade sem prova
    /// nenhuma já é o controle dos outros testes (a mensagem "antes" e o envio "antes").
    #[tokio::test]
    async fn a_valid_proof_blocks_nothing() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        let valid = fresh_proof(&authority_for(&ana_key), 0, &[]);
        let _stored = bia.device.store_freshness(&valid, now_secs()).unwrap();
        let _ = events(&mut bia);

        bia.on_mls(ana_peer, &wire(&mut ana_raw, "vale")).unwrap();

        let seen = events(&mut bia);
        assert_eq!(received_texts(&seen), ["vale"], "{seen:?}");
        assert!(blocked_notices(&seen).is_empty());
        bia.send_to(&ana, "vale também", None).unwrap();
    }

    /// P30 4f: a lista de devices de uma identidade com a prova vencida é descartada (o contato não me faz discar
    /// o device novo) **em silêncio**: o kin a manda sozinho a cada conexão, e dizer "descartei uma mensagem"
    /// seria falso. A marca do aviso de mensagem não é gasta por ela. Cada volta usa uma casa nova (a lista só
    /// age uma vez por conexão).
    #[tokio::test]
    async fn a_device_list_from_an_expired_identity_is_dropped_silently_and_spends_no_notice() {
        let mut problems = Vec::new();
        for (expired, want_learned) in [(false, true), (true, false)] {
            let Household {
                mut bia,
                ana,
                ana_key,
                ana_device: (ana_peer, mut ana_raw),
                ..
            } = household();
            bia.trust(ana.clone()).unwrap();
            if expired {
                store_expired_proof(&mut bia, &ana_key);
            }
            let device = invite_for(&ana_key);
            let _ = events(&mut bia);

            bia.on_mls(
                ana_peer,
                &device_list_wire(&mut ana_raw, vec![device.clone()]),
            )
            .unwrap();

            let learned = bia.expected.get(&device.peer_id()) == Some(&ana);
            let notices = blocked_notices(&events(&mut bia)).len();
            if (learned, notices) != (want_learned, 0) {
                problems.push(format!(
                    "vencida={expired}: aprendeu {learned} (queria {want_learned}), avisos {notices} (queria 0)"
                ));
            }
            if expired {
                bia.on_mls(ana_peer, &wire(&mut ana_raw, "oi")).unwrap();
                let after = blocked_notices(&events(&mut bia)).len();
                if after != 1 {
                    problems.push(format!(
                        "a mensagem depois da lista avisou {after} vez(es), queria 1"
                    ));
                }
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P30 4f: o que esperou na fila de um device **desconectado** é depositado na caixa postal quando a prova
    /// nova é gravada, e não antes (`flush` bloqueado: nada é depositado enquanto a prova está vencida).
    #[tokio::test]
    async fn a_new_proof_deposits_what_waited_for_an_offline_device() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        bia.send_to(&ana, "preso", None).unwrap();
        let authority = store_expired_proof(&mut bia, &ana_key);
        let relay = MemoryRelay::default();
        assert!(
            bia.peer_blocked_by_freshness(&ana_peer) && !bia.connected.contains(&ana_peer),
            "premissa: Ana desconectada e bloqueada"
        );
        assert_eq!(bia.queued(&ana_peer), 1, "premissa: 1 mensagem na fila");
        bia.set_mailbox(MemoryMailbox::new(&relay, bia.peer_id()));

        bia.flush(ana_peer);
        // O `send_to` também enfileira o espelho para o meu irmão (identidade própria, nunca barrada): o
        // depósito dele é esperado e não conta. Só o que vai para a Ana prova a barra.
        let to_ana = |e: ChatEvent| match e {
            ChatEvent::Deposited { peer, .. } if peer == ana_peer => Some(()),
            _ => None,
        };
        let early = until(&mut bia, to_ana).await;

        assert_eq!(early, None, "vencida: veio o evento Deposited da Ana");
        let deposits_to_ana = |relay: &MemoryRelay| {
            relay
                .deposits()
                .iter()
                .filter(|deposit| deposit.to == ana_peer)
                .count()
        };
        assert_eq!(deposits_to_ana(&relay), 0, "vencida: nada vai para a Ana");
        let fresh = fresh_proof(&authority, 0, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &fresh))
            .unwrap();
        let late = until(&mut bia, to_ana).await;
        assert!(late.is_some(), "prova nova: deposita");
        assert_eq!(deposits_to_ana(&relay), 1);
    }

    /// P30 4f: a regra do vencimento, no relógio dado. Exatamente em `not_after` está vencida, um segundo antes
    /// não; relógio em 0 não barra (sem dado); quem não aceitei não é barrado.
    #[tokio::test]
    async fn the_block_starts_exactly_at_not_after_and_not_with_a_broken_clock() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        store_expired_proof(&mut bia, &ana_key);
        let not_after = PROOF_AT + 3600;

        let got = [
            (
                "um segundo antes",
                bia.identity_proof_expired(&ana, not_after - 1),
                false,
            ),
            (
                "em not_after",
                bia.identity_proof_expired(&ana, not_after),
                true,
            ),
            (
                "depois",
                bia.identity_proof_expired(&ana, not_after + 1),
                true,
            ),
            ("relógio em 0", bia.identity_proof_expired(&ana, 0), false),
        ];
        // `untrust` não apaga a prova nem a conversa: quem deixei de aceitar, com a prova vencida guardada, NÃO
        // é barrado (sem o `is_trusted` a mensagem dela seria descartada e o envio recusado).
        assert!(bia.identity_proof_expired(&ana, not_after), "controle");
        bia.untrust(&ana).unwrap();
        assert!(
            !bia.identity_proof_expired(&ana, not_after + 1),
            "quem deixei de aceitar não é barrado"
        );
        bia.trust(ana.clone()).unwrap();

        let wrong: Vec<String> = got
            .iter()
            .filter(|(_, got, want)| got != want)
            .map(|(name, got, want)| format!("{name}: veio {got}, queria {want}"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
        let stranger = StandaloneIdentity::generate().id();
        assert!(!bia.identity_proof_expired(&stranger, not_after + 1));
    }

    /// P30 4f: o que já estava na fila quando a prova venceu **fica** na outbox (não sai pela conexão) e sai
    /// quando a prova nova é gravada.
    #[tokio::test]
    async fn a_message_queued_before_the_proof_expired_waits_and_goes_after_a_new_proof() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        bia.send_to(&ana, "preso", None).unwrap();
        let authority = store_expired_proof(&mut bia, &ana_key);

        connect_peer(&mut bia, ana_peer);

        assert_eq!(in_flight(&bia), 0, "vencida: não sai");
        assert_eq!(bia.queued(&ana_peer), 1, "mas continua na fila");

        let fresh = fresh_proof(&authority, 0, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &fresh))
            .unwrap();

        assert_eq!(in_flight(&bia), 1, "prova nova: sai");
    }

    /// P30 4f: o aviso é um por conexão e por peer; a marca some ao desconectar.
    #[tokio::test]
    async fn the_blocked_notice_is_once_per_connection_and_clears_on_disconnect() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        store_expired_proof(&mut bia, &ana_key);
        let _ = events(&mut bia);

        let mut counts = Vec::new();
        for text in ["um", "dois", "três"] {
            bia.on_mls(ana_peer, &wire(&mut ana_raw, text)).unwrap();
            counts.push(blocked_notices(&events(&mut bia)).len());
        }

        assert_eq!(counts, [1, 0, 0]);
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        assert!(
            !bia.freshness_blocked_notified.contains(&ana_peer),
            "conexão nova, aviso novo"
        );
    }

    /// P30 4f: o aviso tem teto (`MAX_FRESHNESS_BLOCKED_NOTIFIED`): com o teto cheio de **outros** peers, a
    /// mensagem é barrada sem aviso (o teto limita a visibilidade, nunca a barra). Com 1 vaga, avisa.
    #[tokio::test]
    async fn the_blocked_notice_has_a_ceiling_and_the_block_does_not() {
        let mut problems = Vec::new();
        for (filled, want_notices) in [
            (MAX_FRESHNESS_BLOCKED_NOTIFIED - 1, 1),
            (MAX_FRESHNESS_BLOCKED_NOTIFIED, 0),
        ] {
            let Household {
                mut bia,
                ana,
                ana_key,
                ana_device: (ana_peer, mut ana_raw),
                ..
            } = household();
            bia.trust(ana.clone()).unwrap();
            store_expired_proof(&mut bia, &ana_key);
            for _ in 0..filled {
                bia.freshness_blocked_notified.insert(PeerId::random());
            }
            let _ = events(&mut bia);

            bia.on_mls(ana_peer, &wire(&mut ana_raw, "x")).unwrap();

            let seen = events(&mut bia);
            let (notices, received) = (blocked_notices(&seen).len(), received_texts(&seen).len());
            if (notices, received) != (want_notices, 0) {
                problems.push(format!(
                    "{filled} avisados: avisos {notices} (queria {want_notices}), recebidas {received} (queria 0)"
                ));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// Eventos de frescor (P41 a e s) numa lista de eventos.
    fn freshness_notices(events: &[ChatEvent]) -> Vec<&ChatEvent> {
        events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    ChatEvent::FreshnessNotKept { .. } | ChatEvent::FreshnessRowReplaced { .. }
                )
            })
            .collect()
    }

    /// P41 (a): uma prova de rank **estritamente menor** que a guardada é ignorada e **diz isso**: um
    /// `FreshnessNotKept` por conexão e por peer. Ela não substitui a guardada. A prova de `issued_at` maior que
    /// vem antes (`Written`) não avisa nada (o efeito "avisa" existe depois da menor). Ao desconectar o peer, a
    /// marca some (conexão nova, aviso novo).
    #[tokio::test]
    async fn a_lower_rank_proof_is_ignored_and_says_so_once_per_connection() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling_peer, mut sibling_raw),
            ..
        } = household();
        let authority = authority_for(&bia_key);
        let (high, low, lower_still) = (
            fresh_proof(&authority, 10, &[]),
            fresh_proof(&authority, 0, &[]),
            fresh_proof(&authority, 1, &[]),
        );
        let _ = events(&mut bia);

        let mut notices = Vec::new();
        for proof in [&high, &low, &lower_still] {
            bia.on_mls(sibling_peer, &freshness_wire(&mut sibling_raw, proof))
                .unwrap();
            notices.push(events(&mut bia));
        }

        let expected = ChatEvent::FreshnessNotKept {
            peer: sibling_peer,
            identity: bia_key.id(),
        };
        assert_eq!(
            [
                freshness_notices(&notices[0]),
                freshness_notices(&notices[1]),
                freshness_notices(&notices[2]),
            ],
            [vec![], vec![&expected], vec![]],
            "a melhor não avisa, a 1ª menor avisa, a 2ª menor (mesma conexão) não repete"
        );
        assert_eq!(
            bia.device
                .freshness(&bia_key.id())
                .unwrap()
                .map(|p| p.issued_at),
            Some(high.issued_at),
            "a melhor continua guardada"
        );
        bia.handle(NodeEvent::PeerDisconnected(sibling_peer));
        assert!(
            !bia.freshness_ignored_notified.contains(&sibling_peer),
            "conexão nova, aviso novo"
        );
    }

    /// P41 (a): a prova **igual** (a mesma de novo, que o primário reenvia a cada conexão, ou outra do mesmo
    /// rank) não avisa nada. O controle no fim: uma de rank menor depois delas avisa, então o "nada" não é
    /// um evento que nunca sai.
    #[tokio::test]
    async fn an_equal_rank_proof_says_nothing_but_a_lower_one_after_it_does() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling_peer, mut sibling_raw),
            ..
        } = household();
        let authority = authority_for(&bia_key);
        let at = now_secs() + 10;
        let high = authority.issue_freshness(at, 3600, &[]).unwrap();
        let same_rank = authority
            .issue_freshness(at, 3600, &[authority_revocation(&authority)])
            .unwrap();
        let low = fresh_proof(&authority, 0, &[]);
        let _ = events(&mut bia);

        let mut counts = Vec::new();
        for proof in [&high, &high, &same_rank, &low] {
            bia.on_mls(sibling_peer, &freshness_wire(&mut sibling_raw, proof))
                .unwrap();
            counts.push(freshness_notices(&events(&mut bia)).len());
        }

        assert_eq!(counts, [0, 0, 0, 1], "só a de rank menor avisa");
    }

    /// P41 (a): o aviso tem teto (`MAX_FRESHNESS_IGNORED_NOTIFIED`): com o teto cheio de **outros** peers, a
    /// prova menor é ignorada sem aviso (o teto limita a visibilidade, nunca a gravação). Com 1 vaga, avisa
    /// (controle: o efeito existe).
    #[tokio::test]
    async fn the_ignored_proof_notice_has_a_ceiling() {
        let mut problems = Vec::new();
        for (filled, want) in [
            (MAX_FRESHNESS_IGNORED_NOTIFIED - 1, 1),
            (MAX_FRESHNESS_IGNORED_NOTIFIED, 0),
        ] {
            let Household {
                mut bia,
                bia_key,
                sibling: (sibling_peer, mut sibling_raw),
                ..
            } = household();
            let authority = authority_for(&bia_key);
            let (high, low) = (
                fresh_proof(&authority, 10, &[]),
                fresh_proof(&authority, 0, &[]),
            );
            bia.on_mls(sibling_peer, &freshness_wire(&mut sibling_raw, &high))
                .unwrap();
            for _ in 0..filled {
                bia.freshness_ignored_notified.insert(PeerId::random());
            }
            let _ = events(&mut bia);

            bia.on_mls(sibling_peer, &freshness_wire(&mut sibling_raw, &low))
                .unwrap();

            let got = freshness_notices(&events(&mut bia)).len();
            if got != want {
                problems.push(format!("{filled} avisados: esperava {want}, veio {got}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P41 (a e s): o que cada resultado do store vira para a pessoa. Só `KeptBetter` (rank estritamente
    /// menor ignorado) e `WrittenOverUnreadable` (linha inválida ou ilegível substituída) avisam; `Written` e `KeptEqual`
    /// (o caso normal) não. A ordem põe `KeptBetter` por último: ele é o único com trava por conexão.
    /// (A linha inválida/ilegível não dá para fabricar daqui: o banco é do `kin_crypto`; por isso o mapeamento é testado
    /// direto, e o `on_freshness` só é provado ponta a ponta para `KeptBetter`.)
    #[tokio::test]
    async fn each_store_outcome_says_what_it_should_to_the_person() {
        use kin_crypto::StoreOutcome::{KeptBetter, KeptEqual, Written, WrittenOverUnreadable};
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling_peer, _),
            ..
        } = household();
        let identity = bia_key.id();
        let _ = events(&mut bia);
        let mut problems = Vec::new();

        for (name, outcome, want) in [
            ("Written", Written, None),
            ("KeptEqual", KeptEqual, None),
            (
                "WrittenOverUnreadable",
                WrittenOverUnreadable,
                Some(ChatEvent::FreshnessRowReplaced {
                    peer: sibling_peer,
                    identity: identity.clone(),
                }),
            ),
            (
                "KeptBetter",
                KeptBetter,
                Some(ChatEvent::FreshnessNotKept {
                    peer: sibling_peer,
                    identity: identity.clone(),
                }),
            ),
        ] {
            bia.note_freshness_outcome(sibling_peer, &identity, outcome);

            let got = events(&mut bia);
            let got = freshness_notices(&got);
            if got.as_slice() != want.iter().collect::<Vec<_>>().as_slice() {
                problems.push(format!("{name}: esperava {want:?}, veio {got:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// Assinatura adulterada e prova vencida chegam ao store e voltam como erro, sem gravar.
    #[tokio::test]
    async fn a_forged_or_expired_proof_is_refused_and_not_stored() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let authority = authority_for(&ana_key);
        let mut forged = fresh_proof(&authority, 0, &[]);
        forged.signature[0] ^= 1;
        let expired = authority
            .issue_freshness(now_secs() - 200, 100, &[])
            .unwrap();

        let forged_err = bia
            .on_mls(ana_peer, &freshness_wire(&mut ana_raw, &forged))
            .unwrap_err();
        let expired_err = bia
            .on_mls(ana_peer, &freshness_wire(&mut ana_raw, &expired))
            .unwrap_err();

        assert!(
            matches!(
                forged_err,
                Error::Crypto(CryptoError::Identity(kin_identity::Error::InvalidFreshness))
            ),
            "{forged_err:?}"
        );
        assert!(
            matches!(
                expired_err,
                Error::Crypto(CryptoError::Identity(kin_identity::Error::ExpiredFreshness))
            ),
            "{expired_err:?}"
        );
        assert!(bia.freshness_of(&ana_key.id()).unwrap().is_none());
    }

    /// Cota por peer: a 5ª prova da janela é descartada e não grava; outro peer tem a sua; com a janela
    /// vencida o mesmo peer volta a passar.
    #[tokio::test]
    async fn a_peer_over_the_freshness_limit_is_dropped_and_others_are_not() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        // Outro device da Ana (e não o irmão da Bia: P30 4f restringe a prova ao device da identidade dela).
        let (other_peer, mut other_raw) = add_device_of(&mut bia, &ana_key);
        bia.trust(ana_key.id()).unwrap();
        let authority = authority_for(&ana_key);
        for offset in 0..u64::from(FRESHNESS_PER_WINDOW) {
            let proof = fresh_proof(&authority, offset, &[]);
            bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
                .unwrap();
        }
        let extra = fresh_proof(&authority, 10, &[]);

        let err = bia
            .on_mls(ana_peer, &freshness_wire(&mut ana_raw, &extra))
            .unwrap_err();

        assert!(matches!(err, Error::FreshnessRateLimited), "{err:?}");
        let kept = bia.freshness_of(&ana_key.id()).unwrap().unwrap();
        assert_ne!(kept.issued_at, extra.issued_at, "a 5ª não grava");
        // Outro peer tem a sua própria cota.
        bia.on_mls(other_peer, &freshness_wire(&mut other_raw, &extra))
            .unwrap();
        assert_eq!(
            bia.freshness_of(&ana_key.id()).unwrap().unwrap().issued_at,
            extra.issued_at
        );
        // Janela vencida: o mesmo peer volta a passar.
        bia.revocation_window = Duration::ZERO;
        let later = fresh_proof(&authority, 11, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &later))
            .unwrap();
    }

    /// Uma prova genuína de `authority`, válida só por mais 2 minutos (emitida há quase 7 dias): a que um
    /// contato antigo da identidade ainda guarda e poderia entregar a quem não tem nenhuma.
    fn nearly_expired_proof(authority: &AuthorityIdentity) -> Freshness {
        let week = 7 * 24 * 3600;
        authority
            .issue_freshness(now_secs() - week + 120, week, &[])
            .unwrap()
    }

    // ---- P30 4f: `/forget-proof` (ADR 0048, P41 a) ----

    /// Depois de esquecer a prova vencida, a identidade volta a receber e a enviar, o que estava parado na fila
    /// sai, e o relatório da 4e deixa de existir (o aviso some). Controle: antes, tudo barrado.
    #[tokio::test]
    async fn forgetting_an_expired_proof_lifts_the_block_in_both_directions() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        bia.send_to(&ana, "preso", None).unwrap();
        store_expired_proof(&mut bia, &ana_key);
        connect_peer(&mut bia, ana_peer);
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "barrada"))
            .unwrap();
        let seen = events(&mut bia);
        assert_eq!(blocked_notices(&seen).len(), 1, "controle: recebe barrado");
        assert!(received_texts(&seen).is_empty(), "{seen:?}");
        assert!(
            matches!(
                bia.send_to(&ana, "x", None),
                Err(Error::FreshnessExpired(_))
            ),
            "controle: envia barrado"
        );
        assert_eq!(in_flight(&bia), 0, "controle: a fila não sai");

        bia.forget_freshness(&ana).unwrap();

        assert!(bia.freshness_of(&ana).unwrap().is_none(), "o aviso some");
        assert_eq!(in_flight(&bia), 1, "o que estava na fila sai");
        bia.send_to(&ana, "depois", None).unwrap();
        bia.on_mls(ana_peer, &wire(&mut ana_raw, "livre")).unwrap();
        let seen = events(&mut bia);
        assert_eq!(received_texts(&seen), ["livre"], "{seen:?}");
        assert!(blocked_notices(&seen).is_empty(), "{seen:?}");
    }

    /// P41 a: a prova guardada vencida tem rank MAIOR que a nova, que por isso é ignorada (`KeptBetter`) e nunca
    /// destrava. Depois de esquecer, a mesma prova de rank menor é gravada e a barra cai.
    #[tokio::test]
    async fn a_proof_that_loses_on_rank_is_stored_after_forgetting_the_expired_one() {
        let Household {
            mut bia,
            ana,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        let authority = authority_for(&ana_key);
        let now = now_secs();
        let old_high = authority.issue_freshness(now - 7_200, 3_600, &[]).unwrap();
        let _ = bia.device.store_freshness(&old_high, now - 7_190).unwrap();
        let low_valid = authority
            .issue_freshness(now - 10_800, 86_400, &[])
            .unwrap();
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &low_valid))
            .unwrap();
        let kept = bia.device.freshness(&ana_key.id()).unwrap().unwrap();
        assert_eq!(
            kept.issued_at, old_high.issued_at,
            "controle: a velha ficou"
        );
        assert!(bia.freshness_of(&ana).unwrap().unwrap().expired, "controle");

        bia.forget_freshness(&ana).unwrap();
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &low_valid))
            .unwrap();

        let stored = bia.device.freshness(&ana_key.id()).unwrap().unwrap();
        assert_eq!(stored.issued_at, low_valid.issued_at);
        assert!(!bia.freshness_of(&ana).unwrap().unwrap().expired);
    }

    /// A identidade própria é recusada e a prova dela fica onde estava; os irmãos são família, não contatos.
    #[tokio::test]
    async fn forgetting_my_own_identity_is_refused_and_keeps_its_proof() {
        let Household {
            mut bia, bia_key, ..
        } = household();
        store_expired_proof(&mut bia, &bia_key);

        let result = bia.forget_freshness(&bia_key.id());

        assert!(matches!(result, Err(Error::OwnIdentity)), "{result:?}");
        assert!(bia.device.freshness(&bia_key.id()).unwrap().is_some());
    }

    /// Esquecer apaga só a linha da identidade pedida (a prova de outra fica) e não toca os tombstones dela;
    /// esquecer de novo (agora sem prova) é `Ok` e nada muda.
    #[tokio::test]
    async fn forgetting_twice_is_ok_and_the_second_has_nothing_to_remove() {
        let Household {
            mut bia,
            ana,
            ana_key,
            bia_key,
            ..
        } = household();
        bia.trust(ana.clone()).unwrap();
        let authority = store_expired_proof(&mut bia, &ana_key);
        store_expired_proof(&mut bia, &bia_key);
        let tombstone = authority_revocation(&authority);
        bia.device.store_revocation(&tombstone).unwrap();
        assert!(bia.device.freshness(&ana).unwrap().is_some(), "controle");
        let tombstones = |bia: &Chat| {
            bia.device
                .revocations(Some(std::slice::from_ref(&ana)), usize::MAX)
                .unwrap()
        };
        assert_eq!(tombstones(&bia).len(), 1, "controle: há um tombstone");

        bia.forget_freshness(&ana).unwrap();
        assert!(bia.device.freshness(&ana).unwrap().is_none());
        bia.forget_freshness(&ana).unwrap();

        assert!(bia.device.freshness(&ana).unwrap().is_none());
        assert_eq!(tombstones(&bia).len(), 1, "os tombstones ficam");
        assert!(
            bia.device.freshness(&bia_key.id()).unwrap().is_some(),
            "a prova de outra identidade fica"
        );
    }

    /// P30 4f, remetente da prova. Controle: a prova da Ana entregue por um device da Ana grava.
    #[tokio::test]
    async fn a_proof_delivered_by_a_device_of_its_own_identity_is_stored() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let proof = nearly_expired_proof(&authority_for(&ana_key));

        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();

        let kept = bia.freshness_of(&ana_key.id()).unwrap().unwrap();
        assert_eq!(kept.issued_at, proof.issued_at, "o efeito existe");
    }

    /// P30 4f: a prova da Ana entregue por um device de OUTRA identidade (um contato, ou quem só conectou)
    /// é recusada com o erro e o texto próprios, nada é gravado e a Ana segue "ausente": **não** fica barrada
    /// quando a prova plantada vence (o efeito que a restrição fecha). Cada volta usa uma casa nova.
    #[tokio::test]
    async fn a_proof_delivered_by_a_device_of_another_identity_is_refused_and_plants_nothing() {
        let mut problems = Vec::new();
        for deliverer in ["contato de outra identidade", "irmão da Bia"] {
            let Household {
                mut bia,
                ana_key,
                sibling: (sibling_peer, mut sibling_raw),
                ..
            } = household();
            bia.trust(ana_key.id()).unwrap();
            // A Carol é contato ACEITO da Bia: confiar numa identidade não vale como ser device da prova.
            let carol_key = StandaloneIdentity::generate();
            bia.trust(carol_key.id()).unwrap();
            let (carol_peer, mut carol_raw) = add_device_of(&mut bia, &carol_key);
            let proof = nearly_expired_proof(&authority_for(&ana_key));
            let (peer, wire) = match deliverer {
                "irmão da Bia" => (sibling_peer, freshness_wire(&mut sibling_raw, &proof)),
                _ => (carol_peer, freshness_wire(&mut carol_raw, &proof)),
            };

            let err = bia.on_mls(peer, &wire).err();

            let expected =
                "prova de frescor recusada: o remetente não é um device da identidade da prova";
            if err.as_ref().map(ToString::to_string).as_deref() != Some(expected) {
                problems.push(format!("{deliverer}: erro {err:?}"));
            }
            if bia.freshness_of(&ana_key.id()).unwrap().is_some() {
                problems.push(format!("{deliverer}: a prova plantada foi gravada"));
            }
            let after_expiry = proof.not_after + 1;
            if bia.identity_proof_expired(&ana_key.id(), after_expiry) {
                problems.push(format!("{deliverer}: a Ana ficou barrada"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P30 4f + P41 (h): a prova de uma identidade que a Bia NÃO aceita, entregue por um device de outra
    /// identidade que ela também não aceita, é ignorada em silêncio (`Ok`): a checagem de `is_trusted` vem
    /// ANTES da do remetente, então ninguém gera `Dropped` por uma identidade que a Bia não aceita: nem um
    /// estranho, nem um contato aceito, nem o irmão dela. Nada é gravado. Teste de caracterização (a ordem já
    /// era essa): a prova é a mutação de ordem e a que troca `is_trusted(proof.identity())` por
    /// `is_trusted(sender)`.
    #[tokio::test]
    async fn a_proof_of_an_identity_i_do_not_accept_is_ignored_even_from_the_wrong_sender() {
        let mut problems = Vec::new();
        for deliverer in ["estranho", "contato aceito", "irmão da Bia"] {
            let Household {
                mut bia,
                sibling: (sibling_peer, mut sibling_raw),
                ..
            } = household();
            let dan_key = StandaloneIdentity::generate();
            let carol_key = StandaloneIdentity::generate();
            if deliverer == "contato aceito" {
                bia.trust(carol_key.id()).unwrap();
            }
            let (carol_peer, mut carol_raw) = add_device_of(&mut bia, &carol_key);
            let proof = nearly_expired_proof(&authority_for(&dan_key));
            let (peer, wire) = if deliverer == "irmão da Bia" {
                (sibling_peer, freshness_wire(&mut sibling_raw, &proof))
            } else {
                (carol_peer, freshness_wire(&mut carol_raw, &proof))
            };

            let result = bia.on_mls(peer, &wire);

            if result.is_err() {
                problems.push(format!("{deliverer}: {result:?}"));
            }
            if bia.freshness_of(&dan_key.id()).unwrap().is_some() {
                problems.push(format!("{deliverer}: gravou"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P30 4f: a recusa por remetente errado gasta a cota do peer (a tentativa custa o mesmo que a de
    /// identidade não aceita): na 5ª, o erro é o da cota, não o do remetente.
    #[tokio::test]
    async fn a_refused_sender_still_spends_the_freshness_quota() {
        let Household {
            mut bia, ana_key, ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let carol_key = StandaloneIdentity::generate();
        let (carol_peer, mut carol_raw) = add_device_of(&mut bia, &carol_key);
        let proof = nearly_expired_proof(&authority_for(&ana_key));
        let mut errors = Vec::new();

        for _ in 0..=FRESHNESS_PER_WINDOW {
            let err = bia
                .on_mls(carol_peer, &freshness_wire(&mut carol_raw, &proof))
                .err();
            errors.push(format!("{err:?}"));
        }

        let quota = usize::try_from(FRESHNESS_PER_WINDOW).unwrap();
        let wrong: Vec<String> = errors
            .iter()
            .enumerate()
            .filter(|(i, got)| {
                let want = if *i < quota {
                    "Some(FreshnessNotFromIdentity)"
                } else {
                    "Some(FreshnessRateLimited)"
                };
                got.as_str() != want
            })
            .map(|(i, got)| format!("tentativa {}: {got}", i + 1))
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A cota conta a tentativa **antes** da admissão: provas de identidade desconhecida também a gastam
    /// (a verificação custa CPU), como no tombstone.
    #[tokio::test]
    async fn refused_proofs_also_spend_the_freshness_quota() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let proof = fresh_proof(&authority_for(&ana_key), 0, &[]);
        for _ in 0..FRESHNESS_PER_WINDOW {
            // P41 (h): a recusa de quem não aceito é silenciosa (`Ok`), mas a tentativa conta na cota.
            bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
                .unwrap();
        }

        let err = bia
            .on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap_err();

        assert!(matches!(err, Error::FreshnessRateLimited), "{err:?}");
    }

    /// `freshness_of` compara com os tombstones **da identidade da prova**: o de outra identidade que a
    /// Bia também aceitou não entra na conta.
    #[tokio::test]
    async fn the_report_counts_only_the_tombstones_of_the_proofs_identity() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let carol = StandaloneIdentity::generate();
        bia.trust(carol.id()).unwrap();
        let ana_authority = authority_for(&ana_key);
        let ana_revocation = authority_revocation(&ana_authority);
        let carol_revocation = authority_revocation(&authority_for(&carol));
        bia.device.store_revocation(&ana_revocation).unwrap();
        bia.device.store_revocation(&carol_revocation).unwrap();
        let proof = fresh_proof(&ana_authority, 0, &[ana_revocation]);

        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();

        let report = bia.freshness_of(&ana_key.id()).unwrap().unwrap();
        assert_eq!((report.proof_count, report.local_count), (1, 1));
        assert!(report.matches);
    }

    /// Relógio que falhou (`now == 0`): o relatório recusa em vez de dizer "não vencida" (auditoria da 4c,
    /// I2), como o store. Com o relógio certo o mesmo estado responde. A recusa vem antes de ler o store: a
    /// identidade sem prova também recebe o erro. Vem também antes do filtro de confiança: a `Some(..)` da
    /// Ana confiável vira erro com o relógio 0, e a estranha (não confiável) recebe o erro, não `None`.
    #[tokio::test]
    async fn a_broken_clock_makes_the_report_refuse_instead_of_saying_not_expired() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let proof = fresh_proof(&authority_for(&ana_key), 0, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();

        let broken = bia.freshness_at(&ana_key.id(), 0);
        let without_proof = bia.freshness_at(&StandaloneIdentity::generate().id(), 0);

        assert!(broken.is_err(), "{broken:?}");
        assert!(without_proof.is_err(), "{without_proof:?}");
        assert!(
            bia.freshness_at(&ana_key.id(), now_secs())
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_missing_proof_reports_none() {
        let Household { bia, ana_key, .. } = household();

        assert!(bia.freshness_of(&ana_key.id()).unwrap().is_none());
    }

    /// P41 (d): quem deixou de ser confiável não é reportado, mas a prova continua guardada (`untrust` não
    /// a apaga): confiar de novo a devolve, com o resumo dos tombstones que a Bia ainda tem. Começa pelo
    /// estado confiável, para o efeito existir.
    #[tokio::test]
    async fn an_untrusted_identitys_proof_is_not_reported_and_trusting_again_brings_it_back() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let authority = authority_for(&ana_key);
        let revocations = [
            authority_revocation(&authority),
            authority_revocation(&authority),
        ];
        for revocation in &revocations {
            bia.device.store_revocation(revocation).unwrap();
        }
        let proof = fresh_proof(&authority, 17, &revocations);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();
        let trusted = bia.freshness_of(&ana_key.id()).unwrap().unwrap();
        assert_eq!(trusted.issued_at, proof.issued_at, "o efeito existe");

        bia.untrust(&ana_key.id()).unwrap();

        assert_eq!(bia.freshness_of(&ana_key.id()).unwrap(), None);
        bia.trust(ana_key.id()).unwrap();
        assert_eq!(
            bia.freshness_of(&ana_key.id()).unwrap(),
            Some(trusted),
            "a prova e os tombstones continuaram guardados"
        );
    }

    /// P41 (d): o relógio quebrado continua erro antes de qualquer coisa, também para quem deixou de ser
    /// confiável e tem prova guardada (a checagem de confiança não vem antes do relógio).
    #[tokio::test]
    async fn a_broken_clock_is_an_error_even_for_an_untrusted_identity_with_a_stored_proof() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let proof = fresh_proof(&authority_for(&ana_key), 0, &[]);
        bia.on_mls(ana_peer, &freshness_wire(&mut ana_raw, &proof))
            .unwrap();
        bia.untrust(&ana_key.id()).unwrap();

        let broken = bia.freshness_at(&ana_key.id(), 0);
        let working = bia.freshness_at(&ana_key.id(), now_secs());

        assert!(broken.is_err(), "{broken:?}");
        assert_eq!(working.unwrap(), None);
    }

    /// P41 (d): `untrust` não apaga o tombstone: o certificado revogado continua revogado (a assimetria que o
    /// doc de `freshness_of` descreve). Começa por confiar e gravar, para o efeito existir.
    #[tokio::test]
    async fn a_tombstone_stays_recorded_after_untrust() {
        let Household { mut bia, .. } = household();
        let carol = StandaloneIdentity::generate();
        bia.trust(carol.id()).unwrap();
        let (revocation, certificate) = revocation_by(&carol);
        bia.device.store_revocation(&revocation).unwrap();
        assert!(bia.is_revoked(&certificate).unwrap(), "o efeito existe");

        bia.untrust(&carol.id()).unwrap();

        assert!(!bia.is_trusted(&carol.id()), "o `untrust` de fato rodou");
        assert!(bia.is_revoked(&certificate).unwrap());
    }

    // ---- P30 3c-i: tombstone de device recebido pelo canal MLS ----

    /// Um tombstone (da mestra, device v3) de um device novo de `owner`, e o certificado revogado.
    fn revocation_by(owner: &StandaloneIdentity) -> (DeviceRevocation, DeviceCertificate) {
        let device = DeviceKey::generate();
        let certificate = owner
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        (owner.revoke_device(&certificate, 2).unwrap(), certificate)
    }

    fn revocation_wire(raw: &mut Conversation, revocation: &DeviceRevocation) -> Vec<u8> {
        raw.encrypt(&Payload::Revocation(Box::new(revocation.clone())).encode())
            .unwrap()
    }

    /// A identidade da própria Bia: o tombstone de um device dela (vindo de um irmão) é gravado.
    #[tokio::test]
    async fn a_revocation_of_my_own_identity_is_stored() {
        let Household {
            mut bia,
            bia_key,
            sibling: (sibling_peer, mut sibling_raw),
            ..
        } = household();
        let (revocation, certificate) = revocation_by(&bia_key);

        bia.on_mls(
            sibling_peer,
            &revocation_wire(&mut sibling_raw, &revocation),
        )
        .unwrap();

        assert!(bia.device.is_revoked(&certificate).unwrap());
        assert!(events(&mut bia).is_empty());
    }

    /// Auditoria 3c-i, C1: ter conversa não basta. Qualquer estranho que conecte ganha uma conversa MLS (o
    /// handshake aceita qualquer identidade com certificado válido), então "conversa" não filtra ninguém e
    /// deixaria gravar tombstones sem limite no disco. A Ana tem conversa, mas a Bia não a aceitou.
    #[tokio::test]
    async fn a_revocation_of_an_identity_i_only_have_a_conversation_with_is_refused() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let (revocation, certificate) = revocation_by(&ana_key);

        let err = bia
            .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap_err();

        assert!(matches!(err, Error::UnauthorizedRevocation), "{err:?}");
        assert!(!bia.device.is_revoked(&certificate).unwrap());
    }

    /// Auditoria 3c-i, I3: `untrust` corta a admissão (a conversa continua, mas o tombstone não entra).
    #[tokio::test]
    async fn after_untrust_a_revocation_of_that_identity_is_refused() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        bia.untrust(&ana_key.id()).unwrap();
        let (revocation, certificate) = revocation_by(&ana_key);

        let err = bia
            .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap_err();

        assert!(matches!(err, Error::UnauthorizedRevocation), "{err:?}");
        assert!(!bia.device.is_revoked(&certificate).unwrap());
    }

    /// O tombstone assinado por uma autoridade (v4) também é gravado pelo caminho do `chat`.
    #[tokio::test]
    async fn a_revocation_signed_by_an_authority_of_a_trusted_identity_is_stored() {
        let Household {
            mut bia,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let carol = StandaloneIdentity::generate();
        bia.trust(carol.id()).unwrap();
        let key = AuthorityKey::generate();
        let authority_cert = carol.certify_authority(&key.public_key(), 1).unwrap();
        let authority = AuthorityIdentity::new(key, authority_cert).unwrap();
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

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap();

        assert!(bia.device.is_revoked(&certificate).unwrap());
    }

    /// Repasse: a Ana entrega o tombstone de uma terceira identidade que a Bia aceitou (`trust`). O
    /// remetente não é o dono da identidade, e mesmo assim vale.
    #[tokio::test]
    async fn a_revocation_of_a_trusted_identity_relayed_by_someone_else_is_stored() {
        let Household {
            mut bia,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let carol = StandaloneIdentity::generate();
        bia.trust(carol.id()).unwrap();
        let (revocation, certificate) = revocation_by(&carol);

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap();

        assert!(bia.device.is_revoked(&certificate).unwrap());
    }

    /// Admissão pela identidade do tombstone, não pelo remetente: a Ana é conhecida, mas o tombstone é de
    /// uma identidade que a Bia não aceitou e com quem não conversa.
    #[tokio::test]
    async fn a_revocation_of_an_unknown_identity_is_refused_and_not_stored() {
        let Household {
            mut bia,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let stranger = StandaloneIdentity::generate();
        let (revocation, certificate) = revocation_by(&stranger);

        let err = bia
            .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap_err();

        assert!(matches!(err, Error::UnauthorizedRevocation), "{err:?}");
        assert!(!bia.device.is_revoked(&certificate).unwrap());
    }

    /// Identidade conhecida, mas com a assinatura adulterada: não grava.
    #[tokio::test]
    async fn a_revocation_with_a_bad_signature_is_not_stored() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let (mut revocation, certificate) = revocation_by(&ana_key);
        revocation.signature[0] ^= 1;

        let result = bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation));

        // Passa na admissão e no limite e cai na conferência da assinatura (erro do `crypto`).
        assert!(matches!(result, Err(Error::Crypto(_))), "{result:?}");
        assert!(!bia.device.is_revoked(&certificate).unwrap());
    }

    /// O mesmo tombstone duas vezes não dá erro e continua revogado.
    #[tokio::test]
    async fn receiving_the_same_revocation_twice_is_harmless() {
        let Household {
            mut bia,
            ana_key,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let (revocation, certificate) = revocation_by(&ana_key);

        for _ in 0..2 {
            bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
                .unwrap();
        }

        assert!(bia.device.is_revoked(&certificate).unwrap());
    }

    /// Limite por peer: os 16 primeiros passam; o 17º (mesmo sendo repetição de um já gravado) é descartado
    /// e não grava; reconectar NÃO devolve a cota (auditoria 3c-i, I2); outro peer não é afetado; e com a
    /// janela vencida o mesmo peer volta a passar.
    #[tokio::test]
    async fn a_peer_over_the_revocation_limit_is_dropped_and_others_are_not() {
        let Household {
            mut bia,
            ana_key,
            sibling: (sibling_peer, mut sibling_raw),
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let all: Vec<_> = (0..REVOCATIONS_PER_WINDOW)
            .map(|_| revocation_by(&ana_key))
            .collect();
        for (revocation, _) in &all {
            bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, revocation))
                .unwrap();
        }
        let (extra, extra_certificate) = revocation_by(&ana_key);

        let err = bia
            .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &extra))
            .unwrap_err();
        assert!(matches!(err, Error::RevocationRateLimited), "{err:?}");
        assert!(!bia.device.is_revoked(&extra_certificate).unwrap());
        // Repetir um já gravado também conta (a assinatura custa CPU).
        let again = bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &all[0].0));
        assert!(
            matches!(again, Err(Error::RevocationRateLimited)),
            "{again:?}"
        );

        // Reconectar não zera a cota (senão 16 por conexão = inundação por reconexão).
        bia.handle(NodeEvent::PeerDisconnected(ana_peer));
        let after = bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &all[0].0));
        assert!(
            matches!(after, Err(Error::RevocationRateLimited)),
            "{after:?}"
        );

        // Outro peer tem a sua própria cota.
        bia.on_mls(sibling_peer, &revocation_wire(&mut sibling_raw, &extra))
            .unwrap();
        assert!(bia.device.is_revoked(&extra_certificate).unwrap());

        // Janela vencida: o mesmo peer volta a passar.
        bia.revocation_window = Duration::ZERO;
        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &all[0].0))
            .unwrap();
    }

    /// Teto global (auditoria 3c-i, C1/I2): 4 peers com 16 cada esgotam os 64 da janela; o primeiro
    /// tombstone de um 5º peer, que sozinho estaria dentro da cota dele, é descartado. Com a janela
    /// vencida volta a passar.
    #[tokio::test]
    async fn the_revocation_limit_is_also_global_across_peers() {
        let Household { mut bia, .. } = household();
        let carol = StandaloneIdentity::generate();
        bia.trust(carol.id()).unwrap();
        let mut senders: Vec<_> = (0..5)
            .map(|_| add_device_of(&mut bia, &StandaloneIdentity::generate()))
            .collect();
        for (peer, raw) in &mut senders[..4] {
            for _ in 0..REVOCATIONS_PER_WINDOW {
                let (revocation, _) = revocation_by(&carol);
                bia.on_mls(*peer, &revocation_wire(raw, &revocation))
                    .unwrap();
            }
        }
        let (fifth, fifth_raw) = &mut senders[4];
        let (revocation, certificate) = revocation_by(&carol);

        let err = bia
            .on_mls(*fifth, &revocation_wire(fifth_raw, &revocation))
            .unwrap_err();

        assert!(matches!(err, Error::RevocationRateLimited), "{err:?}");
        assert!(!bia.device.is_revoked(&certificate).unwrap());
        bia.revocation_window = Duration::ZERO;
        bia.on_mls(*fifth, &revocation_wire(fifth_raw, &revocation))
            .unwrap();
        assert!(bia.device.is_revoked(&certificate).unwrap());
    }

    /// Auditoria 3c-i, gap 4: o tombstone recusado pela admissão também gasta a cota (a conta vem antes da
    /// admissão, para o estranho não inundar de graça), e o excedente dele é `RateLimited`, não `Unauthorized`.
    #[tokio::test]
    async fn refused_revocations_also_spend_the_quota() {
        let Household {
            mut bia,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let stranger = StandaloneIdentity::generate();
        for _ in 0..REVOCATIONS_PER_WINDOW {
            let (revocation, _) = revocation_by(&stranger);
            let err = bia
                .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
                .unwrap_err();
            assert!(matches!(err, Error::UnauthorizedRevocation), "{err:?}");
        }
        let (revocation, _) = revocation_by(&stranger);

        let err = bia
            .on_mls(ana_peer, &revocation_wire(&mut ana_raw, &revocation))
            .unwrap_err();

        assert!(matches!(err, Error::RevocationRateLimited), "{err:?}");
    }

    // ---- P30 3c-ii: emitir e repassar (ADR 0025) ----

    /// A Bia com cinco devices alheios: o irmão, a Ana e o Dan (aceitos), conectados; um estranho (sem
    /// `trust`), conectado; e uma Carol aceita que **não** está conectada.
    struct Fanout {
        bia: Chat,
        bia_key: StandaloneIdentity,
        ana_key: StandaloneIdentity,
        carol_key: StandaloneIdentity,
        sibling: RawDevice,
        ana: RawDevice,
        dan: RawDevice,
        stranger: RawDevice,
        carol: RawDevice,
    }

    fn fanout() -> Fanout {
        let Household {
            mut bia,
            bia_key,
            ana_key,
            sibling,
            ana_device: ana,
            ..
        } = household();
        bia.trust(ana_key.id()).unwrap();
        let dan_key = StandaloneIdentity::generate();
        bia.trust(dan_key.id()).unwrap();
        let dan = add_device_of(&mut bia, &dan_key);
        let stranger = add_device_of(&mut bia, &StandaloneIdentity::generate());
        let carol_key = StandaloneIdentity::generate();
        bia.trust(carol_key.id()).unwrap();
        let carol = add_device_of(&mut bia, &carol_key);
        for peer in [sibling.0, ana.0, dan.0, stranger.0] {
            bia.connected.insert(peer);
        }
        Fanout {
            bia,
            bia_key,
            ana_key,
            carol_key,
            sibling,
            ana,
            dan,
            stranger,
            carol,
        }
    }

    fn peer_set(peers: Vec<PeerId>) -> std::collections::HashSet<PeerId> {
        peers.into_iter().collect()
    }

    /// Destinos de um tombstone da identidade `I` (auditoria 3c-ii, I1): só quem **aceita I**, porque o
    /// receptor admite por `is_trusted(I)`. Irmão sempre; device da própria `I` (aceita a si mesma); e,
    /// se `I` é a minha, os contatos que aceitei. Tombstone de TERCEIRA identidade não vai a outros
    /// contatos (revelaria em quem eu confio e gastaria a cota de quem a recusa). Sem o remetente.
    #[tokio::test]
    async fn revocation_targets_are_only_those_who_accept_the_identity_except_the_sender() {
        let f = fanout();
        let (bia, ana, carol) = (f.bia_key.id(), f.ana_key.id(), f.carol_key.id());
        let (sibling, ana_peer, dan) = (f.sibling.0, f.ana.0, f.dan.0);

        // Minha identidade: irmão e os contatos aceitos conectados (Ana e Dan); sem o estranho nem a Carol
        // (desconectada).
        assert_eq!(
            peer_set(f.bia.revocation_targets(&bia, None)),
            peer_set(vec![sibling, ana_peer, dan])
        );
        assert_eq!(
            peer_set(f.bia.revocation_targets(&bia, Some(sibling))),
            peer_set(vec![ana_peer, dan])
        );
        // Identidade da Ana (terceira para os outros contatos): o irmão e os devices da própria Ana; o Dan não.
        assert_eq!(
            peer_set(f.bia.revocation_targets(&ana, None)),
            peer_set(vec![sibling, ana_peer])
        );
        // A Carol é aceita mas está desconectada: só o irmão.
        assert_eq!(
            peer_set(f.bia.revocation_targets(&carol, None)),
            peer_set(vec![sibling])
        );
        assert!(!f.bia.revocation_targets(&bia, None).contains(&f.stranger.0));
        assert!(!f.bia.revocation_targets(&bia, None).contains(&f.carol.0));
    }

    /// Repasse: um tombstone NOVO da identidade da Bia vindo da Ana sai para o irmão e o Dan (não volta
    /// para a Ana, nem vai ao estranho ou à Carol); o MESMO tombstone de novo não repassa nada.
    #[tokio::test]
    async fn a_new_revocation_is_relayed_to_the_other_targets_and_a_repeated_one_is_not() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        // O primeiro tombstone faz a Bia anunciar relays e devices à Ana (uma vez por conexão): fora da conta.
        let (first, _) = revocation_by(&bia_key);
        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &first))
            .unwrap();
        let (second, _) = revocation_by(&bia_key);
        // O reenvio ao conectar (3c-ii-b) já foi avaliado (vazio) no primeiro `on_mls`, uma vez por conexão:
        // o segundo não reenvia o `first` à Ana, então a contagem abaixo mede só o repasse.
        let before = bia.pending.len();

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &second))
            .unwrap();
        assert_eq!(bia.pending.len(), before + 2, "o irmão e o Dan");

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &second))
            .unwrap();
        assert_eq!(bia.pending.len(), before + 2, "repetido não repassa");
    }

    /// Auditoria 3c-ii, I1: um tombstone da CAROL (aceita pela Bia) recebido da Ana NÃO vai ao Dan nem a
    /// outros contatos, só ao irmão e aos devices da própria Carol.
    #[tokio::test]
    async fn a_revocation_of_a_third_identity_goes_only_to_siblings_and_its_own_devices() {
        let Fanout {
            mut bia,
            carol_key,
            ana: (ana_peer, mut ana_raw),
            carol: (carol_peer, _),
            ..
        } = fanout();
        bia.connected.insert(carol_peer);
        let (first, _) = revocation_by(&carol_key);
        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &first))
            .unwrap();
        let (second, _) = revocation_by(&carol_key);
        let before = bia.pending.len();

        bia.on_mls(ana_peer, &revocation_wire(&mut ana_raw, &second))
            .unwrap();

        // O irmão e o device da Carol: 2. Não o Dan, não o estranho, e não a Ana (remetente).
        assert_eq!(bia.pending.len(), before + 2);
    }

    /// `broadcast_revocation`: grava e envia a todos os destinos (irmão e contatos aceitos), e de novo a
    /// cada chamada (reenvio explícito).
    #[tokio::test]
    async fn broadcasting_stores_the_revocation_and_sends_it_to_every_target_each_time() {
        let Fanout {
            mut bia, bia_key, ..
        } = fanout();
        let (revocation, certificate) = revocation_by(&bia_key);
        let before = bia.pending.len();

        bia.broadcast_revocation(&revocation).unwrap();
        assert!(bia.is_revoked(&certificate).unwrap());
        assert_eq!(bia.pending.len(), before + 3, "irmão, Ana e Dan");

        bia.broadcast_revocation(&revocation).unwrap();
        assert_eq!(bia.pending.len(), before + 6, "reenvio explícito");
    }

    // ---- P30 3c-ii-b: reenviar ao conectar (ADR 0026) ----

    /// Grava `count` tombstones novos de `owner` direto no store da Bia (sem passar pela admissão).
    fn store_revocations_of(bia: &Chat, owner: &StandaloneIdentity, count: usize) {
        for _ in 0..count {
            let (revocation, _) = revocation_by(owner);
            bia.device.store_revocation(&revocation).unwrap();
        }
    }

    /// Quantos envios cifrados a Bia tem em andamento (cada `transmit` entra em `pending`).
    fn sent(bia: &Chat) -> usize {
        bia.pending.len()
    }

    /// O irmão recebe o reenvio de tombstones de QUALQUER identidade (da Bia, da Ana e da Carol).
    #[tokio::test]
    async fn a_sibling_gets_the_stored_revocations_of_every_identity() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            carol_key,
            sibling: (sibling, _),
            ..
        } = fanout();
        for owner in [&bia_key, &ana_key, &carol_key] {
            store_revocations_of(&bia, owner, 1);
        }
        let before = sent(&bia);

        bia.announce_revocations(sibling);

        assert_eq!(sent(&bia), before + 3);
    }

    /// Um contato aceito (a Ana) recebe só os tombstones da identidade DELA e da minha; nada de terceira
    /// identidade (da Carol ou do Dan), que revelaria em quem eu confio (ADR 0025).
    #[tokio::test]
    async fn a_contact_gets_only_its_own_identity_and_mine() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            carol_key,
            ana: (ana_peer, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 2);
        store_revocations_of(&bia, &ana_key, 1);
        store_revocations_of(&bia, &carol_key, 4);
        let before = sent(&bia);

        bia.announce_revocations(ana_peer);

        assert_eq!(
            sent(&bia),
            before + 3,
            "2 da Bia e 1 da Ana, nenhum da Carol"
        );
    }

    /// Um peer que eu não aceitei (o estranho) não recebe nada dos tombstones da Bia ou de contatos.
    #[tokio::test]
    async fn a_stranger_gets_nothing() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            stranger: (stranger, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 2);
        store_revocations_of(&bia, &ana_key, 2);
        let before = sent(&bia);

        bia.announce_revocations(stranger);

        assert_eq!(sent(&bia), before);
    }

    /// No máximo 4 por reenvio (auditoria 3c-ii-b, I2: o lote deixa 12 dos 16 da cota do receptor livres).
    #[tokio::test]
    async fn at_most_four_revocations_are_resent() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 10);
        let before = sent(&bia);

        bia.announce_revocations(sibling);

        assert_eq!(sent(&bia), before + 4);
    }

    /// No máximo um reenvio por intervalo por peer (maior que a janela de cota do receptor); com o
    /// intervalo vencido, reenvia; peers diferentes têm intervalos separados.
    #[tokio::test]
    async fn resending_to_the_same_peer_waits_for_the_window() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 1);
        let before = sent(&bia);

        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before + 1);
        // Nova conexão (a flag por conexão zera) dentro do intervalo: não reenvia.
        bia.revocations_checked.clear();
        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before + 1, "dentro do intervalo: nada");

        bia.announce_revocations(ana_peer);
        assert_eq!(sent(&bia), before + 2, "outro peer tem o próprio intervalo");

        bia.revocations_checked.clear();
        bia.revocation_resend_gap = Duration::ZERO;
        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before + 3, "intervalo vencido: reenvia");
    }

    /// Auditoria 3c-ii-b, I3: a consulta ao store roda UMA vez por conexão, mesmo vazia. O que entra depois
    /// não sai por aqui (sai pelo repasse); uma nova conexão avalia de novo.
    #[tokio::test]
    async fn the_resend_is_evaluated_once_per_connection_even_when_empty() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ..
        } = fanout();
        let before = sent(&bia);
        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before);
        assert!(bia.revocations_checked.contains(&sibling));

        store_revocations_of(&bia, &bia_key, 1);
        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before, "mesma conexão: não consulta de novo");

        bia.handle(NodeEvent::PeerDisconnected(sibling));
        assert!(!bia.revocations_checked.contains(&sibling));
        bia.connected.insert(sibling);
        bia.announce_revocations(sibling);
        assert_eq!(sent(&bia), before + 1, "conexão nova: avalia e envia");
    }

    /// Antes de a conversa estar pronta não há avaliação nem marca (a primeira oportunidade vem depois).
    #[tokio::test]
    async fn a_connected_peer_without_a_conversation_is_not_marked() {
        let Fanout { mut bia, .. } = fanout();
        let early = PeerId::random();
        bia.connected.insert(early);

        bia.announce_revocations(early);

        assert!(!bia.revocations_checked.contains(&early));
    }

    /// Auditoria 3c-ii-b, I1: os tombstones da MINHA identidade vêm primeiro, mesmo com muitos mais novos
    /// de um contato; e no máximo 4 no total, cada grupo do mais recente ao mais antigo.
    #[tokio::test]
    async fn my_identitys_revocations_come_first_in_the_resend() {
        let Fanout {
            bia,
            bia_key,
            ana_key,
            ..
        } = fanout();
        let own_old = revocation_by(&bia_key).0;
        let own_new = revocation_by(&bia_key).0;
        bia.device.store_revocation(&own_old).unwrap();
        bia.device.store_revocation(&own_new).unwrap();
        let ana_revocations: Vec<_> = (0..6).map(|_| revocation_by(&ana_key).0).collect();
        for revocation in &ana_revocations {
            bia.device.store_revocation(revocation).unwrap();
        }
        let sibling = bia.device.identity().clone();

        // Irmão (sem filtro): as 2 minhas primeiro (a mais nova antes), depois as 2 mais novas da Ana.
        let got = bia
            .revocations_to_resend(&sibling, REVOCATIONS_RESEND_MAX)
            .unwrap();

        let expected = vec![
            own_new.clone(),
            own_old.clone(),
            ana_revocations[5].clone(),
            ana_revocations[4].clone(),
        ];
        assert_eq!(got, expected);
        // Contato aceito (a Ana): as minhas primeiro e depois as DELA; nenhuma de terceira.
        let for_ana = bia
            .revocations_to_resend(&ana_key.id(), REVOCATIONS_RESEND_MAX)
            .unwrap();
        assert_eq!(for_ana[..2], [own_new, own_old]);
        assert!(for_ana[2..].iter().all(|r| r.identity() == &ana_key.id()));
        assert_eq!(for_ana.len(), 4);
    }

    /// Um peer que não aceito não recebe os da minha identidade: só os dele (que, sem `trust`, não existem).
    #[tokio::test]
    async fn an_unaccepted_peer_gets_none_of_my_identitys_revocations() {
        let Fanout { bia, bia_key, .. } = fanout();
        bia.device
            .store_revocation(&revocation_by(&bia_key).0)
            .unwrap();
        let stranger = StandaloneIdentity::generate().id();

        assert!(
            bia.revocations_to_resend(&stranger, REVOCATIONS_RESEND_MAX)
                .unwrap()
                .is_empty()
        );
    }

    // ---- P41 (l): o cursor do reenvio de tombstones ----

    /// Grava `count` tombstones novos de `owner` direto no store da Bia e os devolve na ordem de gravação
    /// (o mais antigo primeiro).
    fn store_and_keep(
        bia: &Chat,
        owner: &StandaloneIdentity,
        count: usize,
    ) -> Vec<DeviceRevocation> {
        (0..count)
            .map(|_| {
                let (revocation, _) = revocation_by(owner);
                bia.device.store_revocation(&revocation).unwrap();
                revocation
            })
            .collect()
    }

    fn newest_first(stored: &[DeviceRevocation]) -> Vec<DeviceRevocation> {
        stored.iter().rev().cloned().collect()
    }

    /// Os tombstones que a Bia cifrou para `peer` depois da marca `from`, lidos pelo device cru dele (`raw`),
    /// na ordem de envio: confere QUAIS saíram, não só quantos. Ignora o que não é tombstone.
    fn revocations_sent_to(
        bia: &Chat,
        from: usize,
        peer: PeerId,
        raw: &mut Conversation,
    ) -> Vec<DeviceRevocation> {
        bia.transmitted[from..]
            .iter()
            .filter(|(to, _)| *to == peer)
            .filter_map(|(_, bytes)| {
                let Ok(Envelope::Mls(wire)) = Envelope::decode(bytes) else {
                    return None;
                };
                let Ok(Decrypted::Message { plaintext, .. }) = raw.decrypt(&wire) else {
                    return None;
                };
                match Payload::decode(&plaintext) {
                    Ok(Payload::Revocation(revocation)) => Some(*revocation),
                    _ => None,
                }
            })
            .collect()
    }

    /// Uma conexão nova de `peer` (cai e volta, e a avaliação do reenvio roda de novo) e os tombstones que a
    /// Bia mandou nela. O teste zera `revocation_resend_gap`, senão o intervalo de 120 s barraria o reenvio.
    fn reconnect_and_collect(
        bia: &mut Chat,
        peer: PeerId,
        raw: &mut Conversation,
    ) -> Vec<DeviceRevocation> {
        bia.handle(NodeEvent::PeerDisconnected(peer));
        bia.connected.insert(peer);
        let mark = bia.transmitted.len();
        bia.announce_revocations(peer);
        revocations_sent_to(bia, mark, peer, raw)
    }

    /// Uma conexão nova por reenvio esperado: cada reenvio tem de ser exatamente o lote de `expected`. O
    /// `assert` fica dentro do laço, com o nome do peer e o número do reenvio.
    fn assert_resends(
        bia: &mut Chat,
        peer: PeerId,
        raw: &mut Conversation,
        who: &str,
        expected: &[Vec<DeviceRevocation>],
    ) {
        for (index, batch) in expected.iter().enumerate() {
            let got = reconnect_and_collect(bia, peer, raw);
            assert_eq!(&got, batch, "{who}: reenvio {}", index + 1);
        }
    }

    /// Um contato que perdeu 9 tombstones da minha identidade os recebe em 3 reenvios (4, 4 e 1), um por
    /// conexão, do mais novo ao mais velho, e a união tem os 9 sem faltar nenhum (conferida pelos bytes de
    /// cada tombstone, não pela contagem). Depois do último a lista recomeça. Sem cursor ele recebia sempre
    /// os mesmos 4 mais novos e nunca convergia.
    #[tokio::test]
    async fn a_contact_that_missed_nine_tombstones_gets_all_of_them_in_three_resends() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let stored = store_and_keep(&bia, &bia_key, 9);
        let newest = newest_first(&stored);

        let laps: Vec<Vec<DeviceRevocation>> = (0..3)
            .map(|_| reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw))
            .collect();

        assert_eq!(
            laps[0],
            newest[0..4].to_vec(),
            "1º reenvio: os 4 mais novos"
        );
        assert_eq!(laps[1], newest[4..8].to_vec(), "2º reenvio: os 4 seguintes");
        assert_eq!(laps[2], newest[8..9].to_vec(), "3º reenvio: o último");
        let mut got: Vec<Vec<u8>> = laps[..3]
            .iter()
            .flatten()
            .map(DeviceRevocation::to_bytes)
            .collect();
        let mut want: Vec<Vec<u8>> = stored.iter().map(DeviceRevocation::to_bytes).collect();
        got.sort();
        want.sort();
        assert_eq!(
            got, want,
            "os 3 primeiros reenvios cobrem os 9, sem repetir"
        );
        assert!(
            bia.revocations_cursor.is_empty(),
            "a lista esgotou: nenhum cursor guardado"
        );
        let fourth = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(
            fourth,
            newest[0..4].to_vec(),
            "4º reenvio: a lista recomeça"
        );
    }

    /// "Minha identidade primeiro" vale ao longo dos reenvios, e o lote que cruza a fronteira mistura as duas
    /// pontas na ordem certa. Os tombstones da Ana e da Carol são MAIS NOVOS que os meus: uma ordem só
    /// por recência os poria na frente. Cobre as duas formas de filtro: contato (a Ana: os meus e os dela) e
    /// irmão (todas as identidades, os meus primeiro).
    #[tokio::test]
    async fn my_identity_stays_first_across_the_resends_of_a_contact_and_a_sibling() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            carol_key,
            sibling: (sibling, mut sibling_raw),
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let own = newest_first(&store_and_keep(&bia, &bia_key, 5));
        let ana = newest_first(&store_and_keep(&bia, &ana_key, 6));
        let carol = newest_first(&store_and_keep(&bia, &carol_key, 3));
        let for_ana: Vec<_> = [own.clone(), ana.clone()].concat();
        let for_sibling: Vec<_> = [own, carol, ana].concat();
        let to_laps = |list: &[DeviceRevocation]| -> Vec<Vec<DeviceRevocation>> {
            list.chunks(REVOCATIONS_RESEND_MAX)
                .map(<[DeviceRevocation]>::to_vec)
                .collect()
        };

        assert_resends(
            &mut bia,
            ana_peer,
            &mut ana_raw,
            "contato (Ana)",
            &to_laps(&for_ana),
        );
        assert_resends(
            &mut bia,
            sibling,
            &mut sibling_raw,
            "irmão",
            &to_laps(&for_sibling),
        );
    }

    /// Até 4 tombstones o cursor não muda nada: o reenvio é a lista inteira, a mesma a cada conexão, e nenhum
    /// cursor fica guardado. 4 é o limite (2 meus e 2 da Ana, os da Ana mais novos).
    #[tokio::test]
    async fn up_to_four_tombstones_are_resent_whole_every_time_without_a_cursor() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let own = newest_first(&store_and_keep(&bia, &bia_key, 2));
        let ana = newest_first(&store_and_keep(&bia, &ana_key, 2));
        let whole = [own, ana].concat();

        for lap in 1..=3 {
            let got = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
            assert_eq!(got, whole, "reenvio {lap}: a lista inteira");
            assert!(
                bia.revocations_cursor.is_empty(),
                "reenvio {lap}: nenhum cursor guardado"
            );
        }
    }

    /// O cursor sobrevive a uma desconexão (é por ela que o reenvio seguinte acontece), mas some com a
    /// conversa: `forget_conversation_state` (conversa trocada ou abandonada) e `drop_peer` (device
    /// derrubado) o esquecem, só do peer certo. Sem isso o mapa cresceria com peers que não voltam.
    #[tokio::test]
    async fn the_cursor_survives_a_disconnect_and_is_forgotten_with_the_peer() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            sibling: (sibling, mut sibling_raw),
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        store_and_keep(&bia, &bia_key, 9);
        reconnect_and_collect(&mut bia, sibling, &mut sibling_raw);
        reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert!(bia.revocations_cursor.contains_key(&sibling), "irmão");
        assert!(bia.revocations_cursor.contains_key(&ana_peer), "Ana");

        bia.handle(NodeEvent::PeerDisconnected(sibling));
        assert!(
            bia.revocations_cursor.contains_key(&sibling),
            "desconectar não zera: o reenvio seguinte continua dali"
        );

        bia.forget_conversation_state(sibling);
        assert!(!bia.revocations_cursor.contains_key(&sibling));
        assert!(
            bia.revocations_cursor.contains_key(&ana_peer),
            "só o peer esquecido"
        );

        bia.drop_peer(ana_peer, ana_key.id(), Reason::Revoked)
            .unwrap();
        assert!(bia.revocations_cursor.is_empty());
    }

    /// A lista muda entre dois reenvios: um tombstone NOVO da minha identidade (o do device roubado que acabo de
    /// revogar) entra no topo. O cursor volta ao início e o novo sai logo no reenvio seguinte, antes de tudo
    /// (a garantia "minha identidade primeiro" não piora); os três que já tinham saído se repetem
    /// (o receptor não repassa o repetido) e depois a lista continua dali até o fim.
    #[tokio::test]
    async fn a_new_tombstone_of_my_identity_goes_out_first_even_with_a_cursor_in_progress() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let old = newest_first(&store_and_keep(&bia, &bia_key, 9));
        assert_eq!(
            reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw),
            old[0..4].to_vec(),
            "1º reenvio: antes da mudança"
        );
        let new = store_and_keep(&bia, &bia_key, 1).remove(0);

        let second = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        let third = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        let fourth = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);

        let expected_second = [vec![new], old[0..3].to_vec()].concat();
        assert_eq!(second, expected_second, "2º: o novo primeiro, recomeçando");
        assert_eq!(third, old[3..7].to_vec(), "3º: continua dali");
        assert_eq!(fourth, old[7..9].to_vec(), "4º: o resto");
    }

    /// Um lote exato (8 = 2 × 4): o 2º reenvio esgota a lista e não deixa cursor; o 3º recomeça. É a borda que
    /// separa "esgotou" de "ainda sobra": com cursor guardado a mais, o mapa não ficaria vazio.
    #[tokio::test]
    async fn eight_tombstones_take_two_resends_and_leave_no_cursor() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let newest = newest_first(&store_and_keep(&bia, &bia_key, 8));

        let first = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(first, newest[0..4].to_vec(), "1º reenvio");
        assert!(
            bia.revocations_cursor.contains_key(&ana_peer),
            "sobra lista"
        );
        let second = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(second, newest[4..8].to_vec(), "2º reenvio");
        assert!(
            bia.revocations_cursor.is_empty(),
            "o 2º lote esgotou a lista: nenhum cursor"
        );
        let third = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(third, newest[0..4].to_vec(), "3º reenvio: recomeça");
    }

    /// Um cursor que ficou no fim da lista ou além dele (aqui montado à mão, com o primeiro tombstone
    /// verdadeiro) não pode fatiar além do fim nem mandar um lote vazio: o reenvio recomeça do início, sem
    /// pânico. `9` é a borda (`next == tamanho da lista`: o lote sairia vazio e o cursor ficaria preso) e `99`
    /// vai além. Cada volta com uma fixture nova, o `assert` dentro do laço.
    #[tokio::test]
    async fn a_cursor_at_or_past_the_end_of_the_list_restarts_the_resend_without_panicking() {
        for next in [9, 99] {
            let Fanout {
                mut bia,
                bia_key,
                ana: (ana_peer, mut ana_raw),
                ..
            } = fanout();
            let newest = newest_first(&store_and_keep(&bia, &bia_key, 9));
            bia.revocations_cursor.insert(
                ana_peer,
                ResendCursor {
                    next,
                    head: newest[0].clone(),
                },
            );

            let got = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);

            assert_eq!(
                got,
                newest[0..4].to_vec(),
                "cursor em {next}: recomeça do início"
            );
            let cursor = &bia.revocations_cursor[&ana_peer];
            assert_eq!(cursor.next, 4, "cursor em {next}");
            assert_eq!(cursor.head, newest[0], "cursor em {next}");
        }
    }

    /// A decisão do cursor depois de um lote, sem rede: `next` anda pelo número de itens ENVIADOS (uma falha
    /// no meio do lote o deixa menor que um lote cheio) e o cursor só some se o lote esgotou a lista E saiu
    /// inteiro. Colunas: (começo do lote, enviados, tamanho do lote, tamanho da lista) → o `next` esperado.
    #[test]
    fn the_cursor_after_a_batch_advances_by_what_was_sent_and_ends_with_the_list() {
        let head = revocation_by(&StandaloneIdentity::generate()).0;
        let cases = [
            (0, 2, 4, 9, Some(2)),
            (4, 2, 4, 9, Some(6)),
            (4, 4, 4, 9, Some(8)),
            (8, 1, 1, 9, None),
            (8, 1, 2, 10, Some(9)),
            (4, 4, 4, 8, None),
            (4, 3, 4, 8, Some(7)),
        ];
        let mut failures = Vec::new();

        for (skip, sent, batch_len, list_len, expected) in cases {
            let got = cursor_after(skip, sent, batch_len, list_len, &head);
            let label = format!("({skip}, {sent}, {batch_len}, {list_len})");
            if got.as_ref().map(|c| c.next) != expected {
                let next = got.as_ref().map(|c| c.next);
                failures.push(format!("{label}: esperava {expected:?}, veio {next:?}"));
            }
            if got.as_ref().is_some_and(|c| c.head != head) {
                failures.push(format!("{label}: o cursor perdeu o `head`"));
            }
        }

        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// Um reenvio barrado pelo intervalo (`revocation_resend_gap`) não sai e NÃO move o cursor: com o intervalo
    /// vencido, o lote seguinte é o que o cursor já apontava.
    #[tokio::test]
    async fn a_resend_held_back_by_the_interval_does_not_move_the_cursor() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        let newest = newest_first(&store_and_keep(&bia, &bia_key, 9));
        let first = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(first, newest[0..4].to_vec(), "1º reenvio");
        assert_eq!(bia.revocations_cursor[&ana_peer].next, 4);

        let held = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);

        assert!(held.is_empty(), "dentro do intervalo: nada sai");
        assert_eq!(
            bia.revocations_cursor[&ana_peer].next, 4,
            "o cursor não andou"
        );
        bia.revocation_resend_gap = Duration::ZERO;
        let second = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(
            second,
            newest[4..8].to_vec(),
            "intervalo vencido: o seguinte"
        );
    }

    /// Auditoria I-1: se a cifra falha no 1º item do lote, nada sai e NADA se move: nem o cursor nem o
    /// intervalo (`revocations_sent`). Senão o lote do topo, com o tombstone mais novo da minha identidade,
    /// se perderia até a volta seguinte. A cifra é feita falhar de verdade (proposta `Update` pendente) e a
    /// causa é conferida no `Dropped`. Quando a cifra volta, a conexão seguinte, dentro dos 120 s, manda o
    /// lote do topo.
    #[tokio::test]
    async fn a_resend_whose_encryption_fails_leaves_the_cursor_and_the_interval_untouched() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            ..
        } = fanout();
        let newest = newest_first(&store_and_keep(&bia, &bia_key, 9));
        let (peer, mut raw) = add_device_invited_by_bia(&mut bia, &ana_key);
        bia.connected.insert(peer);
        make_encryption_fail(&mut bia, peer, &mut raw);
        events(&mut bia);
        let mark = bia.transmitted.len();

        bia.announce_revocations(peer);

        assert!(
            recipients_since(&bia, mark).is_empty(),
            "a cifra falhou: nada saiu"
        );
        let after_failure = events(&mut bia);
        assert_eq!(
            dropped_count_for_pending_proposal(&after_failure, peer),
            1,
            "o lote para na 1ª falha: exatamente um Dropped, {after_failure:?}"
        );
        assert!(
            !bia.revocations_cursor.contains_key(&peer),
            "o cursor não andou"
        );
        assert!(
            !bia.revocations_sent.contains_key(&peer),
            "o intervalo não foi gasto"
        );

        bia.conversations
            .get_mut(&peer)
            .unwrap()
            .commit_pending()
            .unwrap();
        bia.handle(NodeEvent::PeerDisconnected(peer));
        bia.connected.insert(peer);
        bia.announce_revocations(peer);

        assert_eq!(
            recipients_since(&bia, mark),
            vec![peer; REVOCATIONS_RESEND_MAX],
            "a cifra voltou: a conexão seguinte manda o lote do topo, sem esperar os 120 s"
        );
        let cursor = &bia.revocations_cursor[&peer];
        assert_eq!(cursor.next, REVOCATIONS_RESEND_MAX);
        assert_eq!(cursor.head, newest[0], "o lote foi o do topo");
    }

    /// Quantos `Dropped` de `peer` vieram da cifra recusada injetada por `revocation_encrypt_budget`.
    fn injected_drops(events: &[ChatEvent], peer: PeerId) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(e, ChatEvent::Dropped { peer: p, reason }
                    if *p == peer && reason.contains("cifra recusada (teste)"))
            })
            .count()
    }

    /// P41 (v), falha no MEIO do lote, numa volta que já tem `skip`: 9 tombstones, a 1ª volta manda 4 e a 2ª
    /// cifra só 2 antes de falhar. Saem só os 2 itens seguintes ao cursor, o laço PARA (um `Dropped`, nenhum
    /// item depois da falha), o cursor anda para `skip + sent` = 6 (não para 4 + 4, nem para 2), o intervalo
    /// é gasto (saiu algo), e a volta seguinte recomeça no item que falhou e esgota a lista. Na 1ª volta
    /// `skip` é 0 e `skip + sent` coincidiria com `sent`: por isso a falha é na 2ª.
    #[tokio::test]
    async fn a_failure_in_the_middle_of_a_resend_batch_moves_the_cursor_by_what_was_sent() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let newest = newest_first(&store_and_keep(&bia, &bia_key, 9));
        let first = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(first, newest[0..4].to_vec(), "1ª volta: os 4 mais novos");
        events(&mut bia);

        // A cifra falha na 3ª e VOLTA: o 4º item cifraria, então só o `break` o impede de sair.
        bia.revocation_encrypt_budget = Some(2);
        bia.revocation_encrypt_recovers = true;
        let second = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);

        assert_eq!(
            second,
            newest[4..6].to_vec(),
            "só os 2 antes da falha, a partir do cursor"
        );
        let after_failure = events(&mut bia);
        assert_eq!(
            injected_drops(&after_failure, ana_peer),
            1,
            "o laço para na 1ª falha: um Dropped, e nenhum item depois dela, {after_failure:?}"
        );
        let cursor = &bia.revocations_cursor[&ana_peer];
        assert_eq!(cursor.next, 6, "skip 4 + 2 enviados");
        assert_eq!(cursor.head, newest[0]);
        assert!(
            bia.revocations_sent.contains_key(&ana_peer),
            "saiu algo: a entrada do intervalo existe (gap zero: o bloqueio é de outro teste)"
        );

        let third = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(
            third,
            newest[6..9].to_vec(),
            "recomeça no item que falhou e vai até o fim"
        );
        assert!(
            bia.revocations_cursor.is_empty(),
            "a lista esgotou: nenhum cursor guardado"
        );
    }

    /// P41 (v), a lista cabe num lote e a falha vem no fim dele: 4 tombstones, 3 saem e o 4º falha. A lista
    /// NÃO conta como esgotada (o lote não saiu inteiro): o cursor fica em 3, e a volta seguinte manda só o 4º.
    #[tokio::test]
    async fn a_partial_last_batch_does_not_exhaust_the_list() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        bia.revocation_resend_gap = Duration::ZERO;
        let newest = newest_first(&store_and_keep(&bia, &bia_key, 4));
        bia.revocation_encrypt_budget = Some(3);

        let first = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);

        assert_eq!(first, newest[0..3].to_vec(), "saem 3 de 4");
        let after_failure = events(&mut bia);
        assert_eq!(
            injected_drops(&after_failure, ana_peer),
            1,
            "{after_failure:?}"
        );
        assert_eq!(
            bia.revocations_cursor[&ana_peer].next, 3,
            "o 4º ainda falta: a lista não esgotou"
        );

        bia.revocation_encrypt_budget = None;
        let second = reconnect_and_collect(&mut bia, ana_peer, &mut ana_raw);
        assert_eq!(second, newest[3..4].to_vec(), "só o que faltou");
        assert!(bia.revocations_cursor.is_empty(), "agora esgotou");
    }

    /// Os gatilhos: uma mensagem recebida dispara a avaliação do reenvio (o convidador só tem a primeira
    /// oportunidade depois de receber algo), e o `PeerConnected` de conversa recarregada também.
    #[tokio::test]
    async fn receiving_a_message_and_connecting_both_trigger_the_resend_evaluation() {
        let Fanout {
            mut bia,
            sibling: (sibling, mut sibling_raw),
            ana: (ana_peer, _),
            ..
        } = fanout();
        assert!(!bia.revocations_checked.contains(&sibling));
        let wire = sibling_raw
            .encrypt(&Message::new("oi".into(), None).encode())
            .unwrap();

        bia.on_mls(sibling, &wire).unwrap();
        assert!(bia.revocations_checked.contains(&sibling), "on_mls");

        assert!(!bia.revocations_checked.contains(&ana_peer));
        connect_peer(&mut bia, ana_peer);
        assert!(bia.revocations_checked.contains(&ana_peer), "PeerConnected");
    }

    /// Peer desconectado (a Carol) ou sem conversa: nada, e não gasta o intervalo.
    #[tokio::test]
    async fn nothing_is_resent_to_a_disconnected_peer() {
        let Fanout {
            mut bia,
            bia_key,
            carol: (carol, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 1);
        let before = sent(&bia);

        bia.announce_revocations(carol);
        bia.announce_revocations(PeerId::random());

        assert_eq!(sent(&bia), before);
    }

    /// As duas formas da regra de destino (`accepts_identity` e `revocation_identities_for`) concordam,
    /// para toda combinação de peer e identidade do fixture.
    #[tokio::test]
    async fn the_two_forms_of_the_destination_rule_agree() {
        let f = fanout();
        let whos = [&f.bia_key, &f.ana_key, &f.carol_key];
        let stranger = StandaloneIdentity::generate().id();
        let mut all: Vec<IdentityId> = whos.iter().map(|k| k.id()).collect();
        all.push(stranger.clone());

        for who in &all {
            let listed = f.bia.revocation_identities_for(who);
            for identity in &all {
                let expected = f.bia.accepts_identity(who, identity);
                let got = listed
                    .as_ref()
                    .is_none_or(|identities| identities.contains(identity));
                assert_eq!(got, expected, "who={who:?} identity={identity:?}");
            }
        }
    }

    /// Auditoria 3c-ii, I2: a devolução de cota em erro de armazenamento tem teto por janela (senão, com o
    /// disco falhando para sempre, o limite deixaria de existir). Devolve a do peer e a global; passado o
    /// teto não devolve mais; com a janela vencida volta a devolver.
    #[tokio::test]
    async fn quota_refunds_are_capped_per_window() {
        let Fanout { mut bia, ana, .. } = fanout();
        let peer = ana.0;
        let now = Instant::now();
        bia.revocations_seen.insert(peer, (now, 16));
        bia.revocations_global = (now, 32);

        for _ in 0..16 {
            bia.refund_revocation_quota(peer);
        }
        assert_eq!(bia.revocations_seen[&peer].1, 0);
        assert_eq!(bia.revocations_global.1, 16);

        bia.revocations_seen.insert(peer, (now, 10));
        bia.refund_revocation_quota(peer);
        assert_eq!(bia.revocations_seen[&peer].1, 10, "17ª devolução: no teto");
        assert_eq!(bia.revocations_global.1, 16);

        bia.revocation_window = Duration::ZERO;
        bia.refund_revocation_quota(peer);
        assert_eq!(bia.revocations_seen[&peer].1, 9, "janela vencida");
        assert_eq!(bia.revocations_global.1, 15);
    }

    /// `broadcast_revocation` de identidade que não aceito: recusa, não grava e não envia nada.
    #[tokio::test]
    async fn broadcasting_a_revocation_of_an_unknown_identity_is_refused_and_sends_nothing() {
        let Fanout { mut bia, .. } = fanout();
        let (revocation, certificate) = revocation_by(&StandaloneIdentity::generate());
        let before = bia.pending.len();

        let err = bia.broadcast_revocation(&revocation).unwrap_err();

        assert!(matches!(err, Error::UnauthorizedRevocation), "{err:?}");
        assert!(!bia.is_revoked(&certificate).unwrap());
        assert_eq!(bia.pending.len(), before);
    }

    /// `broadcast_revocation` com assinatura adulterada (mesmo de identidade aceita): erro do `crypto`,
    /// não grava e não envia.
    #[tokio::test]
    async fn broadcasting_a_revocation_with_a_bad_signature_sends_nothing() {
        let Fanout {
            mut bia, bia_key, ..
        } = fanout();
        let (mut revocation, certificate) = revocation_by(&bia_key);
        revocation.signature[0] ^= 1;
        let before = bia.pending.len();

        let result = bia.broadcast_revocation(&revocation);

        assert!(matches!(result, Err(Error::Crypto(_))), "{result:?}");
        assert!(!bia.is_revoked(&certificate).unwrap());
        assert_eq!(bia.pending.len(), before);
    }

    // ---- P30 4d: emissão e entrega da prova de frescor (ADR 0048) ----

    /// A Bia emite uma prova de si mesma com **ninguém conectado**: grava e guarda como emitida, sem envio.
    /// É o estado de quem emitiu antes de os peers conectarem.
    fn emit_with_nobody_connected(
        bia: &mut Chat,
        key: &StandaloneIdentity,
        offset: u64,
    ) -> Freshness {
        let proof = fresh_proof(&authority_for(key), offset, &[]);
        let before = sent(bia);
        let connected = std::mem::take(&mut bia.connected);
        bia.broadcast_freshness(&proof).unwrap();
        bia.connected = connected;
        assert_eq!(sent(bia), before, "ninguém conectado: nada sai");
        assert_eq!(
            bia.freshness_of(&key.id()).unwrap().unwrap().issued_at,
            proof.issued_at,
            "a prova emitida foi gravada"
        );
        proof
    }

    /// Os destinos dos envios cifrados que a Bia fez depois da marca `from` (um índice de `bia.transmitted`),
    /// em ordem: confere QUEM recebeu, não só quantos envios saíram (dois ao irmão e zero ao Dan também somam 3).
    fn recipients_since(bia: &Chat, from: usize) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = bia.transmitted[from..].iter().map(|(to, _)| *to).collect();
        peers.sort();
        peers
    }

    fn sorted(mut peers: Vec<PeerId>) -> Vec<PeerId> {
        peers.sort();
        peers
    }

    /// O `issued_at` das provas de frescor que a Bia cifrou para `peer` depois da marca `from`, lidas pelo
    /// device cru dele (`raw`): confere QUAL prova saiu. Ignora o que não é prova.
    fn proofs_sent_to(bia: &Chat, from: usize, peer: PeerId, raw: &mut Conversation) -> Vec<u64> {
        bia.transmitted[from..]
            .iter()
            .filter(|(to, _)| *to == peer)
            .filter_map(|(_, bytes)| {
                let Ok(Envelope::Mls(wire)) = Envelope::decode(bytes) else {
                    return None;
                };
                let Ok(Decrypted::Message { plaintext, .. }) = raw.decrypt(&wire) else {
                    return None;
                };
                match Payload::decode(&plaintext) {
                    Ok(Payload::Freshness(proof)) => Some(proof.issued_at),
                    _ => None,
                }
            })
            .collect()
    }

    /// `broadcast_freshness`: grava e envia a todos os destinos (irmão e contatos aceitos conectados, como no
    /// tombstone), uma vez a cada um; o relatório da Bia devolve a prova emitida.
    #[tokio::test]
    async fn broadcasting_a_freshness_proof_stores_it_and_sends_it_to_every_target() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            dan: (dan_peer, _),
            ..
        } = fanout();
        let authority = authority_for(&bia_key);
        let own = [
            authority_revocation(&authority),
            authority_revocation(&authority),
        ];
        for revocation in &own {
            bia.device.store_revocation(revocation).unwrap();
        }
        let proof = fresh_proof(&authority, 17, &own);
        let mark = bia.transmitted.len();

        let result = bia.broadcast_freshness(&proof).unwrap();

        assert_eq!(result, FreshnessBroadcast::Stored);
        let report = bia.freshness_of(&bia_key.id()).unwrap().unwrap();
        assert_eq!(
            report,
            FreshnessReport {
                issued_at: proof.issued_at,
                not_after: proof.issued_at + 3600,
                expired: false,
                proof_count: 2,
                local_count: 2,
                matches: true,
            }
        );
        assert_eq!(
            recipients_since(&bia, mark),
            sorted(vec![sibling, ana_peer, dan_peer]),
            "irmão, Ana e Dan, um envio a cada"
        );
    }

    /// Só se envia o que o store aceitou como a prova guardada: a mesma de novo e uma mais velha (rank menor)
    /// não saem; uma mais nova sai e passa a ser a guardada.
    #[tokio::test]
    async fn a_proof_the_store_does_not_keep_is_not_sent() {
        let Fanout {
            mut bia, bia_key, ..
        } = fanout();
        let authority = authority_for(&bia_key);
        let kept = fresh_proof(&authority, 17, &[]);
        let before = sent(&bia);
        assert_eq!(
            bia.broadcast_freshness(&kept).unwrap(),
            FreshnessBroadcast::Stored
        );
        assert_eq!(sent(&bia), before + 3, "a primeira sai");

        assert_eq!(
            bia.broadcast_freshness(&kept).unwrap(),
            FreshnessBroadcast::NotKept,
            "a mesma de novo"
        );
        assert_eq!(sent(&bia), before + 3, "a mesma de novo: o store já a tem");

        let older = fresh_proof(&authority, 5, &[]);
        assert_eq!(
            bia.broadcast_freshness(&older).unwrap(),
            FreshnessBroadcast::NotKept,
            "mais velha"
        );
        assert_eq!(sent(&bia), before + 3, "mais velha que a guardada");
        assert_eq!(
            bia.freshness_of(&bia_key.id()).unwrap().unwrap().issued_at,
            kept.issued_at
        );

        let newer = fresh_proof(&authority, 29, &[]);
        assert_eq!(
            bia.broadcast_freshness(&newer).unwrap(),
            FreshnessBroadcast::Stored
        );
        assert_eq!(sent(&bia), before + 6, "a mais nova sai");
        assert_eq!(
            bia.freshness_of(&bia_key.id()).unwrap().unwrap().issued_at,
            newer.issued_at
        );
    }

    /// `broadcast_freshness` só emite a prova da PRÓPRIA identidade (fecha o repasse por construção): a de um
    /// contato aceito (a Ana) e a de um estranho são recusadas com a variante certa, sem gravar nem enviar.
    /// Começa por uma prova válida da própria Bia, para o efeito existir.
    #[tokio::test]
    async fn broadcasting_a_proof_of_another_identity_is_refused_even_if_accepted() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            ..
        } = fanout();
        let first = sent(&bia);
        bia.broadcast_freshness(&fresh_proof(&authority_for(&bia_key), 3, &[]))
            .unwrap();
        assert!(bia.freshness_of(&bia_key.id()).unwrap().is_some());
        assert_eq!(sent(&bia), first + 3, "a prova válida sai: o efeito existe");
        let before = sent(&bia);
        let stranger = StandaloneIdentity::generate();

        for other in [&ana_key, &stranger] {
            let foreign = fresh_proof(&authority_for(other), 40, &[]);

            let err = bia.broadcast_freshness(&foreign).unwrap_err();

            let who = other.id().to_base58();
            assert!(
                matches!(err, Error::UnauthorizedFreshness),
                "{who}: {err:?}"
            );
            assert!(bia.freshness_of(&other.id()).unwrap().is_none(), "{who}");
            assert_eq!(sent(&bia), before, "{who}");
        }
    }

    /// Assinatura adulterada (mesmo de identidade aceita): o store recusa com o erro de prova inválida, e
    /// nada é gravado nem enviado. A adulterada tem `issued_at` maior que a boa: se fosse gravada, apareceria.
    #[tokio::test]
    async fn broadcasting_a_forged_proof_stores_and_sends_nothing() {
        let Fanout {
            mut bia, bia_key, ..
        } = fanout();
        let authority = authority_for(&bia_key);
        let good = fresh_proof(&authority, 3, &[]);
        let first = sent(&bia);
        bia.broadcast_freshness(&good).unwrap();
        assert_eq!(sent(&bia), first + 3, "a prova válida sai: o efeito existe");
        let before = sent(&bia);
        let mut forged = fresh_proof(&authority, 40, &[]);
        forged.signature[0] ^= 1;

        let err = bia.broadcast_freshness(&forged).unwrap_err();

        assert!(
            matches!(
                err,
                Error::Crypto(CryptoError::Identity(kin_identity::Error::InvalidFreshness))
            ),
            "{err:?}"
        );
        assert_eq!(
            bia.freshness_of(&bia_key.id()).unwrap().unwrap().issued_at,
            good.issued_at
        );
        assert_eq!(sent(&bia), before);
    }

    /// Quem conecta depois da emissão recebe a prova uma vez por conexão.
    #[tokio::test]
    async fn a_peer_that_connects_after_the_emission_gets_the_proof_once_per_connection() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, _),
            ..
        } = fanout();
        emit_with_nobody_connected(&mut bia, &bia_key, 17);
        let before = sent(&bia);

        bia.announce_freshness(ana_peer);
        assert_eq!(sent(&bia), before + 1);

        bia.announce_freshness(ana_peer);
        assert_eq!(sent(&bia), before + 1, "mesma conexão: não de novo");
    }

    /// No máximo um reenvio por intervalo por peer (maior que a janela de cota do receptor), mesmo depois de
    /// reconectar; peers diferentes têm intervalos separados; com o intervalo vencido, reenvia.
    #[tokio::test]
    async fn reconnecting_inside_the_window_does_not_resend_the_proof() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            ..
        } = fanout();
        emit_with_nobody_connected(&mut bia, &bia_key, 17);
        let before = sent(&bia);

        bia.announce_freshness(sibling);
        assert_eq!(sent(&bia), before + 1);
        // Cai e volta dentro do intervalo: a marca por conexão zera, o intervalo não.
        bia.handle(NodeEvent::PeerDisconnected(sibling));
        assert!(!bia.freshness_checked.contains(&sibling));
        bia.connected.insert(sibling);
        bia.announce_freshness(sibling);
        assert_eq!(sent(&bia), before + 1, "dentro do intervalo: nada");

        bia.announce_freshness(ana_peer);
        assert_eq!(sent(&bia), before + 2, "outro peer tem o próprio intervalo");

        bia.freshness_checked.clear();
        bia.revocation_resend_gap = Duration::ZERO;
        bia.announce_freshness(sibling);
        assert_eq!(sent(&bia), before + 3, "intervalo vencido: reenvia");
    }

    /// Só recebe quem aceita a identidade da prova: o estranho, o contato desconectado e o peer sem conversa
    /// não. A Ana, que aceita, é o controle de que o reenvio funciona neste estado.
    #[tokio::test]
    async fn a_peer_that_does_not_accept_the_identity_gets_no_proof() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, _),
            stranger: (stranger, _),
            carol: (carol, _),
            ..
        } = fanout();
        emit_with_nobody_connected(&mut bia, &bia_key, 17);
        let before = sent(&bia);

        bia.announce_freshness(stranger);
        bia.announce_freshness(carol);
        bia.announce_freshness(PeerId::random());
        assert_eq!(sent(&bia), before);

        bia.announce_freshness(ana_peer);
        assert_eq!(sent(&bia), before + 1);
    }

    /// O reenvio da prova não divide a marca por conexão nem o intervalo com o do tombstone: um não gasta a
    /// vez do outro, em qualquer ordem. A cota do receptor é separada (a de prova é 4, a de tombstone 16).
    #[tokio::test]
    async fn the_proof_resend_does_not_share_its_gate_with_the_tombstone_resend() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            ..
        } = fanout();
        store_revocations_of(&bia, &bia_key, 1);
        emit_with_nobody_connected(&mut bia, &bia_key, 17);
        let before = sent(&bia);

        bia.announce_revocations(sibling);
        bia.announce_freshness(sibling);
        assert_eq!(sent(&bia), before + 2, "tombstone e depois prova");

        bia.announce_freshness(ana_peer);
        bia.announce_revocations(ana_peer);
        assert_eq!(sent(&bia), before + 4, "prova e depois tombstone");
    }

    /// Prova vencida não é reenviada (o receptor a recusaria depois de gastar uma das 4 vagas): com o relógio em
    /// `not_after` (já vencida, `now >= not_after`) e depois dele nada sai; um segundo antes, sai. Confere
    /// POR PEER quem recebeu.
    #[tokio::test]
    async fn an_expired_proof_is_not_resent_on_connect() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            dan: (dan_peer, _),
            ..
        } = fanout();
        let proof = emit_with_nobody_connected(&mut bia, &bia_key, 17);
        let mark = bia.transmitted.len();

        bia.announce_freshness_at(ana_peer, proof.not_after);
        bia.announce_freshness_at(dan_peer, proof.not_after + 1_000);
        assert!(
            recipients_since(&bia, mark).is_empty(),
            "vencida em `not_after` e depois dele: nada sai"
        );

        bia.announce_freshness_at(sibling, proof.not_after - 1);
        assert_eq!(
            recipients_since(&bia, mark),
            [sibling],
            "um segundo antes de vencer: sai"
        );
    }

    /// O `broadcast_freshness` marca os destinos que receberam: reconectar dentro do intervalo não gasta mais
    /// uma das 4 vagas do receptor com a mesma prova. Confere POR PEER: nenhum dos três reenvia, e a Carol (que
    /// não estava conectada no broadcast) é o controle de que o reenvio funciona neste estado.
    #[tokio::test]
    async fn a_target_of_the_broadcast_does_not_get_the_proof_again_when_it_reconnects() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            dan: (dan_peer, _),
            carol: (carol, _),
            ..
        } = fanout();
        let proof = fresh_proof(&authority_for(&bia_key), 17, &[]);
        let mark = bia.transmitted.len();
        bia.broadcast_freshness(&proof).unwrap();
        assert_eq!(
            recipients_since(&bia, mark),
            sorted(vec![sibling, ana_peer, dan_peer]),
            "controle: o broadcast chegou aos três"
        );

        let mark = bia.transmitted.len();
        for peer in [sibling, ana_peer, dan_peer] {
            bia.handle(NodeEvent::PeerDisconnected(peer));
            bia.connected.insert(peer);
            bia.announce_freshness(peer);
        }
        assert!(
            recipients_since(&bia, mark).is_empty(),
            "reconectaram dentro do intervalo: nenhum recebe de novo"
        );

        bia.connected.insert(carol);
        bia.announce_freshness(carol);
        assert_eq!(
            recipients_since(&bia, mark),
            [carol],
            "controle: a Carol recebe"
        );
    }

    // ---- P41 (m): a cifra que falha não marca o destino em `freshness_sent` ----

    /// Adiciona a `bia` um device novo de `identity` que a BIA convidou: ela é a committer (leaf 0) e a ponta
    /// crua pode mandar uma proposta `Update` que a Bia só efetiva com `commit_pending`.
    fn add_device_invited_by_bia(
        bia: &mut Chat,
        identity: &StandaloneIdentity,
    ) -> (PeerId, Conversation) {
        let device_key = DeviceKey::generate();
        let device = CryptoDevice::new(
            identity,
            &device_key.public_key(),
            &device_key.nostr_public_key(),
            1,
        )
        .unwrap();
        let mut conversation = Conversation::create(&bia.device).unwrap();
        let invite = conversation
            .invite(&device.key_package().unwrap(), &Expected::default())
            .unwrap();
        let raw = Conversation::join(&device, &invite.welcome, &Expected::default()).unwrap();
        bia.conversations.insert(device_key.peer_id(), conversation);
        (device_key.peer_id(), raw)
    }

    /// Faz a cifra da Bia para `peer` falhar de verdade: o peer manda uma proposta `Update`, a Bia a guarda sem
    /// efetivar, e com proposta pendente o openmls recusa cifrar. Confere a causa antes de devolver (um erro
    /// qualquer não prova o caminho). `commit_pending` da conversa a desfaz.
    fn make_encryption_fail(bia: &mut Chat, peer: PeerId, raw: &mut Conversation) {
        let proposal = raw.propose_rotation().unwrap();
        bia.on_mls(peer, &proposal).unwrap();
        let cause = bia
            .conversations
            .get_mut(&peer)
            .unwrap()
            .encrypt(b"oi")
            .unwrap_err();
        assert!(
            matches!(&cause, CryptoError::Mls(text) if text.contains("pending proposal")),
            "{cause:?}"
        );
    }

    /// Quantas vezes o `Chat` descartou algo de `peer` por causa da cifra recusada (proposta pendente).
    fn dropped_count_for_pending_proposal(events: &[ChatEvent], peer: PeerId) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(e, ChatEvent::Dropped { peer: p, reason }
                    if *p == peer && reason.contains("pending proposal"))
            })
            .count()
    }

    /// O `Chat` descartou algo de `peer` por causa da cifra recusada (proposta pendente)?
    fn dropped_for_pending_proposal(events: &[ChatEvent], peer: PeerId) -> bool {
        dropped_count_for_pending_proposal(events, peer) > 0
    }

    /// Reenvio da prova com a cifra falhando: nada sai, o `Chat` descarta (`Dropped`, pela causa certa) e o
    /// peer NÃO fica marcado em `freshness_sent`. Quando a cifra volta (a Bia efetiva a proposta), a conexão
    /// seguinte, dentro do intervalo de 120 s, entrega a prova. Marcado, ela ficaria barrada pelo intervalo.
    #[tokio::test]
    async fn a_proof_resend_whose_encryption_fails_does_not_block_the_next_connection() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            ..
        } = fanout();
        let (peer, mut raw) = add_device_invited_by_bia(&mut bia, &ana_key);
        bia.connected.insert(peer);
        make_encryption_fail(&mut bia, peer, &mut raw);
        emit_with_nobody_connected(&mut bia, &bia_key, 17);
        events(&mut bia);
        let mark = bia.transmitted.len();

        bia.announce_freshness(peer);

        assert!(
            recipients_since(&bia, mark).is_empty(),
            "a cifra falhou: nada saiu"
        );
        let after_failure = events(&mut bia);
        assert!(
            dropped_for_pending_proposal(&after_failure, peer),
            "{after_failure:?}"
        );

        bia.conversations
            .get_mut(&peer)
            .unwrap()
            .commit_pending()
            .unwrap();
        bia.handle(NodeEvent::PeerDisconnected(peer));
        bia.connected.insert(peer);
        bia.announce_freshness(peer);

        assert_eq!(
            recipients_since(&bia, mark),
            [peer],
            "a cifra voltou: a conexão seguinte entrega, sem esperar os 120 s"
        );
    }

    /// Mesmo no `broadcast_freshness`: o destino cuja cifra falha não é marcado, e os três que receberam
    /// continuam marcados (a Bia não os reenvia ao reconectar). O 4º destino é um 2º device da Ana, de modo
    /// que o resultado difere do da fixture (3 destinos).
    #[tokio::test]
    async fn a_broadcast_whose_encryption_fails_for_one_target_leaves_it_unmarked() {
        let Fanout {
            mut bia,
            bia_key,
            ana_key,
            sibling: (sibling, _),
            ana: (ana_peer, _),
            dan: (dan_peer, _),
            ..
        } = fanout();
        let (failing, mut raw) = add_device_invited_by_bia(&mut bia, &ana_key);
        bia.connected.insert(failing);
        make_encryption_fail(&mut bia, failing, &mut raw);
        let proof = fresh_proof(&authority_for(&bia_key), 17, &[]);
        events(&mut bia);
        let mark = bia.transmitted.len();

        bia.broadcast_freshness(&proof).unwrap();

        assert_eq!(
            recipients_since(&bia, mark),
            sorted(vec![sibling, ana_peer, dan_peer]),
            "o destino que falhou não recebeu"
        );
        let after_failure = events(&mut bia);
        assert!(
            dropped_for_pending_proposal(&after_failure, failing),
            "{after_failure:?}"
        );

        bia.conversations
            .get_mut(&failing)
            .unwrap()
            .commit_pending()
            .unwrap();
        for peer in [sibling, ana_peer, dan_peer, failing] {
            bia.handle(NodeEvent::PeerDisconnected(peer));
            bia.connected.insert(peer);
            bia.announce_freshness(peer);
        }

        assert_eq!(
            recipients_since(&bia, mark),
            sorted(vec![sibling, ana_peer, dan_peer, failing]),
            "só o que falhou recebe no reenvio; os três marcados não repetem"
        );
    }

    /// Uma prova mais velha mandada depois da nova é `NotKept` e NÃO substitui a emitida: o reenvio ao conectar
    /// manda a NOVA (prende que `emitted_freshness` só muda depois de o store aceitar). Lê a prova que saiu pelo
    /// device cru do peer.
    #[tokio::test]
    async fn an_older_proof_after_the_new_one_does_not_replace_the_one_that_is_resent() {
        let Fanout {
            mut bia,
            bia_key,
            ana: (ana_peer, mut ana_raw),
            ..
        } = fanout();
        let newer = emit_with_nobody_connected(&mut bia, &bia_key, 30);
        let older = fresh_proof(&authority_for(&bia_key), 5, &[]);
        assert!(older.issued_at < newer.issued_at);

        let result = bia.broadcast_freshness(&older).unwrap();

        assert_eq!(result, FreshnessBroadcast::NotKept);
        let mark = bia.transmitted.len();
        bia.announce_freshness(ana_peer);
        assert_eq!(
            proofs_sent_to(&bia, mark, ana_peer, &mut ana_raw),
            [newer.issued_at]
        );
    }

    /// Sem repasse (decisão do dono, 2026-12-01): uma prova que este device **recebeu** e gravou não é
    /// reenviada a ninguém; só a que ele mesmo emitiu.
    #[tokio::test]
    async fn a_stored_proof_this_device_did_not_emit_is_not_relayed() {
        let Fanout {
            mut bia,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ana: (ana_peer, _),
            ..
        } = fanout();
        let received = fresh_proof(&authority_for(&bia_key), 9, &[]);
        bia.on_mls(sibling, &freshness_wire(&mut sibling_raw, &received))
            .unwrap();
        assert_eq!(
            bia.freshness_of(&bia_key.id()).unwrap().unwrap().issued_at,
            received.issued_at,
            "a prova recebida foi gravada"
        );
        let before = sent(&bia);

        bia.announce_freshness(ana_peer);

        assert_eq!(sent(&bia), before);
    }

    /// Os gatilhos do reenvio da prova: uma mensagem recebida (o convidador só tem a primeira oportunidade
    /// depois de receber algo) e o `PeerConnected` de conversa recarregada. A avaliação conta mesmo sem prova.
    #[tokio::test]
    async fn receiving_a_message_and_connecting_both_trigger_the_proof_resend_evaluation() {
        let Fanout {
            mut bia,
            sibling: (sibling, mut sibling_raw),
            ana: (ana_peer, _),
            ..
        } = fanout();
        assert!(!bia.freshness_checked.contains(&sibling));
        let wire = sibling_raw
            .encrypt(&Message::new("oi".into(), None).encode())
            .unwrap();

        bia.on_mls(sibling, &wire).unwrap();
        assert!(bia.freshness_checked.contains(&sibling), "on_mls");

        assert!(!bia.freshness_checked.contains(&ana_peer));
        connect_peer(&mut bia, ana_peer);
        assert!(bia.freshness_checked.contains(&ana_peer), "PeerConnected");
    }

    /// Só falha de armazenamento devolve a cota; assinatura inválida e recusa de admissão gastam.
    #[test]
    fn only_a_storage_error_refunds_the_revocation_quota() {
        assert!(Chat::refunds_quota(&Error::Crypto(
            kin_crypto::Error::Storage("disco cheio".into())
        )));
        assert!(!Chat::refunds_quota(&Error::Crypto(
            kin_crypto::Error::Identity(kin_identity::Error::InvalidRevocation)
        )));
        assert!(!Chat::refunds_quota(&Error::UnauthorizedRevocation));
        assert!(!Chat::refunds_quota(&Error::RevocationRateLimited));
    }

    /// 3.5 etapa 4 (segurança): um espelho vindo de um device de OUTRA identidade é recusado. Senão
    /// um contato poderia forjar "você enviou isto" no meu histórico.
    #[tokio::test]
    async fn a_mirror_from_another_identity_is_refused() {
        let Household {
            mut bia,
            ana,
            ana_device: (ana_peer, mut ana_raw),
            ..
        } = household();
        let forged = Payload::Sent {
            to: ana,
            message: Message::new("eu disse isso".into(), None),
        };
        let wire = ana_raw.encrypt(&forged.encode()).unwrap();

        let err = bia.on_mls(ana_peer, &wire).unwrap_err();

        assert!(matches!(err, Error::UnauthorizedMirror), "{err:?}");
        assert!(events(&mut bia).is_empty());
    }

    /// Device cru de `identity` que ainda não está em nenhuma conversa, para ser adicionado por commit.
    fn outsider(identity: &StandaloneIdentity) -> CryptoDevice {
        let key = DeviceKey::generate();
        CryptoDevice::new(identity, &key.public_key(), &key.nostr_public_key(), 1).unwrap()
    }

    /// 3.5 (segurança, achado da auditoria): um commit que leva um intruso ao grupo é recusado pelo
    /// `crypto`, então o espelho que o intruso fabrique (numa época que a Bia nunca alcança) não vira
    /// `SentElsewhere`. Antes, o grupo crescia e `peers().first()` virava meu irmão.
    #[tokio::test]
    async fn an_intruders_mirror_never_shows_because_the_group_cannot_grow() {
        let (bia_key, evil_key) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&bia_key, &DeviceKey::generate());
        let (sibling, mut sibling_raw) = add_device_of(&mut bia, &bia_key);
        let evil = outsider(&evil_key);
        let added = sibling_raw
            .invite(&evil.key_package().unwrap(), &Expected::default())
            .unwrap();
        let refused = bia.on_mls(sibling, &added.commit).unwrap_err();
        assert!(
            matches!(refused, Error::Crypto(CryptoError::TooManyMembers)),
            "{refused:?}"
        );
        // O intruso também não consegue entrar pelo Welcome do grupo de 3: sem ele não há quem
        // assine um espelho forjado nesta conversa.
        assert!(matches!(
            Conversation::join(&evil, &added.welcome, &Expected::default()),
            Err(CryptoError::TooManyMembers)
        ));
        assert_eq!(bia.conversations[&sibling].peers().unwrap().len(), 1);
        assert!(
            !events(&mut bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::SentElsewhere { .. }))
        );
    }

    /// 3.5 (segurança): como o grupo não cresce, o fan-out continua indo só ao device certo, e quem
    /// tentou entrar por commit não recebe texto em claro.
    #[tokio::test]
    async fn the_fan_out_keeps_going_only_to_the_real_device_after_a_refused_growth() {
        let (ana_key, evil_key) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut bia = chat(&StandaloneIdentity::generate(), &DeviceKey::generate());
        let (ana_peer, mut ana_raw) = add_device_of(&mut bia, &ana_key);
        let evil = outsider(&evil_key);
        let added = ana_raw
            .invite(&evil.key_package().unwrap(), &Expected::default())
            .unwrap();
        assert!(bia.on_mls(ana_peer, &added.commit).is_err());

        assert_eq!(bia.devices_of(&ana_key.id()), [ana_peer]);
        bia.send_to(&ana_key.id(), "segredo", None).unwrap();
        assert_eq!(bia.queued(&ana_peer), 1);
        assert_eq!(bia.conversations[&ana_peer].peers().unwrap().len(), 1);
    }

    /// 3.5: sem caixa postal e offline, cada device vira um `Queued` (a aplicação vê os dois).
    #[tokio::test]
    async fn send_to_reports_queued_once_per_offline_device() {
        let (mut bia, ana, [(a1, _), (a2, _)], _) = bia_with_two_ana_devices_and_one_cleo();

        let id = bia.send_to(&ana, "oi", None).unwrap();

        let mut queued: Vec<_> = events(&mut bia)
            .into_iter()
            .filter_map(|e| match e {
                ChatEvent::Queued { peer, message } if message == id => Some(peer),
                _ => None,
            })
            .collect();
        queued.sort();
        let mut expected = vec![a1, a2];
        expected.sort();
        assert_eq!(queued, expected);
    }

    // ---- P30 3d-ii-b2-ii: o `Chat` derruba o par revogado ----

    /// Caixa postal que anota o que o `Chat` lhe ensina e o que manda esquecer.
    #[derive(Default)]
    struct MailboxLog {
        learned_peers: Vec<PeerId>,
        learned_relays: Vec<PeerId>,
        forgotten: Vec<PeerId>,
    }

    type SharedLog = std::sync::Arc<std::sync::Mutex<MailboxLog>>;

    struct Forgetting(SharedLog);

    impl Mailbox for Forgetting {
        fn attach(&mut self, _events: futures::channel::mpsc::UnboundedSender<MailboxEvent>) {}

        fn deposit(&mut self, _to: PeerId, _blob: Vec<u8>) -> DepositId {
            DepositId(0)
        }

        fn learn_peer(&mut self, peer: PeerId, _nostr: kin_identity::NostrPublicKey) {
            self.0.lock().unwrap().learned_peers.push(peer);
        }

        fn learn_relays(&mut self, peer: PeerId, _relays: Vec<String>) {
            self.0.lock().unwrap().learned_relays.push(peer);
        }

        fn forget_peer(&mut self, peer: PeerId) {
            self.0.lock().unwrap().forgotten.push(peer);
        }
    }

    /// A Bia aceita a Ana e tem conversa com: um device irmão, o device `ana_peer` da Ana (o que vai ser
    /// revogado) e um segundo device da Ana. `wire` é o tombstone do `ana_peer`, assinado pela Ana e
    /// entregue pelo irmão (a identidade é aceita, então vale).
    struct Revoked {
        bia: Chat,
        bia_key: StandaloneIdentity,
        ana: IdentityId,
        ana_key: StandaloneIdentity,
        ana_peer: PeerId,
        ana_raw: Conversation,
        other_ana: PeerId,
        other_raw: Conversation,
        sibling: PeerId,
        revocation: DeviceRevocation,
        wire: Vec<u8>,
    }

    fn revoked_ana() -> Revoked {
        let Household {
            mut bia,
            ana,
            ana_key,
            bia_key,
            sibling: (sibling, mut sibling_raw),
            ana_device: (ana_peer, ana_raw),
            ..
        } = household();
        let (other_ana, other_raw) = add_device_of(&mut bia, &ana_key);
        bia.trust(ana.clone()).unwrap();
        let certificate = bia.conversations[&ana_peer]
            .peer_certificates()
            .unwrap()
            .remove(0);
        let revocation = ana_key.revoke_device(&certificate, 2).unwrap();
        let wire = revocation_wire(&mut sibling_raw, &revocation);
        events(&mut bia);
        Revoked {
            bia,
            bia_key,
            ana,
            ana_key,
            ana_peer,
            ana_raw,
            other_ana,
            other_raw,
            sibling,
            revocation,
            wire,
        }
    }

    fn send_failed_ids(events: &[ChatEvent], peer: PeerId) -> Vec<MessageId> {
        events
            .iter()
            .filter_map(|e| match e {
                ChatEvent::SendFailed {
                    peer: p,
                    message: Some(id),
                    ..
                } if *p == peer => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// Chegou o tombstone de um device da Ana com quem a Bia conversa: a conversa some, o evento avisa uma
    /// vez, e nem o irmão nem o outro device da Ana são tocados.
    #[tokio::test]
    async fn a_tombstone_for_a_contact_device_drops_only_that_conversation() {
        let mut r = revoked_ana();

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        assert!(!r.bia.is_ready(&r.ana_peer));
        assert!(r.bia.is_ready(&r.other_ana) && r.bia.is_ready(&r.sibling));
        let revoked: Vec<_> = events(&mut r.bia)
            .into_iter()
            .filter(|e| matches!(e, ChatEvent::PeerRevoked { .. }))
            .collect();
        assert_eq!(
            revoked,
            [ChatEvent::PeerRevoked {
                peer: r.ana_peer,
                identity: r.ana.clone()
            }]
        );
        // `send_to` a quem a Bia ainda alcança segue valendo; o device derrubado já não conta.
        let to_ana = r.bia.send_to(&r.ana, "oi", None).unwrap();
        assert_eq!(r.bia.queued(&r.other_ana), 1);
        assert_eq!(r.bia.queued(&r.ana_peer), 0, "{to_ana:?}");
    }

    /// O mesmo tombstone repetido (já no store): a conversa que ainda existe também cai. É o que repara uma
    /// derrubada que falhou no meio (disco) na primeira vez.
    #[tokio::test]
    async fn a_tombstone_already_in_the_store_still_drops_a_conversation_that_survived() {
        let mut r = revoked_ana();
        assert!(r.bia.device.store_revocation(&r.revocation).unwrap());

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        assert!(!r.bia.is_ready(&r.ana_peer));
    }

    /// Cada mensagem que esperava na fila do device derrubado vira um `SendFailed` com o id dela, a fila
    /// esvazia, e a do outro device da Ana fica.
    #[tokio::test]
    async fn queued_messages_for_the_dropped_device_fail_one_by_one_and_the_queue_empties() {
        let mut r = revoked_ana();
        let first = r.bia.send(r.ana_peer, "um", None).unwrap();
        let second = r.bia.send(r.ana_peer, "dois", None).unwrap();
        let kept = r.bia.send(r.other_ana, "fica", None).unwrap();
        events(&mut r.bia);

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        let after = events(&mut r.bia);
        assert_eq!(send_failed_ids(&after, r.ana_peer), [first, second]);
        assert!(send_failed_ids(&after, r.other_ana).is_empty());
        assert_eq!(r.bia.queued(&r.ana_peer), 0);
        assert_eq!(r.bia.queued(&r.other_ana), 1, "{kept:?}");
    }

    /// P44: revogar um device não apaga do `pending` o envio em voo de OUTRO peer com o mesmo `MessageId`
    /// (o `send_to` põe o mesmo id na fila de cada device): sem o peer, o ack do outro não acharia a mensagem
    /// e a vaga de `in_flight` ficaria presa até reiniciar. O controle (`None`) do próprio peer revogado
    /// segue como antes (o `forget_peer` só devolve os ids das mensagens comuns).
    #[tokio::test]
    async fn dropping_a_peer_keeps_the_pending_send_of_another_peer_with_the_same_id() {
        let mut r = revoked_ana();
        let control = r.bia.node.send(r.ana_peer, Vec::new());
        r.bia.pending.insert(
            control,
            PendingSend {
                peer: r.ana_peer,
                message: None,
            },
        );
        connect_peer(&mut r.bia, r.ana_peer);
        connect_peer(&mut r.bia, r.other_ana);
        let id = r.bia.send_to(&r.ana, "oi", None).unwrap();
        let sends: Vec<(SendId, PeerId)> = r
            .bia
            .pending
            .iter()
            .filter(|(_, p)| p.message == Some(id))
            .map(|(send, p)| (*send, p.peer))
            .collect();
        assert_eq!(sends.len(), 2, "premissa: um envio em voo por device");
        assert!(r.bia.is_in_flight(&r.ana_peer, &id));
        assert!(r.bia.is_in_flight(&r.other_ana, &id));
        let dropped_send = sends.iter().find(|(_, p)| *p == r.ana_peer).unwrap().0;
        let other_send = sends.iter().find(|(_, p)| *p == r.other_ana).unwrap().0;
        events(&mut r.bia);

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        assert!(
            !r.bia.pending.contains_key(&dropped_send),
            "o envio do device revogado sai do pending"
        );
        assert_eq!(
            r.bia.pending.get(&other_send),
            Some(&PendingSend {
                peer: r.other_ana,
                message: Some(id),
            }),
            "o envio em voo do outro device foi apagado"
        );
        assert!(
            r.bia.pending.contains_key(&control),
            "o controle do device revogado saiu do pending"
        );
        // O ack do outro device ainda acha o pending, emite `Delivered` e libera a vaga da janela.
        r.bia.handle(NodeEvent::MessageDelivered {
            peer: r.other_ana,
            id: other_send,
        });
        let after = events(&mut r.bia);
        assert!(
            after.contains(&ChatEvent::Delivered {
                peer: r.other_ana,
                message: id,
            }),
            "{after:?}"
        );
        assert!(!r.bia.is_in_flight(&r.other_ana, &id));
    }

    /// Caracterização (P44, decisão do plano: preservar): um `Some(id)` do próprio peer revogado que o
    /// `forget_peer` NÃO devolveu continua no `pending`. Estado real: espelho em voo para o irmão revogado
    /// (o `forget_peer` só devolve ids de mensagens comuns); o `Some` que o `discard_queued` não limpa
    /// também cai aqui. Passa no código anterior ao P44 (a condição antiga só olhava o id, não o peer); a
    /// mutação `p.message.is_none()` o derruba.
    #[tokio::test]
    async fn dropping_a_sibling_keeps_its_mirror_send_in_pending() {
        let mut r = revoked_ana();
        connect_peer(&mut r.bia, r.sibling);
        let id = r.bia.send_to(&r.ana, "oi", None).unwrap();
        let mirror_send = r
            .bia
            .pending
            .iter()
            .find_map(|(send, p)| (p.peer == r.sibling && p.message == Some(id)).then_some(*send))
            .expect("premissa: o espelho foi enviado ao irmão");
        let certificate = r.bia.conversations[&r.sibling]
            .peer_certificates()
            .unwrap()
            .remove(0);
        let own = r.bia_key.revoke_device(&certificate, 2).unwrap();
        let wire = revocation_wire(&mut r.other_raw, &own);
        events(&mut r.bia);

        r.bia.on_mls(r.other_ana, &wire).unwrap();

        assert!(
            !r.bia.is_ready(&r.sibling),
            "premissa: o irmão foi derrubado"
        );
        assert!(
            r.bia.pending.contains_key(&mirror_send),
            "o espelho em voo do irmão revogado saiu do pending"
        );
    }

    /// Um device irmão revogado: a conversa cai e a identidade do evento é a da própria Bia. A entrada de
    /// espelho ("enviei isto à Ana") que esperava por ele some sem `SendFailed`: não é mensagem do usuário.
    #[tokio::test]
    async fn a_revoked_sibling_is_dropped_and_its_mirror_entries_fail_silently() {
        let mut r = revoked_ana();
        let certificate = r.bia.conversations[&r.sibling]
            .peer_certificates()
            .unwrap()
            .remove(0);
        let own = r.bia_key.revoke_device(&certificate, 2).unwrap();
        let mirror = Message::new("eco".into(), None);
        r.bia
            .outbox
            .enqueue_mirror(&r.sibling, &mirror, &r.ana)
            .unwrap();
        events(&mut r.bia);

        // A própria identidade é aceita sempre; quem entrega é o outro device da Ana.
        let wire = revocation_wire(&mut r.other_raw, &own);
        r.bia.on_mls(r.other_ana, &wire).unwrap();

        assert!(!r.bia.is_ready(&r.sibling));
        let after = events(&mut r.bia);
        assert!(after.contains(&ChatEvent::PeerRevoked {
            peer: r.sibling,
            identity: r.bia_key.id()
        }));
        assert!(send_failed_ids(&after, r.sibling).is_empty());
        assert_eq!(r.bia.queued(&r.sibling), 0);
    }

    /// A caixa postal é mandada esquecer o device derrubado (e só ele), e o que a Bia tinha guardado dos
    /// relays dele sai do banco. Ligar uma caixa postal nova depois não o ensina de novo.
    #[tokio::test]
    async fn the_mailbox_forgets_the_dropped_device_and_a_new_one_is_not_taught_it_again() {
        let mut r = revoked_ana();
        let log = SharedLog::default();
        r.bia.set_mailbox(Forgetting(log.clone()));
        r.bia
            .outbox
            .set_peer_relays(&r.ana_peer, &["wss://a.example".to_string()])
            .unwrap();

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        assert_eq!(log.lock().unwrap().forgotten, [r.ana_peer]);
        assert_eq!(r.bia.outbox.peer_relays(&r.ana_peer).unwrap(), None);
        let fresh = SharedLog::default();
        r.bia.set_mailbox(Forgetting(fresh.clone()));
        let fresh = fresh.lock().unwrap();
        assert!(!fresh.learned_peers.contains(&r.ana_peer));
        assert!(!fresh.learned_relays.contains(&r.ana_peer));
        assert!(fresh.learned_peers.contains(&r.other_ana), "o outro fica");
    }

    /// Um depósito da caixa postal que já estava a caminho quando o device caiu chega depois: sem conversa,
    /// vira `Dropped` e nunca uma mensagem.
    #[tokio::test]
    async fn a_late_delivery_from_the_dropped_device_is_dropped_not_shown() {
        let mut r = revoked_ana();
        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        events(&mut r.bia);
        let late = Envelope::Mls(wire(&mut r.ana_raw, "tarde")).encode();

        r.bia.handle_mailbox(MailboxEvent::Retrieved {
            from: r.ana_peer,
            blob: late,
        });

        let after = events(&mut r.bia);
        assert!(received_texts(&after).is_empty());
        assert!(
            after
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == r.ana_peer))
        );
    }

    /// A memória por Peer ID do device derrubado some (inclusive o que esperava o handshake), a do outro
    /// device fica, e a conexão de rede continua marcada: o `Node` não desconecta.
    #[tokio::test]
    async fn the_per_peer_memory_of_the_dropped_device_is_cleared_and_the_other_kept() {
        let mut r = revoked_ana();
        let (gone, kept) = (r.ana_peer, r.other_ana);
        for (n, peer) in [gone, kept].into_iter().enumerate() {
            r.bia.connected.insert(peer);
            r.bia.expected.insert(peer, r.ana.clone());
            r.bia.future.insert(peer, vec![vec![1]]);
            r.bia.announced.insert(peer);
            r.bia.devices_announced.insert(peer);
            r.bia.lists_acted.insert(peer);
            r.bia
                .in_flight
                .entry(peer)
                .or_default()
                .insert(MessageId::from_bytes([9; 16]));
            r.bia.contact_devices.insert(peer, invite_for(&r.ana_key));
            r.bia.household.insert(peer, invite_for(&r.bia_key));
            r.bia.history_requested.insert(peer);
            r.bia.history_sessions.insert(peer, 1);
            r.bia
                .depositing
                .insert(DepositId(n as u64), (peer, MessageId::from_bytes([9; 16])));
        }

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        let bia = &r.bia;
        assert!(!bia.expected.contains_key(&gone) && bia.expected.contains_key(&kept));
        assert!(!bia.future.contains_key(&gone) && bia.future.contains_key(&kept));
        assert!(!bia.announced.contains(&gone) && bia.announced.contains(&kept));
        assert!(!bia.devices_announced.contains(&gone) && bia.devices_announced.contains(&kept));
        assert!(!bia.lists_acted.contains(&gone) && bia.lists_acted.contains(&kept));
        assert!(!bia.in_flight.contains_key(&gone) && bia.in_flight.contains_key(&kept));
        assert!(
            !bia.contact_devices.contains_key(&gone) && bia.contact_devices.contains_key(&kept)
        );
        assert!(!bia.household.contains_key(&gone) && bia.household.contains_key(&kept));
        assert!(!bia.history_requested.contains(&gone) && bia.history_requested.contains(&kept));
        assert!(
            !bia.history_sessions.contains_key(&gone) && bia.history_sessions.contains_key(&kept)
        );
        assert!(bia.depositing.values().all(|(peer, _)| *peer != gone));
        assert!(bia.depositing.values().any(|(peer, _)| *peer == kept));
        assert!(bia.connected.contains(&gone), "a rede não é fechada");
    }

    /// Um tombstone de um device que a Bia não tem em nenhuma conversa não derruba ninguém e não avisa.
    #[tokio::test]
    async fn a_tombstone_for_a_device_in_no_conversation_drops_nobody() {
        let mut r = revoked_ana();
        let (revocation, _) = revocation_by(&r.ana_key);

        r.bia
            .on_mls(r.other_ana, &revocation_wire(&mut r.other_raw, &revocation))
            .unwrap();

        assert!(r.bia.is_ready(&r.ana_peer) && r.bia.is_ready(&r.other_ana));
        assert!(
            !events(&mut r.bia)
                .iter()
                .any(|e| matches!(e, ChatEvent::PeerRevoked { .. }))
        );
    }

    /// Auditoria b2-ii, I1: revogar pelo meu próprio `broadcast_revocation` (o caminho de "meu device foi
    /// roubado") também derruba a conversa com o device revogado, e só com ele.
    #[tokio::test]
    async fn broadcasting_a_tombstone_also_drops_the_conversation_with_the_revoked_device() {
        let mut r = revoked_ana();

        r.bia.broadcast_revocation(&r.revocation).unwrap();

        assert!(!r.bia.is_ready(&r.ana_peer));
        assert!(r.bia.is_ready(&r.other_ana) && r.bia.is_ready(&r.sibling));
        assert!(events(&mut r.bia).contains(&ChatEvent::PeerRevoked {
            peer: r.ana_peer,
            identity: r.ana.clone()
        }));
    }

    /// Auditoria b2-ii, I2: se a fila não pôde ser apagada, a conversa **fica** (é o que a varredura
    /// reencontra), nada é esquecido na caixa postal, a fila continua inteira e o aviso é `Dropped`, não
    /// `PeerRevoked` (que diria "apagado" sem ser verdade).
    #[tokio::test]
    async fn when_the_queue_cannot_be_cleared_the_conversation_stays_and_nothing_is_announced() {
        let mut r = revoked_ana();
        let log = SharedLog::default();
        r.bia.set_mailbox(Forgetting(log.clone()));
        r.bia.send(r.ana_peer, "fica", None).unwrap();
        events(&mut r.bia);
        r.bia.outbox.run_sql("DROP TABLE kin_history_cursor;");

        r.bia.on_mls(r.sibling, &r.wire).unwrap();

        assert!(
            r.bia.is_ready(&r.ana_peer),
            "a conversa é o ponto de reparo"
        );
        assert_eq!(r.bia.queued(&r.ana_peer), 1, "a transação desfez tudo");
        assert!(log.lock().unwrap().forgotten.is_empty());
        let after = events(&mut r.bia);
        assert!(
            !after
                .iter()
                .any(|e| matches!(e, ChatEvent::PeerRevoked { .. }))
        );
        assert!(
            after
                .iter()
                .any(|e| matches!(e, ChatEvent::Dropped { peer, .. } if *peer == r.ana_peer))
        );
    }

    /// Auditoria b2-ii, I2: consertado o banco, a varredura (a que a reabertura da 3d-ii-c também usa)
    /// termina o que falhou: a conversa cai, a fila falha por mensagem e `PeerRevoked` chega uma vez.
    #[tokio::test]
    async fn a_later_sweep_finishes_a_drop_that_failed() {
        let mut r = revoked_ana();
        let id = r.bia.send(r.ana_peer, "fica", None).unwrap();
        r.bia.outbox.run_sql("DROP TABLE kin_history_cursor;");
        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        events(&mut r.bia);
        r.bia.outbox.run_sql(
            "CREATE TABLE kin_history_cursor (peer TEXT PRIMARY KEY, cursor INTEGER NOT NULL);",
        );

        r.bia.drop_revoked_peers();

        assert!(!r.bia.is_ready(&r.ana_peer));
        let after = events(&mut r.bia);
        assert_eq!(send_failed_ids(&after, r.ana_peer), [id]);
        assert_eq!(
            after
                .iter()
                .filter(|e| matches!(e, ChatEvent::PeerRevoked { .. }))
                .count(),
            1
        );
    }

    /// Auditoria b2-ii, I3: um `Welcome` em voo que falha depois do drop não é reenviado ao revogado
    /// (o grupo já foi apagado). Sem conversa, só o `Hello` e o `KeyPackage` voltam a sair.
    #[tokio::test]
    async fn a_welcome_is_not_resent_when_there_is_no_conversation() {
        let mut r = revoked_ana();
        r.bia.on_mls(r.sibling, &r.wire).unwrap();
        r.bia.connected.insert(r.ana_peer);
        let before = r.bia.pending.len();

        r.bia
            .resend_handshake(r.ana_peer, Envelope::Welcome(vec![1, 2, 3]));

        assert_eq!(r.bia.pending.len(), before, "nada foi transmitido");
        assert!(r.bia.handshake_retries.is_empty());
        r.bia
            .resend_handshake(r.ana_peer, Envelope::Hello(None, None, None));
        assert!(
            !r.bia.handshake_retries.is_empty(),
            "o Hello continua saindo"
        );
    }

    /// O device revogado não volta pelo handshake: o `KeyPackage` dele é recusado e nenhuma conversa nasce.
    #[tokio::test]
    async fn a_revoked_device_cannot_restart_a_conversation_with_a_key_package() {
        let mut r = revoked_ana();
        let key = loop {
            let key = DeviceKey::generate();
            if key.peer_id() >= r.bia.peer_id() {
                break key;
            }
        };
        let device =
            CryptoDevice::new(&r.ana_key, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
        let revocation = r.ana_key.revoke_device(device.certificate(), 2).unwrap();
        r.bia.device.store_revocation(&revocation).unwrap();

        let result = r
            .bia
            .on_key_package(key.peer_id(), &device.key_package().unwrap());

        assert!(result.is_err());
        assert!(!r.bia.is_ready(&key.peer_id()));
    }
}
