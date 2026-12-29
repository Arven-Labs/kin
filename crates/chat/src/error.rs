use kin_transport::PeerId;

/// O custo de apagar a prova de frescor guardada (P41 a, `/forget-proof`), dito igual em todos os textos que
/// citam o comando (o erro de envio, os avisos de bloqueio e a resposta do comando, na CLI). Sem linha guardada
/// não há rank a vencer, então a próxima prova válida grava, também a de uma autoridade que a identidade já
/// trocou, **mesmo recém-emitida** por quem ainda tenha a chave antiga (`verify_at` só exige que não esteja
/// vencida; ADR 0048, linha 55), e ela pode voltar a ganhar da prova nova do primário no rank.
pub const FORGET_PROOF_COST: &str = "até chegar uma prova nova o frescor dela não é conferido, e uma prova de uma autoridade que ela já \
     trocou volta a ser aceita, mesmo recém-emitida por quem ainda tenha a chave antiga, e pode voltar a ganhar \
     da prova nova do primário no rank";

/// Erros do crate `chat`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("criptografia: {0}")]
    Crypto(#[from] kin_crypto::Error),
    #[error("transporte: {0}")]
    Transport(#[from] kin_transport::Error),
    /// Ainda não há conversa E2EE com o peer (o handshake não terminou ou ele não está conectado).
    #[error("sem conversa com o peer {0}")]
    NoConversation(PeerId),
    /// `Chat::open` falhou numa etapa da conversa com `peer`: ler a conversa e conferir o rótulo, esquecer o
    /// rótulo que não carrega ou não bate (P31 ax), gravar o trinco do regime (backfill), consultar os stores
    /// de tombstones e do trinco (varredura) ou derrubá-la; o texto não diz qual, a causa em `source` diz (P31
    /// ay). Só a abertura embrulha: a varredura também roda em execução, e `on_mls` e `drop_message` devolvem o
    /// erro cru. **Limites:** quando o store é global (tombstones, trinco), o peer citado é o primeiro que a
    /// varredura ou o backfill devolveu (ordem de `HashMap`), não o único afetado; no rótulo que não bate com
    /// o grupo, o `peer` é o do rótulo, não o da conversa; os outros erros se perdem.
    #[error("falha ao abrir a conversa com o peer {peer}: {source}")]
    OpenConversation { peer: PeerId, source: Box<Error> },
    /// Nenhum device conhecido dessa identidade tem conversa pronta (`Chat::send_to`).
    #[error("sem conversa com a identidade {0}")]
    UnknownIdentity(String),
    /// Lista de devices anunciada por um device que tem um item de outra identidade (3.5).
    #[error("lista de devices recusada: {0}")]
    InvalidDeviceList(String),
    /// Um espelho "enviei isto" (`Payload::Sent`) veio de um device que não é da minha identidade.
    #[error("espelho recusado: o remetente não é um device desta identidade")]
    UnauthorizedMirror,
    /// Um pedido ou uma página de histórico (`HistoryRequest`/`HistoryChunk`) veio de um device que não é
    /// da minha identidade, ou uma página chegou sem eu ter pedido.
    #[error("histórico recusado: não é de um device desta identidade, ou não foi pedido")]
    UnauthorizedHistory,
    /// Um tombstone de device (`Payload::Revocation`) de uma identidade que não é a minha nem aceitei
    /// (`trust`/`accept`): não grava. Ter conversa não basta, pois um estranho que conecta ganha uma.
    #[error("revogação recusada: identidade não aceita")]
    UnauthorizedRevocation,
    /// Tombstones demais na janela (por peer ou no total); o excedente é descartado. **Não há reenvio
    /// nesta fatia** (3c-ii): quem precisa da revogação depende de o remetente reenviá-la.
    #[error("revogação descartada: limite de taxa")]
    RevocationRateLimited,
    /// Uma prova de frescor (`Payload::Freshness`) de uma identidade que não é a minha nem aceitei: não
    /// grava (P30, 4c; mesma regra do tombstone).
    #[error("prova de frescor recusada: identidade não aceita")]
    UnauthorizedFreshness,
    /// Uma prova de frescor chegou de um device que não é da identidade da prova (P30 4f, restrição do
    /// remetente): não grava. Sem isto, quem guarda uma prova antiga genuína de X a entregaria a quem não
    /// guarda nenhuma, e X passaria de "ausente" para barrado.
    #[error("prova de frescor recusada: o remetente não é um device da identidade da prova")]
    FreshnessNotFromIdentity,
    /// Provas de frescor demais deste peer na janela; o excedente é descartado.
    #[error("prova de frescor descartada: limite de taxa")]
    FreshnessRateLimited,
    /// Envio recusado (P30 4f): a prova de frescor que guardo da identidade (base58) venceu pelo relógio deste
    /// computador. Nada foi gravado nem enfileirado. Volta quando uma prova nova dessa identidade for gravada ou
    /// quando a pessoa apaga a guardada (`Chat::forget_freshness`, `/forget-proof` na CLI). Quem só envia nunca
    /// vê o aviso do descarte, só este erro: por isso ele cita o comando e o custo, sem remeter a outro texto.
    #[error(
        "a prova de frescor de {0} que guardo venceu: envio recusado enquanto ela estiver vencida; chega uma prova nova, ou `/forget-proof {0}` a apaga. Custo de apagar: {cost}",
        cost = FORGET_PROOF_COST
    )]
    FreshnessExpired(String),
    /// A sincronização de histórico com um irmão passou do teto de linhas por sessão ou não avança (o
    /// irmão devolve o mesmo cursor sem terminar): parada para não encher o disco nem girar sem fim.
    #[error("sincronização de histórico interrompida: {0}")]
    HistoryLimit(&'static str),
    /// Link de convite ilegível, adulterado (assinatura inválida) ou de versão desconhecida; ou um
    /// convite para si mesmo.
    #[error("convite inválido")]
    InvalidInvite,
    /// Link de convite íntegro, mas com a validade vencida (P18, ADR 0033).
    #[error("convite vencido")]
    ExpiredInvite,
    /// `Chat::accept` de um convite cujo device tem tombstone gravado neste device (P31 B1): nada é
    /// confiado, guardado nem discado. Vale para este device (qualquer link futuro dele também é recusado):
    /// outro link da mesma pessoa, de um device sem tombstone, é aceito.
    #[error("convite de um device revogado")]
    RevokedInvite,
    /// Já há convites vivos demais (P18, ADR 0039): revogue um ou espere vencer.
    #[error("convites vivos demais")]
    TooManyInvites,
    /// `Chat::untrust` ou `Chat::forget_freshness` da minha própria identidade: os meus devices são família,
    /// não contatos. O texto vale para o `untrust`; a CLI dá ao `/forget-proof` a resposta própria.
    #[error("não dá para desconfiar da própria identidade")]
    OwnIdentity,
    /// Bytes que não seguem o formato do Kin.
    #[error("mensagem malformada")]
    Malformed,
    /// Lista de relays anunciada por um contato que não passa na validação.
    #[error("lista de relays recusada: {0}")]
    InvalidRelayList(String),
    /// Falha no banco da outbox.
    #[error("armazenamento: {0}")]
    Storage(String),
}

impl Error {
    pub(crate) fn storage(e: impl std::fmt::Display) -> Self {
        Self::Storage(e.to_string())
    }

    /// Para `map_err` na abertura: embrulha o erro com o peer da conversa que o causou.
    pub(crate) fn while_opening<E: Into<Error>>(peer: PeerId) -> impl FnOnce(E) -> Error {
        move |source| Error::OpenConversation {
            peer,
            source: Box::new(source.into()),
        }
    }
}
