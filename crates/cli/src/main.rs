//! CLI de desenvolvimento: sobe um nó Kin e conversa 1:1 pelo terminal.
//!
//! ```text
//! kin [--data-dir DIR] [--passphrase-file ARQ | --keyring | --no-passphrase] [--protect]
//!     [--listen ADDR] [--dial ADDR] [--accept LINK] [--relay ADDR]...
//!     [--relay-count N] [--external-addr ADDR]... [--nostr-relay URL]... [--no-nostr] [--no-mdns]
//! kin keyring save|forget [--data-dir DIR] [--passphrase-file ARQ]   (senha no keyring do SO, ADR 0047)
//! kin --serve-relay [--listen ADDR] [--external-addr ADDR]... [--relay-max-bytes N]
//!     [--relay-max-circuits N]
//! ```
//!
//! Atrás de NAT, `--relay ADDR` (que termina em `/p2p/<relay>`) reserva um lugar no relay e imprime o
//! endereço de circuito que o outro lado deve passar a `--dial`. `--serve-relay` sobe só um relay
//! (sem chat). `/invite` imprime o seu link de convite (e um QR) e `--accept LINK` / `/accept LINK`
//! abre o de outra pessoa: o link prova quem é e por onde alcançá-la. Na LAN, duas instâncias se acham sozinhas via mDNS.
//! A caixa postal Nostr fica sempre ligada: mensagens para quem está offline são depositadas nos relays e
//! buscadas ao voltar (só com conversa já fechada). Os relays vêm de `--nostr-relay URL` (`wss://...`;
//! `ws://` só para o próprio computador; repetível), senão de `<data-dir>/relays.txt` (uma URL por linha,
//! `#` comenta), senão do padrão embutido. `--no-nostr` desliga a caixa postal.
//! O link do `/invite` é de **uso único** (P18, ADR 0039): `/invites` lista os vivos (id e tempo restante) e
//! `/revoke-invite ID` cancela um antes do uso (`/revoke` é outra coisa: revoga um device).
//! O link leva **só endereços de circuito de relay** (P18 b): não revela o seu IP. `/invite --direct`
//! inclui também o IP direto (`--external-addr`, escuta global).
//! **Portão de admissão, fechado por padrão** (P18 PR 3b): quem não é conhecido só abre conversa se
//! apresentar o token de um convite seu. Conhecido é quem já tem conversa, quem eu aceitei por link, quem
//! eu disquei com `--dial` **com o Peer ID** (`/p2p/<id>`; sem ele ninguém é admitido) e os devices de uma
//! identidade minha ou aceita por `/trust`. `--open-admission` abre mão do portão. Dois devices que só se
//! acharam por mDNS não passam sozinhos: usam `--dial` com Peer ID ou um link.
//! `--require-approval` (P18 d, só com o portão fechado) segura quem chega com um link vivo como pedido
//! pendente: `/allow PEER` abre a conversa e `/deny PEER` recusa **sem revogar o link** (para isso,
//! `/revoke-invite`). PEER é o Peer ID inteiro ou um prefixo único de 12+ caracteres; sem ele, lista os pedidos e não age.
//! `/trust [prefixo]` aceita o contato da conversa atual (ou a identidade vista que começa com o
//! prefixo): sem isso quem convidou não processa a lista de devices dele. A escolha é gravada.
//! `/untrust [prefixo]` desfaz: o contato deixa de receber o meu anúncio e a sua lista de devices
//! deixa de valer (um irmão que o repasse não o faz voltar); a conversa e as mensagens seguem.
//! `/proofs` mostra, por identidade vista nesta execução e a sua, a idade da prova de frescor guardada (emitida há,
//! vence em, ou venceu há): é o instrumento para medir quanto tempo os primários ficam fora do ar (P41). Só leitura.
//! `/forget-proof <prefixo>` apaga a prova de frescor que guardo da identidade (P41 a): sai do bloqueio da prova
//! vencida sem esperar uma prova nova. O prefixo é obrigatório (sem ele só explica o uso). Custo: até chegar uma
//! prova nova, o frescor dela não é conferido, e uma prova de uma autoridade que ela já trocou volta a ser aceita.
//! Recusado para a minha própria identidade.
//! No primário (diretório com `authority.key`): `kin pair answer` registra cada certificado emitido em
//! `issued/`; `/devices` lista esses devices (ativo, revogado, conectado) e `/revoke PREFIXO` mostra qual
//! é, e `/revoke PREFIXO confirmo` o revoga (tombstone assinado pela autoridade, enviado a quem aceita a
//! identidade; ADR 0034). Não revoga o device do próprio primário. O primário também emite a **prova de
//! frescor** da identidade (ADR 0048): ao subir e depois que passa 1 dia (relógio de parede, conferido a cada
//! 10 min), válida por 7 dias, com o resumo dos tombstones; `/freshness` a reemite na hora (no máximo um a
//! cada 15 s) e um `/revoke` bem-sucedido a reemite sozinho, para o resumo contar o tombstone novo. Só o
//! primário emite (nos demais, `/freshness` diz isso). Todo device avisa (a cada 10 min, uma vez por estado)
//! quando a prova que guarda de uma identidade vista nesta execução venceu ou diz que falta um tombstone
//! (P30 4e). **Prova vencida de um contato (P30 4f):** descarta o que ele manda e recusa o que se envia a ele
//! (nada é apagado); a identidade própria nunca é barrada, então o aviso dela só avisa.
//! Device pareado sem copiar a mestra: `kin pair request/answer/accept` (ADR 0020) e depois `kin --data-dir DIR`
//! normal; o diretório com `primary.id` abre como device da identidade do primário (ADR 0021).
//! O `/pair` antigo (copiar a chave mestra por `kin://pair/...` e `--pair`) foi **removido** (ADR 0035): a CLI no modo
//! `Master` (mestra neste device, v3) avisa e mostra o roteiro de migração para a identidade nova; `/pair` imprime o mesmo
//! caminho (`kin cold init` + `kin pair`). A trava de envio continua barrando um `kin://pair/` colado por engano.
//! Linhas digitadas vão à identidade da conversa atual (a todos os devices dela) e são espelhadas
//! nos meus outros devices (`eu → ...`);
//! `/history [prefixo] [N]` mostra as últimas N linhas (padrão 20, teto 200) do histórico local com a
//! conversa atual (ou a identidade que começa com o prefixo), inclusive o que um irmão sincronizou;
//! `/r <id> texto` responde à mensagem `<id>` (thread); `/quit` sai.

use std::path::{Path, PathBuf};

mod cold;
mod devices;
mod freshness;
mod keys;
mod os_keyring;
mod pair;
mod passwd;

use kin_chat::nostr::{NostrMailbox, RelaySource, resolve_relays};
use kin_chat::{
    Chat, ChatEvent, DEFAULT_INVITE_TTL, Error, HistoryEntry, Invite, LiveInvite, Message,
    MessageId,
};
use kin_identity::{DeviceKey, IdentityId};
use kin_transport::{Multiaddr, Node, NodeConfig, NodeEvent, PeerId, RelayLimits};
use tokio::io::{AsyncBufReadExt, BufReader};

struct Args {
    keys: keys::KeyOptions,
    data_dir: PathBuf,
    listen: Option<Multiaddr>,
    dial: Option<Multiaddr>,
    accept: Option<String>,
    relays: Vec<Multiaddr>,
    relay_count: Option<usize>,
    external_addrs: Vec<Multiaddr>,
    nostr_relays: Vec<String>,
    no_nostr: bool,
    serve_relay: bool,
    relay_limits: RelayLimits,
    mdns: bool,
    /// `--open-admission`: abre mão do portão (P18 PR 3b, ADR 0039). Sem ela, só abre conversa quem é
    /// conhecido (conversa, convite aceito, `--dial` com Peer ID, identidade minha ou aceita) ou apresenta
    /// o token de um convite meu.
    open_admission: bool,
    /// `--require-approval` (P18 d, ADR 0039): quem chega com um token vivo vira pedido pendente até `/allow`.
    /// Só vale com o portão fechado: com `--open-admission` é erro de uso.
    require_approval: bool,
    /// `--history-limit N` (P26a a, ADR 0010): `None` = flag ausente (vale o padrão do motor, 10 000);
    /// `Some(None)` = `0`, sem teto; `Some(Some(n))` = teto de `n` linhas por contato.
    history_limit: Option<Option<std::num::NonZeroUsize>>,
}

/// Valor de `--history-limit`: `0` = sem teto, `N > 0` = teto; qualquer outra coisa é erro de uso.
fn parse_history_limit(text: &str) -> Result<Option<std::num::NonZeroUsize>, String> {
    text.parse::<usize>()
        .map(std::num::NonZeroUsize::new)
        .map_err(|_| {
            format!("--history-limit precisa de um número inteiro (0 = sem teto), recebi {text:?}")
        })
}

/// Aviso de partida do teto escolhido por `--history-limit`: a poda é destrutiva e sem volta (ADR 0010), e
/// só quem passou o flag a vê (sem o flag vale o padrão do motor e a partida não diz nada).
fn history_limit_notice(limit: Option<std::num::NonZeroUsize>) -> String {
    match limit {
        Some(n) => format!(
            "histórico: teto de {n} linhas por contato (as mais antigas são apagadas ao passar, sem volta)"
        ),
        None => "histórico: sem teto (o banco cresce sem limite)".to_string(),
    }
}

/// Liga `--history-limit` ao motor na partida (P26a a): só com o flag (`Some`) troca o teto e avisa;
/// sem ele (`None`) não toca no motor, e vale o padrão dele (10 000 linhas por contato).
fn apply_history_limit(chat: &mut Chat, flag: Option<Option<std::num::NonZeroUsize>>) {
    if let Some(limit) = flag {
        chat.set_history_limit(limit);
        eprintln!("{}", history_limit_notice(limit));
    }
}

/// Liga os flags de partida ao `Chat` já aberto (admissão e teto do histórico). Fica fora do `main`
/// para os testes enxergarem a ligação (P26a, M8b).
fn configure_chat(chat: &mut Chat, args: &Args) {
    chat.set_require_invite(!args.open_admission);
    chat.set_require_approval(args.require_approval);
    apply_history_limit(chat, args.history_limit);
}

/// O aviso de conversa refeita (P16, auditoria do PR #254, médio 3). O sinal "o outro lado perdeu o estado"
/// não é verificável (quem tem as chaves de identidade o produz igual), então o aviso diz **quem** e pede
/// a confirmação por outro canal.
fn reset_notice(peer: &str, identity: &str) -> String {
    format!(
        "(conversa com {peer} refeita: a identidade {identity} disse que perdeu o estado da conversa; \
         se você não esperava isso, confirme por outro canal que é ela mesma; \
         mensagens que enviei sem ela perceber podem ter sido perdidas)"
    )
}

/// P34: o portão fechado recusou `peer`. Só local (nada vai ao peer): diz **quem** e os caminhos para admitir.
fn not_admitted_notice(peer: &str) -> String {
    format!(
        "(peer {peer} conectou e não admitido: o portão está fechado; para abrir conversa mande a ele um /invite \
         meu, use /accept com o link dele, ou --dial com o Peer ID (/p2p/<id>); --open-admission abre o portão)"
    )
}

/// P41 (a): uma prova de frescor de `identity` recebida de `peer` foi ignorada por ter rank menor que a
/// guardada. Só o fato e a causa possível; **sem conselho**: como corrigir (por exemplo, uma rotação de
/// autoridade feita com o relógio atrasado) não foi verificado no código (`cold.rs` não trata o relógio).
/// O aviso é um **evento**, não estado: sai uma vez por conexão e por peer (a marca só some ao desconectar,
/// mesmo que o peer mande depois uma prova de rank maior), e só para quando a guardada some (`/forget-proof`:
/// a menor passa a gravar; volta se uma de rank maior for entregue de novo). O texto **não cita**
/// `/forget-proof`: o evento sai também com a guardada ainda válida, onde apagá-la só tira a defesa de rank; a
/// saída vem nos avisos de bloqueio, quando a guardada já venceu (P41 a). Limites conhecidos: um
/// contato que reenvia uma prova antiga e ainda válida (ele a recebeu legitimamente) também o dispara, com
/// "recebida de" o peer que só a reenviou; e a marca é por peer, não por identidade.
fn freshness_not_kept_notice(peer: &str, identity: &str) -> String {
    format!(
        "(prova de frescor de {identity} recebida de {peer} ignorada: já guardo uma prova mais nova dessa \
         identidade, de rank maior: autoridade com `created_at` maior, ou emitida depois)"
    )
}

/// P41 (s): a prova de `identity` recebida de `peer` foi gravada por cima de uma linha inválida ou
/// ilegível do banco (corrompida, ou de um formato que este binário não lê, ou que decodifica mas não
/// passa em `verify()`/no dono, P31 bb). Diz o limite: não deu para confiar no que havia.
fn freshness_row_replaced_notice(peer: &str, identity: &str) -> String {
    format!(
        "(prova de frescor de {identity} recebida de {peer} gravada por cima de uma linha inválida ou ilegível do banco; \
         não dá para saber se a anterior era mais nova)"
    )
}

/// Em que modo de admissão o kin subiu (auditoria do PR 3b, baixo 1): o portão fechado recusa estranhos
/// em silêncio, então o usuário precisa saber que ele está ligado, ou desligado.
fn admission_notice(open_admission: bool) -> &'static str {
    if open_admission {
        "aviso: admissão aberta (--open-admission): qualquer peer que conectar abre conversa"
    } else {
        "admissão: fechada; abre conversa quem tem conversa, convite seu, --dial com Peer ID ou identidade aceita (--open-admission abre)"
    }
}

// ---- aprovação do convidante (P18 d, ADR 0039) ----

/// Menor prefixo de Peer ID aceito por `/allow` e `/deny`. Todo Peer ID ed25519 começa por `12D3KooW`
/// (8 caracteres), então um prefixo menor que isto não distingue ninguém e abriria espaço para um
/// Peer ID forçado a casar (auditoria do PR #278, M1).
const MIN_REQUEST_PREFIX: usize = 12;

/// Qual pedido pendente o `/allow` ou `/deny` atinge: `Ok(peer)` ou o texto a imprimir. **Sempre exige o
/// Peer ID** (inteiro ou prefixo de pelo menos [`MIN_REQUEST_PREFIX`] caracteres que só um pedido tem):
/// agir "no único pedido" aprovaria quem estivesse pendente na hora de digitar, e não quem o dono viu no
/// aviso (o pedido some se a conexão cai, e outro portador do link pode ocupar o lugar). Sem pedido, sem
/// argumento, prefixo curto, ambíguo ou desconhecido: lista os pedidos e não age.
fn pick_request(prefix: &str, pending: &[(PeerId, IdentityId)]) -> Result<PeerId, String> {
    if pending.is_empty() {
        return Err("(nenhum pedido de entrada pendente)".to_string());
    }
    if prefix.len() >= MIN_REQUEST_PREFIX {
        let mut matching = pending
            .iter()
            .filter(|(peer, _)| peer.to_string().starts_with(prefix));
        if let (Some((peer, _)), None) = (matching.next(), matching.next()) {
            return Ok(*peer);
        }
    }
    let listing = pending
        .iter()
        .map(|(peer, identity)| format!("  {peer} (identidade {})", identity.to_base58()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!(
        "(pedidos de entrada pendentes; informe o Peer ID inteiro ou um prefixo único de pelo menos {MIN_REQUEST_PREFIX} caracteres)\n{listing}"
    ))
}

/// Resposta de `/allow` a partir do resultado de `Chat::approve`.
fn allow_reply(peer: &str, result: Result<bool, Error>) -> String {
    match result {
        Ok(true) => format!("{peer} aprovado: retomando a conversa"),
        Ok(false) => format!(
            "(sem pedido pendente de {peer}, ou o convite dele já não vale (gasto ou revogado): nada foi aprovado)"
        ),
        Err(e) => format!("(não deu para aprovar {peer}: {e})"),
    }
}

/// Resposta de `/deny` a partir do resultado de `Chat::deny`. O link segue vivo: quem quer encerrá-lo usa
/// `/revoke-invite` (decisão do dono, 2026-11-21).
fn deny_reply(peer: &str, denied: bool) -> String {
    if denied {
        format!(
            "{peer} negado: sem conversa; o link segue vivo (/revoke-invite ID o cancela, veja os ids com /invites)"
        )
    } else {
        format!("(nenhum pedido pendente de {peer})")
    }
}

/// Aviso de partida quando a aprovação está ligada.
fn approval_notice() -> &'static str {
    "aprovação: ligada (--require-approval); quem chegar com um convite meu espera o meu /allow ou /deny"
}

/// Aviso de um pedido de entrada novo (`ChatEvent::AdmissionRequested`): quem (peer e identidade que ele
/// apresentou) e como responder.
fn admission_requested_notice(peer: &str, identity: &str) -> String {
    format!(
        "(pedido de entrada de {peer}, identidade {identity} (apresentada pelo próprio peer, não verificada: \
         quem tiver o link gera uma; só aprove se você espera esta pessoa agora): /allow {peer} abre a conversa, \
         /deny {peer} recusa; o link segue vivo se você negar)"
    )
}

fn parse_args() -> Result<Args, String> {
    parse_from(
        std::env::args().skip(1),
        std::env::var("KIN_PASSPHRASE_FILE").ok(),
    )
}

/// `env_passphrase_file`: valor de `KIN_PASSPHRASE_FILE` (vazio conta como ausente). A flag
/// `--passphrase-file` vence a variável, e `--no-passphrase` a ignora.
fn parse_from(
    argv: impl IntoIterator<Item = String>,
    env_passphrase_file: Option<String>,
) -> Result<Args, String> {
    let mut args = Args {
        keys: keys::KeyOptions::default(),
        data_dir: PathBuf::from(".kin"),
        listen: None,
        dial: None,
        accept: None,
        relays: Vec::new(),
        relay_count: None,
        external_addrs: Vec::new(),
        nostr_relays: Vec::new(),
        no_nostr: false,
        serve_relay: false,
        relay_limits: RelayLimits::default(),
        mdns: true,
        open_admission: false,
        require_approval: false,
        history_limit: None,
    };
    let mut it = argv.into_iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} precisa de um valor"));
        match flag.as_str() {
            "--data-dir" => args.data_dir = value()?.into(),
            "--listen" => args.listen = Some(value()?.parse().map_err(|e| format!("{e}"))?),
            "--dial" => args.dial = Some(value()?.parse().map_err(|e| format!("{e}"))?),
            "--accept" => args.accept = Some(value()?),
            "--passphrase-file" => args.keys.passphrase_file = Some(value()?.into()),
            "--protect" => args.keys.protect = true,
            "--no-passphrase" => args.keys.no_passphrase = true,
            "--keyring" => args.keys.keyring = true,
            "--relay-count" => {
                args.relay_count = Some(value()?.parse().map_err(|e| format!("{e}"))?);
            }
            "--relay" => args
                .relays
                .push(value()?.parse().map_err(|e| format!("{e}"))?),
            "--external-addr" => args
                .external_addrs
                .push(value()?.parse().map_err(|e| format!("{e}"))?),
            "--nostr-relay" => args.nostr_relays.push(value()?),
            "--no-nostr" => args.no_nostr = true,
            "--serve-relay" => args.serve_relay = true,
            "--relay-max-bytes" => {
                args.relay_limits.max_circuit_bytes =
                    value()?.parse().map_err(|e| format!("{e}"))?;
            }
            "--relay-max-circuits" => {
                args.relay_limits.max_circuits = value()?.parse().map_err(|e| format!("{e}"))?;
            }
            "--no-mdns" => args.mdns = false,
            "--open-admission" => args.open_admission = true,
            "--require-approval" => args.require_approval = true,
            "--history-limit" => args.history_limit = Some(parse_history_limit(&value()?)?),
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    // A biblioteca ignora a aprovação com o portão aberto; aqui seria falsa sensação de proteção.
    if args.require_approval && args.open_admission {
        return Err(
            "--require-approval não vale com --open-admission (a aprovação só existe com o portão fechado)"
                .to_string(),
        );
    }
    // O relay retorna em `main` antes de tudo que é do chat (rede, descoberta, portão, histórico): esses
    // flags seriam aceitos e ignorados em silêncio. O erro nomeia todos, para tirar de uma vez.
    if args.serve_relay {
        let ignored: Vec<&str> = [
            (args.dial.is_some(), "--dial"),
            (args.accept.is_some(), "--accept"),
            (!args.relays.is_empty(), "--relay"),
            (args.relay_count.is_some(), "--relay-count"),
            (!args.nostr_relays.is_empty(), "--nostr-relay"),
            (args.no_nostr, "--no-nostr"),
            (!args.mdns, "--no-mdns"),
            (args.open_admission, "--open-admission"),
            (args.require_approval, "--require-approval"),
            (args.history_limit.is_some(), "--history-limit"),
        ]
        .into_iter()
        .filter_map(|(given, name)| given.then_some(name))
        .collect();
        if !ignored.is_empty() {
            return Err(format!(
                "{} não vale com --serve-relay (o relay só serve circuitos, o flag seria ignorado)",
                ignored.join(", ")
            ));
        }
    }
    if args.keys.passphrase_file.is_none() && !args.keys.no_passphrase && !args.keys.keyring {
        args.keys.passphrase_file = env_passphrase_file
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
    }
    Ok(args)
}

/// Carrega a identidade e a chave de device do diretório, criando-as na primeira execução (P13,
/// ADR 0012). Por padrão ficam **cifradas** com uma senha (prompt, `--passphrase-file` ou
/// `KIN_PASSPHRASE_FILE`); `--no-passphrase` grava em claro; `--protect` cifra no lugar um diretório
/// antigo em claro. Com senha, também cria e abre o `db.key` dos bancos; `--protect` cifra os bancos
/// em claro (P13 fatia 3, ADR 0045). Com `--serve-relay` isso não acontece: o relay não abre banco nem a
/// identidade (P31 (g): só o `device.key`), e o primeiro e o terceiro valores devolvidos são `None`.
/// O quarto valor são os arquivos de chave criados por esta chamada (para `open_chat` apagá-los se a
/// abertura for recusada, P31 (e)). O quinto é a trava exclusiva do `--data-dir` (P31 (f)): o chamador a
/// mantém viva enquanto usa as chaves/bancos (no chat, até depois de `open_chat`; no relay, só até aqui).
///
/// `params` é o custo do Argon2 de tudo o que for criado ou re-selado aqui (`DEFAULT` em produção; os
/// testes passam `MIN`).
#[allow(clippy::type_complexity)]
fn open_keys(
    args: &Args,
    params: kin_identity::KdfParams,
) -> Result<
    (
        Option<keys::LocalIdentity>,
        DeviceKey,
        Option<kin_identity::DbKey>,
        keys::CreatedKeys,
        keys::DirLock,
    ),
    Box<dyn std::error::Error>,
> {
    let dir = &args.data_dir;
    std::fs::create_dir_all(dir)?;
    let lock = keys::lock_dir(dir)?;
    let state = keys::files_state(dir)?;
    let tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let access = keys::decide(&args.keys, state, tty)?;
    let from_keyring = matches!(
        &access,
        keys::Access::Sealed {
            source: keys::Source::Keyring,
            ..
        }
    );
    let (passphrase, protect) = match &access {
        keys::Access::Plain(keys::PlainReason::Explicit) => {
            eprintln!("aviso: --no-passphrase: as chaves ficam em claro no disco (só 0600)");
            (None, false)
        }
        keys::Access::Plain(keys::PlainReason::Legacy) => {
            eprintln!(
                "aviso: as chaves deste --data-dir estão em claro; rode uma vez com --protect para cifrá-las"
            );
            (None, false)
        }
        keys::Access::Sealed { source, protect } => {
            let pass = match source {
                keys::Source::File(path) => keys::read_passphrase_file(path)?,
                keys::Source::Prompt { confirm } => prompt_passphrase(*confirm)?,
                keys::Source::Keyring => os_keyring::load(dir)?,
            };
            (Some(pass), *protect)
        }
    };
    if protect {
        eprintln!("{}", protect_warning(args.serve_relay));
    }
    if passphrase.is_some() {
        eprintln!("{}", kdf_notice(protect));
    }
    let pass = passphrase.as_ref().map(|p| p.as_slice());
    let with_keyring_hint = |e: Box<dyn std::error::Error>| -> Box<dyn std::error::Error> {
        // As recusas de criar chave (relay sem `device.key`, chat sem `identity.key`) não são de senha: a
        // dica do keyring não ajuda.
        if from_keyring
            && !e.is::<keys::DeviceCreationRefused>()
            && !e.is::<keys::IdentityCreationRefused>()
        {
            // O caso comum é a entrada velha (depois de `kin passwd`) ou alterada por outro programa.
            format!(
                "{e} (a senha gravada no keyring pode estar velha ou ter sido alterada: rode `kin keyring save`)"
            )
            .into()
        } else {
            e
        }
    };
    // O relay só usa o `device.key` (P31 (g)): não abre a mestra nem a autoridade. Também não abre banco:
    // nem cria, nem lê, nem migra o `db.key` (um `db.key` ausente ou ilegível não pode impedi-lo de subir).
    // A identidade `None` é o que diz a `main` que isto é o relay.
    if args.serve_relay {
        let device =
            keys::load_device_only(dir, pass, protect, params).map_err(with_keyring_hint)?;
        return Ok((None, device, None, keys::CreatedKeys::default(), lock));
    }
    let (identity, device, created_keys) =
        keys::load_tracking_device_key(dir, pass, protect, params).map_err(with_keyring_hint)?;
    let mut created_keys_guard = created_keys.guard();
    let db_key = keys::open_db_key(dir, pass, protect, params)?;
    created_keys_guard.keep();
    keys::run_test_hook();
    // O pareado só se anuncia depois de o `Chat::open_paired` e o `ensure_current_issuer` passarem (em
    // `main`): antes disso ainda pode ser um pareamento pendente ou um banco v3.
    if matches!(identity, keys::LocalIdentity::Primary(_)) {
        println!(
            "primário da identidade {} (chave de autoridade; a mestra não está neste diretório)",
            identity.id().to_base58()
        );
        eprintln!(
            "aviso: o certificado deste device é v4; builds antigos do kin não o leem (atualize os outros devices)"
        );
    }
    Ok((Some(identity), device, db_key, created_keys, lock))
}

/// Erros de `Chat::open`/`open_paired` que são recusa de estado de identidade/device/certificado,
/// antes de o banco novo ser escrito (P31 (e)): nesses casos o `device.key` criado nesta execução pode
/// ser apagado. Erro de I/O, de armazenamento ou de chave dos bancos (que também pode sair de
/// `Outbox::open` depois de `mls.sqlite` já gravado) fica com o `device.key` para não orfanar um
/// estado que já o referencia. O critério é conservador: recusa fora da lista deixa as chaves criadas.
fn chat_open_refusal(error: &Error) -> bool {
    let Error::Crypto(error) = error else {
        return false;
    };
    matches!(
        error,
        kin_crypto::Error::IdentityMismatch
            | kin_crypto::Error::DeviceMismatch
            | kin_crypto::Error::InvalidCredential
            | kin_crypto::Error::SignerKeyMismatch
            | kin_crypto::Error::IncompleteDeviceState
            | kin_crypto::Error::NotPaired
            | kin_crypto::Error::NotAuthorityIssued
            | kin_crypto::Error::PairingInProgress
            | kin_crypto::Error::Identity(kin_identity::Error::InvalidCertificate)
            | kin_crypto::Error::Identity(kin_identity::Error::InvalidAuthorityCertificate)
    )
}

/// P31 (ab): o banco de um device pareado não tem certificado instalado (`Error::NotPaired`). O erro
/// próprio dá o caminho de saída (`kin pair accept`) e `Debug` é o texto (o `main` devolve `Result` e o
/// `Termination` imprime com `Debug`), em vez de `Crypto(NotPaired)`.
struct PairedCertificateMissing;

const PAIRED_CERTIFICATE_MISSING: &str = "device pareado ainda sem certificado instalado: rode `kin pair accept` com o certificado que o primário devolveu (se não houver pedido pendente neste banco, peça de novo com `kin pair request`)";

impl std::fmt::Display for PairedCertificateMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(PAIRED_CERTIFICATE_MISSING)
    }
}

impl std::fmt::Debug for PairedCertificateMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for PairedCertificateMissing {}

/// Abre o `Chat` e confere o emissor do certificado em uso. Numa recusa, apaga os arquivos de chave
/// criados por esta execução e ainda não usados pelo estado (P31 (e)); um arquivo preexistente fica.
/// A checagem de emissor fica dentro do guard como defesa em profundidade, embora com um `device.key`
/// recém-criado o fluxo real costume recusar antes em `Chat::open`.
fn open_chat(
    data_dir: &Path,
    identity: &keys::LocalIdentity,
    device: &DeviceKey,
    db_key: Option<&kin_identity::DbKey>,
    config: NodeConfig,
    created_keys: keys::CreatedKeys,
) -> Result<Chat, Box<dyn std::error::Error>> {
    let db = data_dir.join("mls.sqlite");
    let mut created_keys_guard = created_keys.guard();
    let chat = match identity.provider() {
        Some(provider) => Chat::open(provider, device, config, &db, db_key),
        // Device pareado (ADR 0021): sem provider; o certificado v4 já está no banco e é conferido
        // contra a identidade de `primary.id` a cada abertura.
        None => Chat::open_paired(&identity.id(), device, config, &db, db_key),
    };
    let chat = match chat {
        Ok(chat) => chat,
        Err(error) => {
            if !chat_open_refusal(&error) {
                created_keys_guard.keep();
            }
            if matches!(identity, keys::LocalIdentity::Paired(_))
                && matches!(&error, Error::Crypto(kin_crypto::Error::NotPaired))
            {
                return Err(Box::new(PairedCertificateMissing));
            }
            return Err(error.into());
        }
    };
    if let Err(error) = keys::ensure_current_issuer(identity, chat.certificate()) {
        return Err(error.into());
    }
    created_keys_guard.keep();
    Ok(chat)
}

/// Aviso do `--protect`: o arquivo em claro antigo pode continuar no disco. O relay só cifra as chaves
/// (não toca os bancos), então o texto dele não fala de bancos nem de histórico.
fn protect_warning(relay: bool) -> String {
    let (what, exposed) = if relay {
        ("chaves", "a chave como exposta")
    } else {
        ("chaves e bancos", "a chave e o histórico como expostos")
    };
    format!(
        "aviso: o arquivo em claro antigo ({what}) pode continuar recuperável no disco (SSD, snapshot, backup); se o disco ou o backup não for confiável, trate {exposed}"
    )
}

/// Aviso antes do Argon2id (P13): a derivação leva segundos de CPU sem nenhuma saída, e quem aperta
/// Ctrl-C achando que travou, com `--protect`, deixa as chaves seladas e os bancos ainda em claro, ou uma chave
/// selada e a outra em claro (P31 f3).
fn kdf_notice(protect: bool) -> String {
    let base = "derivando a chave da senha (Argon2id); pode levar alguns segundos...";
    if protect {
        format!(
            "{base} não interrompa: um Ctrl-C no meio deixa as chaves cifradas e os bancos em claro, ou uma chave selada e a outra em claro; se acontecer, rode --protect de novo"
        )
    } else {
        base.to_string()
    }
}

/// Pede a senha no terminal, sem eco; `confirm` pede de novo e exige que conferam. Normalizada em NFKC.
fn prompt_passphrase(
    confirm: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let first = zeroize::Zeroizing::new(rpassword::prompt_password("senha: ")?);
    if first.is_empty() {
        return Err("a senha não pode ser vazia".into());
    }
    if confirm {
        let second = zeroize::Zeroizing::new(rpassword::prompt_password("repita a senha: ")?);
        if *first != *second {
            return Err("as senhas não conferem".into());
        }
    }
    Ok(kin_identity::normalize_passphrase(&first))
}

/// `-` literal é stdin; comparar `Path` por `==` iguala `-/` e `-/.` (o `PartialEq` de `Path`
/// compara componentes normalizados), o que fura a recusa de `pair answer --request -`.
fn is_stdin_path(source: &Path) -> bool {
    source.as_os_str() == std::ffi::OsStr::new("-")
}

/// Lê o link de pareamento de um arquivo ou do stdin (`-`, até o EOF: o chat do mesmo processo não
/// recebe mais linhas). Teto de 4 KiB (o link tem ~100 caracteres) contra arquivo gigante ou
/// `/dev/zero`.
fn read_pair_link(source: &Path) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Read as _;
    const LIMIT: u64 = 4096;
    let mut text = String::new();
    let read = if is_stdin_path(source) {
        std::io::stdin().take(LIMIT).read_to_string(&mut text)?
    } else {
        std::fs::File::open(source.to_string_lossy().as_ref())?
            .take(LIMIT)
            .read_to_string(&mut text)?
    };
    if read as u64 >= LIMIT {
        return Err("link de pareamento grande demais".into());
    }
    Ok(text)
}

/// Cria `path` (falha se existir) com 0600 e grava `bytes`. Se a escrita falhar, apaga o arquivo
/// parcial: um segredo truncado travaria a próxima criação ("já existe") e a abertura normal.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn short(id: &MessageId) -> String {
    id.to_string()[..8].to_string()
}

/// P35: "entregue" é o ack de transporte de **um** device; sem o Peer ID não dá para saber qual (o fan-out
/// manda uma cópia por device). O prefixo `(entregue ` fica, o lab e o dono já o conhecem.
fn delivered_notice(message: &str, peer: &str) -> String {
    format!("(entregue {message} a {peer})")
}

/// P35: a cópia para `peer` ficou na fila. O prefixo `(na fila, sai quando o peer conectar` é procurado
/// pelo lab (`run.sh`) e fica.
fn queued_notice(message: &str, peer: &str) -> String {
    format!("(na fila, sai quando o peer conectar: {message} para {peer})")
}

/// P26a: o teto do histórico começou a apagar linhas antigas da conversa com `contact`.
fn history_pruned_notice(contact: &str, limit: usize) -> String {
    format!(
        "(histórico com {contact}: passou do teto de {limit} linhas e as mais antigas foram apagadas, sem volta; este aviso não se repete para este contato nesta execução)"
    )
}

/// P35: o envio de `message` (ou do handshake) a `peer` falhou.
fn send_failed_notice(message: &str, peer: &str, reason: &str) -> String {
    format!("(falha no envio {message} a {peer}: {reason})")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `kin cold ...` (P30 fatia 1b): custódia offline da mestra, sem rede nem chat.
    if std::env::args().nth(1).as_deref() == Some("cold") {
        let command = cold::parse(std::env::args().skip(2)).map_err(|e| {
            eprintln!(
                "{e}\nuso: kin cold init --master-out ARQUIVO --authority-dir DIR [--master-passphrase-file ARQ] [--passphrase-file ARQ]\n     kin cold rotate-authority --master ARQUIVO --authority-dir DIR [--master-passphrase-file ARQ] [--passphrase-file ARQ]"
            );
            e
        })?;
        return cold::run(command).map_err(Into::into);
    }
    // `kin pair ...` (P30 fatia 2d-ii-a2): pareamento autenticado por links de texto, sem rede nem chat.
    if std::env::args().nth(1).as_deref() == Some("pair") {
        let command = pair::parse(std::env::args().skip(2)).map_err(|e| {
            eprintln!(
                "{e}\nuso: kin pair request --data-dir DIR --identity BASE58 [--passphrase-file ARQ]\n     kin pair answer --data-dir DIR_DO_PRIMARIO --request ARQUIVO [--passphrase-file ARQ]\n     kin pair accept --data-dir DIR --certificate ARQUIVO|- [--passphrase-file ARQ]"
            );
            e
        })?;
        return pair::run(command).map_err(Into::into);
    }
    // `kin passwd ...` (P13): troca a senha dos arquivos de chave, sem rede nem chat.
    if std::env::args().nth(1).as_deref() == Some("passwd") {
        let command = passwd::parse(std::env::args().skip(2)).map_err(|e| {
            eprintln!(
                "{e}\nuso: kin passwd [--data-dir DIR] [--passphrase-file ARQ_DA_SENHA_ATUAL] [--new-passphrase-file ARQ_DA_SENHA_NOVA]"
            );
            e
        })?;
        return passwd::run(command).map_err(Into::into);
    }
    // `kin keyring save|forget ...` (P13, ADR 0047): a senha das chaves no keyring do SO, sem rede nem chat.
    if std::env::args().nth(1).as_deref() == Some("keyring") {
        let command = os_keyring::parse(std::env::args().skip(2)).map_err(|e| {
            eprintln!(
                "{e}\nuso: kin keyring save [--data-dir DIR] [--passphrase-file ARQ]\n     kin keyring forget [--data-dir DIR]"
            );
            e
        })?;
        return os_keyring::run(command).map_err(Into::into);
    }
    let args = parse_args().map_err(|e| {
        eprintln!(
            "{e}\nuso: kin [--data-dir DIR] [--passphrase-file ARQ | --keyring | --no-passphrase] [--protect] [--listen ADDR] [--dial ADDR] [--relay ADDR]... [--nostr-relay URL]... [--no-nostr] [--no-mdns] [--open-admission | --require-approval]\n     kin --serve-relay [--listen ADDR] [--relay-max-bytes N] [--relay-max-circuits N]"
        );
        e
    })?;
    let (identity, device, db_key, created_keys, lock) =
        open_keys(&args, kin_identity::KdfParams::DEFAULT)?;
    let Some(identity) = identity else {
        drop(lock);
        return serve_relay(&args, &device).await;
    };
    let config = NodeConfig {
        mdns: args.mdns,
        relays: args.relays.clone(),
        relay_count: args
            .relay_count
            .unwrap_or_else(|| NodeConfig::default().relay_count),
        external_addrs: args.external_addrs.clone(),
        ..Default::default()
    };
    let mut chat = open_chat(
        &args.data_dir,
        &identity,
        &device,
        db_key.as_ref(),
        config,
        created_keys,
    )?;
    // A trava (P31 (f)) cobre a abertura do chat (inclusive a limpeza do `CreatedKeyGuard` e o banco que
    // o `Chat::open` cria/migra); depois daqui o processo segue vivo sem ela.
    drop(lock);
    configure_chat(&mut chat, &args);
    if let Some(notice) = keys::notice_for(&identity) {
        eprintln!("{notice}");
    }
    if matches!(identity, keys::LocalIdentity::Paired(_)) {
        println!(
            "device pareado da identidade {} (certificado v4 do primário; sem mestra nem autoridade aqui)",
            identity.id().to_base58()
        );
        eprintln!(
            "aviso: o certificado deste device é v4; builds antigos do kin não o leem (atualize os outros devices)"
        );
    }
    println!(
        "kin {} — peer id: {}",
        env!("CARGO_PKG_VERSION"),
        chat.peer_id()
    );
    println!("{}", admission_notice(args.open_admission));
    if args.require_approval {
        println!("{}", approval_notice());
    }
    if !args.no_nostr {
        let choice = resolve_relays(&args.nostr_relays, &args.data_dir.join("relays.txt"))?;
        let origin = match choice.source {
            RelaySource::Flag => "--nostr-relay",
            RelaySource::File => "relays.txt",
            RelaySource::Default => "padrão embutido",
        };
        // Dentro do runtime tokio: os workers dos relays sobem no `attach` de `set_mailbox`.
        chat.set_mailbox(NostrMailbox::new(&device, &choice.relays)?);
        println!(
            "caixa postal Nostr em {} relay(s) ({origin}): {}",
            choice.relays.len(),
            choice.relays.join(", ")
        );
    }

    match args.listen {
        Some(addr) => chat.listen_on(addr)?,
        None => chat.listen()?,
    }
    for relay in &args.relays {
        println!("alcançável por relay em {}", chat.circuit_address(relay));
    }
    if let Some(addr) = args.dial {
        chat.dial(addr)?;
    }
    if let Some(link) = &args.accept {
        accept(&mut chat, link);
    }

    let mut seen: Vec<MessageId> = Vec::new();
    let mut current: Option<PeerId> = None;
    // Identidades vistas em `ConversationReady` nesta execução: `/trust` só aceita uma destas.
    let mut met: Vec<(PeerId, IdentityId)> = Vec::new();
    let own = identity.id();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    // Prova de frescor (P30 4d): só o primário emite. O tique é curto (10 min) e a decisão olha o relógio de
    // PAREDE (`Emitter::emit_if_due`): o 1º tique é imediato (emite ao subir) e depois só quando passou 1 dia
    // desde a última. Um intervalo de 24 h do tokio contaria pelo relógio monotônico, que não conta a
    // suspensão da máquina (ver `freshness::CHECK_EVERY`).
    let is_primary = matches!(identity, keys::LocalIdentity::Primary(_));
    let mut emitter = freshness::Emitter::default();
    let mut freshness_tick = tokio::time::interval(freshness::CHECK_EVERY);
    // Aviso de prova vencida ou atrasada (P30 4e): vale para todo device, e só olha as identidades vistas
    // nesta execução (`met`); não há lista de identidades com prova no store.
    let mut warned = freshness::Warned::for_identity(own.clone());
    let mut warn_tick = tokio::time::interval(freshness::CHECK_EVERY);

    loop {
        tokio::select! {
            event = chat.next_event() => on_event(event, &mut current, &mut seen, &mut met, &own),
            _ = warn_tick.tick() => {
                for line in warned.check_contacts(&chat, met.iter().map(|(_, id)| id), now_secs()) {
                    println!("{line}");
                }
            }
            _ = freshness_tick.tick(), if is_primary => {
                if let Some(line) = emitter.emit_if_due(&mut chat, &identity, now_secs()) {
                    println!("{line}");
                }
            }
            line = lines.next_line() => {
                let Some(line) = line? else { break };
                let line = line.trim();
                if line == "/quit" {
                    break;
                }
                if line.is_empty() {
                    continue;
                }
                if let Some(scope) = parse_invite(line) {
                    match scope {
                        Ok(scope) => print_invite(&mut chat, &scope),
                        Err(usage) => println!("({usage})"),
                    }
                    continue;
                }
                if line == "/invites" {
                    println!("{}", invites_reply(&chat.invites(), now_secs()));
                    continue;
                }
                if line == "/revoke-invite" || line.starts_with("/revoke-invite ") {
                    let prefix = line.strip_prefix("/revoke-invite").unwrap_or("").trim();
                    println!("{}", revoke_invite_reply(prefix, chat.revoke_invite(prefix)));
                    continue;
                }
                if line == "/allow" || line.starts_with("/allow ") {
                    let prefix = line.strip_prefix("/allow").unwrap_or("").trim();
                    match pick_request(prefix, &chat.pending_approvals()) {
                        Ok(peer) => println!("{}", allow_reply(&peer.to_string(), chat.approve(peer))),
                        Err(listing) => println!("{listing}"),
                    }
                    continue;
                }
                if line == "/deny" || line.starts_with("/deny ") {
                    let prefix = line.strip_prefix("/deny").unwrap_or("").trim();
                    match pick_request(prefix, &chat.pending_approvals()) {
                        Ok(peer) => println!("{}", deny_reply(&peer.to_string(), chat.deny(peer))),
                        Err(listing) => println!("{listing}"),
                    }
                    continue;
                }
                if line == "/pair" || line == "/pair confirmo" {
                    println!("{}", pair_reply(&identity));
                    continue;
                }
                if let Some(link) = line.strip_prefix("/accept ") {
                    accept(&mut chat, link);
                    continue;
                }
                if line == "/trust" || line.starts_with("/trust ") {
                    trust(&mut chat, line.strip_prefix("/trust").unwrap_or("").trim(), current, &met);
                    continue;
                }
                if line == "/history" || line.starts_with("/history ") {
                    history(&chat, line.strip_prefix("/history").unwrap_or("").trim(), current, &met);
                    continue;
                }
                if line == "/devices" {
                    show_devices(&chat, &identity, &args.data_dir);
                    continue;
                }
                if line == "/revoke" || line.starts_with("/revoke ") {
                    revoke_device(
                        &mut chat,
                        &identity,
                        &mut emitter,
                        &args.data_dir,
                        line.strip_prefix("/revoke").unwrap_or("").trim(),
                    );
                    continue;
                }
                if line == "/freshness" {
                    println!("{}", emitter.emit_manual(&mut chat, &identity, now_secs()));
                    continue;
                }
                if line == "/proofs" {
                    let identities = met.iter().map(|(_, id)| id);
                    for report_line in freshness::proofs_report(identities, &own, now_secs(), |id| {
                        chat.freshness_of(id).map_err(|e| e.to_string())
                    }) {
                        println!("{report_line}");
                    }
                    continue;
                }
                if line == "/forget-proof" || line.starts_with("/forget-proof ") {
                    forget_proof(&mut chat, line.strip_prefix("/forget-proof").unwrap_or("").trim(), current, &met);
                    continue;
                }
                if line == "/untrust" || line.starts_with("/untrust ") {
                    untrust(&mut chat, line.strip_prefix("/untrust").unwrap_or("").trim(), current, &met);
                    continue;
                }
                // A chave mestra nunca vai a um contato por engano (ex.: Ctrl+V do link de pareamento).
                if is_pair_link(line) {
                    println!("(não enviado: isto é um link de pareamento, a sua chave mestra)");
                    continue;
                }
                let Some(peer) = current else {
                    println!("(sem conversa pronta ainda)");
                    continue;
                };
                let (parent, text) = match line.strip_prefix("/r ") {
                    Some(rest) => {
                        let (prefix, text) = rest.split_once(' ').unwrap_or((rest, ""));
                        match seen.iter().find(|id| id.to_string().starts_with(prefix)) {
                            Some(id) => (Some(*id), text),
                            None => {
                                println!("(mensagem {prefix} desconhecida)");
                                continue;
                            }
                        }
                    }
                    None => (None, line),
                };
                let Some(target) = identity_of(&met, peer) else {
                    println!("(identidade desconhecida: a conversa não completou o handshake)");
                    continue;
                };
                match chat.send_to(&target, text, parent) {
                    Ok(id) => {
                        seen.push(id);
                        println!("[{}] você: {text}", short(&id));
                    }
                    Err(e) => println!("(falha ao enviar: {e})"),
                }
            }
        }
    }
    Ok(())
}

/// Quais endereços o link de `/invite` leva (P18 b).
#[derive(Debug, PartialEq)]
enum InviteScope {
    /// Só circuito de relay: o link não revela o IP de quem o gera (padrão).
    ViaRelay,
    /// Também o IP direto (`--external-addr`, escuta global): `/invite --direct`.
    Direct,
}

/// Lê `/invite` e `/invite --direct`. `None` se a linha não é o comando `/invite` (`/invites` não é);
/// `Some(Err(uso))` se tem argumento que não conheço.
fn parse_invite(line: &str) -> Option<Result<InviteScope, String>> {
    let args = line.strip_prefix("/invite")?;
    if args.is_empty() {
        return Some(Ok(InviteScope::ViaRelay));
    }
    // Só há comando se o nome acaba ali: `/invites` e `/invite-x` são outros comandos.
    let args = args.strip_prefix(' ')?;
    Some(match args.trim() {
        "--direct" => Ok(InviteScope::Direct),
        _ => Err("uso: /invite [--direct] (--direct põe o IP direto no link)".to_string()),
    })
}

/// Imprime o convite deste nó (link e QR). Sem endereço compartilhável ainda, avisa.
fn print_invite(chat: &mut Chat, scope: &InviteScope) {
    let invite = match scope {
        InviteScope::ViaRelay => chat.shareable_invite_via_relay(),
        InviteScope::Direct => chat.shareable_invite(),
    };
    if invite.addrs().is_empty() {
        println!(
            "(sem endereço compartilhável ainda: espere a reserva no relay; para pôr o IP direto no \
             link use /invite --direct)"
        );
        return;
    }
    let link = match chat.invite_link(invite.addrs().to_vec(), DEFAULT_INVITE_TTL) {
        Ok(link) => link,
        Err(e) => {
            println!("(não deu para gerar o convite: {e})");
            return;
        }
    };
    match qrcode::QrCode::new(link.as_bytes()) {
        Ok(code) => println!(
            "{}",
            code.render::<qrcode::render::unicode::Dense1x2>()
                .quiet_zone(true)
                .build()
        ),
        Err(e) => println!("(não deu para gerar o QR: {e})"),
    }
    println!(
        "convite (válido por {} h, uso único): {link}",
        DEFAULT_INVITE_TTL.as_secs() / 3600
    );
}

/// Segundos desde a época Unix (0 se o relógio do sistema falhar).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Resposta de `/invites`: um convite vivo por linha, com o `id` que `/revoke-invite` aceita e quanto
/// falta para vencer; ou o aviso de que não há nenhum.
fn invites_reply(invites: &[LiveInvite], now: u64) -> String {
    if invites.is_empty() {
        return "(nenhum convite vivo)".to_string();
    }
    invites
        .iter()
        .map(|invite| {
            let left = time_left(invite.expires_at.saturating_sub(now));
            format!("convite {}: vence em {left}", invite.id)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Tempo restante em linguagem humana: `23 h 59 min`, `5 min` ou `menos de 1 min`.
fn time_left(secs: u64) -> String {
    match (secs / 3600, secs % 3600 / 60) {
        (0, 0) => "menos de 1 min".to_string(),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// Resposta de `/revoke-invite PREFIXO` a partir do resultado de `Chat::revoke_invite`.
fn revoke_invite_reply(prefix: &str, result: Result<bool, Error>) -> String {
    match result {
        Ok(true) => format!("convite {prefix} revogado"),
        Ok(false) => format!("(nenhum convite vivo começa por {prefix})"),
        // Curto demais (mínimo de 4 caracteres) ou que bate em mais de um: a biblioteca não distingue.
        Err(Error::InvalidInvite) => "(prefixo curto demais (mínimo de 4 caracteres) ou que bate em mais de um convite: veja os ids com /invites)".to_string(),
        Err(e) => format!("(não deu para revogar: {e})"),
    }
}

/// Abre um link de convite: disca o dono e exige a identidade do convite.
fn accept(chat: &mut Chat, link: &str) {
    match Invite::from_link(link).and_then(|invite| {
        println!(
            "convite de {} ({} endereço(s))",
            invite.identity().to_base58(),
            invite.addrs().len()
        );
        chat.accept(&invite)
    }) {
        Ok(()) => {}
        Err(e) => println!("(convite não aceito: {e})"),
    }
}

/// Que identidade um argumento de `/trust` ou `/untrust` designa.
#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    One(IdentityId),
    Unknown,
    Ambiguous,
}

/// Sem prefixo, a identidade da conversa atual; com prefixo, a única cujo base58 começa com ele
/// (vários devices da mesma identidade contam como uma). Só vale para identidades vistas em
/// `ConversationReady` nesta execução (`met`).
fn resolve_identity(
    prefix: &str,
    current: Option<PeerId>,
    met: &[(PeerId, IdentityId)],
) -> Resolved {
    let matching = met.iter().filter(|(peer, identity)| {
        if prefix.is_empty() {
            Some(*peer) == current
        } else {
            identity.to_base58().starts_with(prefix)
        }
    });
    let mut chosen: Vec<&IdentityId> = Vec::new();
    for (_, identity) in matching {
        if !chosen.contains(&identity) {
            chosen.push(identity);
        }
    }
    match chosen.as_slice() {
        [identity] => Resolved::One((*identity).clone()),
        [] => Resolved::Unknown,
        _ => Resolved::Ambiguous,
    }
}

/// `/trust`: passa a confiar numa identidade que já completou o handshake nesta execução.
fn trust(chat: &mut Chat, prefix: &str, current: Option<PeerId>, met: &[(PeerId, IdentityId)]) {
    match resolve_identity(prefix, current, met) {
        Resolved::One(identity) => match chat.trust(identity.clone()) {
            Ok(()) => println!("(confio em {})", identity.to_base58()),
            Err(e) => println!("(não consegui gravar a confiança: {e})"),
        },
        Resolved::Unknown => {
            println!("(nenhuma identidade conhecida assim; veja `conversa cifrada pronta`)");
        }
        Resolved::Ambiguous => println!("(prefixo ambíguo: digite mais caracteres)"),
    }
}

/// `/untrust`: deixa de confiar numa identidade (ver `Chat::untrust`). A conversa já aberta continua e
/// as mensagens dela ainda chegam; só deixam de valer a lista de devices dela e o meu anúncio a ela.
fn untrust(chat: &mut Chat, prefix: &str, current: Option<PeerId>, met: &[(PeerId, IdentityId)]) {
    match resolve_identity(prefix, current, met) {
        Resolved::One(identity) => match chat.untrust(&identity) {
            Ok(()) => println!("(desconfio de {})", identity.to_base58()),
            Err(Error::OwnIdentity) => {
                println!("(essa é a sua identidade: os seus devices são família, não contatos)");
            }
            Err(e) => println!("(não consegui gravar a desconfiança: {e})"),
        },
        Resolved::Unknown => {
            println!("(nenhuma identidade conhecida assim; veja `conversa cifrada pronta`)");
        }
        Resolved::Ambiguous => println!("(prefixo ambíguo: digite mais caracteres)"),
    }
}

/// `/forget-proof`: apaga a prova de frescor que guardo de uma identidade (ver `Chat::forget_freshness`),
/// para sair do bloqueio da prova vencida sem esperar uma prova nova. Só a pessoa chama, e **com argumento**
/// (sem ele só explica o uso). A resposta diz o custo (`freshness::forget_proof_done`). A fiação deste
/// comando (os ramos `Unknown`, `Ambiguous`, `OwnIdentity`, argumento vazio) não tem teste: limite (ee) do PENDING.
fn forget_proof(
    chat: &mut Chat,
    prefix: &str,
    current: Option<PeerId>,
    met: &[(PeerId, IdentityId)],
) {
    // Sem argumento não age: `current` muda sozinho quando outro contato reconecta, e a prova apagada não volta.
    if prefix.is_empty() {
        println!("{}", freshness::FORGET_PROOF_USAGE);
        return;
    }
    match resolve_identity(prefix, current, met) {
        Resolved::One(identity) => match chat.forget_freshness(&identity) {
            Ok(()) => println!("{}", freshness::forget_proof_done(&identity.to_base58())),
            Err(Error::OwnIdentity) => println!("{}", freshness::FORGET_PROOF_OWN),
            Err(e) => println!("(não consegui apagar a prova de frescor: {e})"),
        },
        Resolved::Unknown => {
            println!("(nenhuma identidade conhecida assim; veja `conversa cifrada pronta`)");
        }
        Resolved::Ambiguous => println!("(prefixo ambíguo: digite mais caracteres)"),
    }
}

/// Resposta a `/pair` depois que a cópia da mestra foi removida (P30 fatia 6, ADR 0035).
const PAIR_REMOVED_MASTER: &str = "(o /pair foi removido: ele copiava a chave mestra para outro device, e copiar o identity.key à mão é a mesma \
coisa: essa mestra nunca revoga nada. Para ter vários devices é preciso uma identidade NOVA (outro ID): `kin cold init`, \
depois `kin pair request`, `kin pair answer` e `kin pair accept`, e reconfirmar com cada contato. Veja o aviso de migração \
da abertura.)";
const PAIR_REMOVED_PRIMARY: &str = "(o /pair foi removido. Para adicionar um device a este primário: no device novo, `kin pair request`; \
aqui, `kin pair answer`; e de volta no device novo, `kin pair accept`. Veja também /devices e /revoke.)";
const PAIR_REMOVED_PAIRED: &str = "(o /pair foi removido. Este é um device pareado: quem adiciona e revoga devices é o primário, \
com `kin pair answer`.)";

/// A resposta a `/pair` para o modo em que a CLI está: cada um tem um caminho diferente, e mandar o
/// primário rodar `kin cold init` criaria uma segunda identidade por engano (auditoria da fatia 6, I1).
fn pair_reply(identity: &keys::LocalIdentity) -> &'static str {
    match identity {
        keys::LocalIdentity::Master(_) => PAIR_REMOVED_MASTER,
        keys::LocalIdentity::Primary(_) => PAIR_REMOVED_PRIMARY,
        keys::LocalIdentity::Paired(_) => PAIR_REMOVED_PAIRED,
    }
}

/// A linha parece um link de pareamento antigo (`kin://pair/`, que carregava a chave mestra)? A trava de
/// envio a barra mesmo sem o `/pair`: links velhos ainda podem circular (ADR 0035).
fn is_pair_link(line: &str) -> bool {
    line.contains("kin://pair/")
}

const NOT_PRIMARY: &str = "(só o primário lista e revoga devices: rode a CLI no diretório com authority.key; no modo antigo da mestra, revogar não adianta, pois cada device tem a mestra)";

/// `/devices`: os devices que este primário emitiu (`issued/`), com estado e se estão conectados.
fn show_devices(chat: &Chat, identity: &keys::LocalIdentity, data_dir: &Path) {
    if !matches!(identity, keys::LocalIdentity::Primary(_)) {
        println!("{NOT_PRIMARY}");
        return;
    }
    let issued = devices::list(data_dir, &identity.id());
    if issued.is_empty() {
        println!("(nenhum device emitido por este primário; veja `kin pair answer`)");
        return;
    }
    for certificate in &issued {
        match chat.is_revoked(certificate) {
            Ok(revoked) => println!(
                "{}",
                devices::describe(
                    certificate,
                    revoked,
                    chat.is_ready(&certificate.network_peer_id())
                )
            ),
            Err(e) => {
                println!("(não consegui ler as revogações: {e})");
                return;
            }
        }
    }
}

/// `/revoke PREFIXO [confirmo]`: o primário assina o tombstone do device e o `Chat` o grava e envia.
/// Irreversível, por isso só com `confirmo`. Depois de gravar e enviar o tombstone, reemite a prova de frescor
/// (P41 i) para o resumo dela contar o tombstone novo, **só se a prova guardada não cobre o resumo atual**
/// (`Emitter::revoke_and_reemit`); um `/revoke` que falhou, ou de um tombstone já coberto pela prova, não
/// reemite.
fn revoke_device(
    chat: &mut Chat,
    identity: &keys::LocalIdentity,
    emitter: &mut freshness::Emitter,
    data_dir: &Path,
    args: &str,
) {
    let keys::LocalIdentity::Primary(primary) = identity else {
        println!("{NOT_PRIMARY}");
        return;
    };
    let issued = devices::list(data_dir, &identity.id());
    match devices::decide_revoke(args, &issued, &chat.peer_id()) {
        Err(e) => println!("({e})"),
        Ok(devices::RevokeAction::Ask(certificate)) => println!(
            "revogar o device {peer} (emitido em {})? Não dá para desfazer. Para confirmar: /revoke {peer} confirmo",
            certificate.created_at,
            peer = certificate.network_peer_id(),
        ),
        Ok(devices::RevokeAction::Revoke(certificate)) => {
            let result = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .map_err(|e| format!("relógio do sistema inválido: {e}"))
                .and_then(|now| {
                    primary
                        .revoke_device(certificate, now)
                        .map_err(|e| e.to_string())
                })
                .and_then(|revocation| {
                    emitter.revoke_and_reemit(chat, identity, &revocation, now_secs())
                });
            match result {
                Ok(reemit_line) => {
                    println!(
                        "(device {} revogado: tombstone gravado e enviado a quem está conectado; quem estiver offline só saberá quando reconectar)",
                        certificate.network_peer_id()
                    );
                    println!("{reemit_line}");
                }
                Err(e) => println!("(não revoguei: {e})"),
            }
        }
    }
}

/// Modo relay dedicado: só encaminha circuitos para os outros, sem chat.
async fn serve_relay(args: &Args, device: &DeviceKey) -> Result<(), Box<dyn std::error::Error>> {
    let config = NodeConfig {
        mdns: false,
        relay_server: Some(args.relay_limits.clone()),
        external_addrs: args.external_addrs.clone(),
        ..Default::default()
    };
    let mut node = Node::new(device.keypair().clone(), config)?;
    println!(
        "kin relay {} — peer id: {}",
        env!("CARGO_PKG_VERSION"),
        node.peer_id()
    );
    match &args.listen {
        Some(addr) => node.listen_on(addr.clone())?,
        None => node.listen()?,
    }
    loop {
        match node.next_event().await {
            NodeEvent::Listening(addr) => println!("relay em {addr}/p2p/{}", node.peer_id()),
            NodeEvent::PeerConnected(peer) => println!("cliente conectado: {peer}"),
            NodeEvent::PeerDisconnected(peer) => println!("cliente saiu: {peer}"),
            _ => {}
        }
    }
}

/// A dica de `/trust` só vale para outra pessoa: um irmão (mesma identidade que a minha) já é
/// confiável por construção.
fn should_hint_trust(peer_identity: &IdentityId, own: &IdentityId) -> bool {
    peer_identity != own
}

/// Quantas linhas o `/history` mostra sem `N`, e o teto de `N`.
const DEFAULT_HISTORY: usize = 20;
const MAX_HISTORY: usize = 200;
/// Linhas lidas por vez de `Chat::history` (a API pagina do mais antigo ao mais novo).
const HISTORY_PAGE: usize = 256;

/// Argumentos do `/history`: `[prefixo] [N]`. Um único argumento só de dígitos é `N`; para usar um
/// prefixo que seja só dígitos, passe também o `N`. `N` acima de `MAX_HISTORY` vira o teto; `N = 0`
/// ou lixo é erro.
fn parse_history_args(rest: &str) -> Result<(String, usize), String> {
    let count = |text: &str| match text.parse::<usize>() {
        Ok(0) | Err(_) => Err(format!("N inválido: {text}")),
        Ok(n) => Ok(n.min(MAX_HISTORY)),
    };
    let all_digits = |text: &str| text.chars().all(|c| c.is_ascii_digit());
    match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
        [] => Ok((String::new(), DEFAULT_HISTORY)),
        [one] if all_digits(one) => Ok((String::new(), count(one)?)),
        [prefix] => Ok(((*prefix).to_string(), DEFAULT_HISTORY)),
        [prefix, n] => Ok(((*prefix).to_string(), count(n)?)),
        _ => Err("uso: /history [prefixo] [N]".to_string()),
    }
}

/// Linha do `/history`: `[id8] você: texto` / `[id8] peer: texto`, com `↳ pai8` entre o autor e o
/// texto quando a mensagem responde a outra.
fn format_entry(entry: &HistoryEntry) -> String {
    let author = if entry.outgoing { "você" } else { "peer" };
    let message = &entry.message;
    match &message.parent {
        Some(parent) => format!(
            "[{}] {author} ↳ {}: {}",
            short(&message.id),
            short(parent),
            message.text
        ),
        None => format!("[{}] {author}: {}", short(&message.id), message.text),
    }
}

/// As últimas `n` linhas, na ordem original.
fn tail(mut entries: Vec<HistoryEntry>, n: usize) -> Vec<HistoryEntry> {
    let skip = entries.len().saturating_sub(n);
    entries.drain(..skip);
    entries
}

/// `/history`: as últimas linhas da conversa com a identidade escolhida (como em `/trust`). Lê o
/// histórico inteiro por cursor, mantendo só a cauda, porque a API pagina do começo.
fn history(chat: &Chat, rest: &str, current: Option<PeerId>, met: &[(PeerId, IdentityId)]) {
    let (prefix, n) = match parse_history_args(rest) {
        Ok(parsed) => parsed,
        Err(e) => {
            println!("({e})");
            return;
        }
    };
    let identity = match resolve_identity(&prefix, current, met) {
        Resolved::One(identity) => identity,
        Resolved::Unknown => {
            println!("(nenhuma identidade conhecida assim; veja `conversa cifrada pronta`)");
            return;
        }
        Resolved::Ambiguous => {
            println!("(prefixo ambíguo: digite mais caracteres)");
            return;
        }
    };
    let mut last = Vec::new();
    let mut after = None;
    loop {
        let page = match chat.history(&identity, after, HISTORY_PAGE) {
            Ok(page) => page,
            Err(e) => {
                println!("(não consegui ler o histórico: {e})");
                return;
            }
        };
        let Some(newest) = page.last().map(|entry| entry.seq) else {
            break;
        };
        after = Some(newest);
        last.extend(page);
        last = tail(last, n);
    }
    println!(
        "(histórico com {}: {} linhas)",
        identity.to_base58(),
        last.len()
    );
    for entry in &last {
        println!("{}", format_entry(entry));
    }
}

/// A identidade vista em `ConversationReady` para `peer`: a linha digitada vai a ela (a todos os
/// devices dela, e espelhada nos meus outros devices), não só ao device da conversa atual.
fn identity_of(met: &[(PeerId, IdentityId)], peer: PeerId) -> Option<IdentityId> {
    met.iter()
        .find(|(known, _)| *known == peer)
        .map(|(_, identity)| identity.clone())
}

fn on_event(
    event: ChatEvent,
    current: &mut Option<PeerId>,
    seen: &mut Vec<MessageId>,
    met: &mut Vec<(PeerId, IdentityId)>,
    own: &IdentityId,
) {
    match event {
        ChatEvent::Listening(addr) => println!("escutando em {addr}"),
        ChatEvent::PeerConnected(peer) => println!("conectado a {peer}"),
        // Mantém `current`: com a caixa postal, enviar a quem saiu é válido (fica na fila/depósito).
        ChatEvent::PeerDisconnected(peer) => println!("desconectado de {peer}"),
        ChatEvent::ConversationReady { peer, identity } => {
            println!(
                "conversa cifrada pronta com {} (identidade {})",
                peer,
                identity.to_base58()
            );
            if should_hint_trust(&identity, own) {
                println!("(para aceitar este contato: /trust)");
            }
            met.retain(|(known, _)| *known != peer);
            met.push((peer, identity));
            *current = Some(peer);
        }
        ChatEvent::ConversationReset { peer, identity } => {
            println!("{}", reset_notice(&peer.to_string(), &identity.to_base58()));
        }
        ChatEvent::NotAdmitted { peer } => {
            println!("{}", not_admitted_notice(&peer.to_string()));
        }
        ChatEvent::FreshnessNotKept { peer, identity } => {
            println!(
                "{}",
                freshness_not_kept_notice(&peer.to_string(), &identity.to_base58())
            );
        }
        ChatEvent::FreshnessRowReplaced { peer, identity } => {
            println!(
                "{}",
                freshness_row_replaced_notice(&peer.to_string(), &identity.to_base58())
            );
        }
        // P30 4f: mensagem descartada porque a prova de frescor guardada do remetente venceu.
        ChatEvent::MessageBlockedByFreshness { peer, identity } => {
            println!(
                "{}",
                freshness::message_blocked_notice(&peer.to_string(), &identity.to_base58())
            );
        }
        // O evento só existe com `--require-approval` (`set_require_approval`).
        ChatEvent::AdmissionRequested { peer, identity } => {
            println!(
                "{}",
                admission_requested_notice(&peer.to_string(), &identity.to_base58())
            );
        }
        ChatEvent::Received { message, .. } => {
            let Message {
                id, parent, text, ..
            } = message;
            seen.push(id);
            match parent {
                Some(parent) => println!("[{}] ↳ {}: {text}", short(&id), short(&parent)),
                None => println!("[{}] peer: {text}", short(&id)),
            }
        }
        // Espelho multi-device: mensagem que EU enviei de outro device (3.5).
        ChatEvent::SentElsewhere { to, message, .. } => {
            seen.push(message.id);
            println!(
                "[{}] eu → {}: {}",
                short(&message.id),
                to.to_base58(),
                message.text
            );
        }
        ChatEvent::DialFailed { peer, reason } => {
            let who = peer.map_or_else(|| "?".into(), |p| p.to_string());
            println!("falha ao conectar a {who}: {reason}");
        }
        ChatEvent::Route { peer, relayed } => {
            let route = if relayed { "via relay" } else { "direta" };
            println!("rota com {peer}: {route}");
        }
        ChatEvent::Nat(status) => println!("NAT: {status:?}"),
        ChatEvent::RelayReserved { relay } => println!("reserva aceita no relay {relay}"),
        ChatEvent::RelayLost { relay } => println!("perdi a reserva no relay {relay}"),
        ChatEvent::HolePunch { peer, result } => match result {
            Ok(()) => println!("hole punching com {peer}: ok"),
            Err(e) => println!("hole punching com {peer} falhou: {e}"),
        },
        ChatEvent::Delivered { peer, message } => {
            println!("{}", delivered_notice(&short(&message), &peer.to_string()));
        }
        ChatEvent::SendFailed {
            peer,
            message,
            reason,
        } => {
            let id = message.map_or_else(|| "handshake".into(), |m| short(&m));
            println!("{}", send_failed_notice(&id, &peer.to_string(), &reason));
        }
        ChatEvent::Deposited { message, .. } => {
            println!("(depositada na caixa postal: {})", short(&message));
        }
        ChatEvent::MailboxRelay {
            relay,
            accepted,
            reason,
        } => {
            if accepted {
                println!("(relay {relay}: aceitou)");
            } else {
                println!("(relay {relay}: recusou: {reason})");
            }
        }
        ChatEvent::MailboxRelaySlow { relay } => {
            println!("(relay {relay}: demorando a responder, ainda esperando)");
        }
        ChatEvent::DepositFailed {
            message, reason, ..
        } => println!("(depósito recusado {}: {reason})", short(&message)),
        ChatEvent::Queued { peer, message } => {
            println!("{}", queued_notice(&short(&message), &peer.to_string()));
        }
        ChatEvent::Stale { peer, recovering } => {
            if recovering {
                println!(
                    "(conversa com {peer} divergiu: faltam commits que não chegaram; a conversa foi abandonada e o kin reconecta para refazê-la com a mesma identidade; o que estava em voo pode se perder e a fila segue; no máximo uma vez a cada 10 min por contato)"
                );
            } else {
                println!(
                    "(conversa com {peer} divergiu: faltam commits que não chegaram; só aviso, a conversa foi mantida como estava)"
                );
            }
        }
        ChatEvent::HistoryPruned { contact, limit } => {
            println!("{}", history_pruned_notice(&contact.to_base58(), limit));
        }
        ChatEvent::PeerRelays { peer, relays } => {
            println!("(relays de {peer}: {})", relays.join(", "));
        }
        ChatEvent::PeerRevoked { peer, identity } => {
            println!(
                "(device {peer} da identidade {} foi revogado: conversa e fila apagadas)",
                identity.to_base58()
            );
        }
        ChatEvent::PeerDowngraded { peer, identity } => {
            println!("{}", downgraded_line(&peer, &identity, own));
        }
        ChatEvent::Dropped { peer, reason } => println!("(descartado de {peer}: {reason})"),
        ChatEvent::HistorySynced {
            peer,
            imported,
            done,
        } => {
            let end = if done { ", completo" } else { "" };
            println!("(histórico de {peer}: {imported} novas{end})");
        }
    }
}

/// O texto do `PeerDowngraded` (P30 3e-ii-b e bb). Se a identidade é a **minha**, o v3 é outro device meu com a
/// mestra: este device (v4) o recusa e o texto diz o que fazer, porque nada mais o faz sumir.
fn downgraded_line(peer: &PeerId, identity: &IdentityId, own: &IdentityId) -> String {
    if identity == own {
        return format!(
            "(device {peer} é da sua própria identidade, mas usa certificado antigo (v3, com a mestra) e este device já é v4: conversa e fila apagadas; para voltar a conversar, tire a mestra daquele device e pareie-o de novo, ver ADR 0035)"
        );
    }
    format!(
        "(device {peer} da identidade {} usa certificado antigo (v3) e a identidade já está no regime novo: conversa e fila apagadas)",
        identity.to_base58()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_identity::{IdentityProvider, StandaloneIdentity};

    // ---- PeerDowngraded de um irmão (P30 bb) ----

    #[test]
    fn a_downgraded_sibling_line_says_what_to_do_and_another_identitys_line_does_not() {
        let (mine, other) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let peer = kin_identity::DeviceKey::generate().peer_id();

        let sibling = downgraded_line(&peer, &mine, &mine);
        let stranger = downgraded_line(&peer, &other, &mine);

        assert!(sibling.contains("própria identidade") && sibling.contains("ADR 0035"));
        assert!(sibling.contains(&peer.to_string()));
        assert!(!stranger.contains("própria identidade") && !stranger.contains("ADR 0035"));
        assert!(stranger.contains(&other.to_base58()));
    }

    fn parse(argv: &[&str], env: Option<&str>) -> Result<Args, String> {
        parse_from(argv.iter().map(|s| s.to_string()), env.map(str::to_string))
    }

    /// P31 (y): só o `-` literal é stdin; `Path` compara componentes normalizados, então `-/` não
    /// pode cair no ramo do stdin (o parser do `pair answer` só recusa `-` exato).
    #[test]
    fn only_the_literal_dash_is_stdin() {
        assert!(is_stdin_path(Path::new("-")));
        let aceitos: Vec<_> = ["-/", "-//", "-/.", "-x"]
            .into_iter()
            .filter(|path| is_stdin_path(Path::new(path)))
            .collect();
        assert!(aceitos.is_empty(), "{aceitos:?}");
    }

    /// P31 (y): o caminho do link de pareamento é aberto como `Path`, sem `to_string_lossy` (que
    /// trocaria os bytes inválidos por U+FFFD e leria o arquivo com o nome decoy, ou daria ENOENT).
    #[cfg(unix)]
    #[test]
    fn read_pair_link_opens_a_non_utf8_path_without_lossy_conversion() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(std::ffi::OsStr::from_bytes(b"link-\xff"));
        std::fs::write(&path, "kin://pair-request/abc").unwrap();
        let decoy = dir.path().join("link-\u{FFFD}");
        std::fs::write(&decoy, "kin://pair-request/decoy").unwrap();
        assert_eq!(read_pair_link(&path).unwrap(), "kin://pair-request/abc");
    }

    // ---- convite com token de uso único (P18, ADR 0039) ----

    /// P18 b: `/invite` leva só circuito de relay; `--direct` é opt-in; outro argumento é erro de uso;
    /// `/invites` e outros comandos não são `/invite`.
    #[test]
    fn invite_command_defaults_to_relay_only_and_direct_is_opt_in() {
        assert_eq!(parse_invite("/invite"), Some(Ok(InviteScope::ViaRelay)));
        assert_eq!(
            parse_invite("/invite --direct"),
            Some(Ok(InviteScope::Direct))
        );
        for bad in [
            "/invite xyz",
            "/invite --direct extra",
            "/invite --direct --direct",
        ] {
            let reply = parse_invite(bad);
            let Some(Err(usage)) = reply else {
                panic!("{bad}: esperava erro de uso, veio {reply:?}");
            };
            assert!(usage.contains("--direct"), "{usage}");
        }
        for other in ["/invites", "/invite-x", "invite", "/accept kin://x", ""] {
            assert_eq!(parse_invite(other), None, "{other}");
        }
    }

    fn live(id: &str, expires_at: u64) -> LiveInvite {
        LiveInvite {
            id: id.to_string(),
            expires_at,
        }
    }

    #[test]
    fn admission_is_closed_by_default_and_open_admission_opens_it() {
        assert!(!parse(&[], None).unwrap().open_admission);
        assert!(
            parse(&["--open-admission"], None).unwrap().open_admission,
            "a flag foi aceita mas não guardada"
        );
        // convive com as outras flags, em qualquer ordem
        let args = parse(&["--no-mdns", "--open-admission", "--no-nostr"], None).unwrap();
        assert!(args.open_admission && !args.mdns && args.no_nostr);
    }

    // ---- teto do histórico na CLI (P26a a, ADR 0010) ----

    /// Sem o flag, a CLI não mexe no teto: vale o padrão do motor. `None` aqui é "não chame o setter".
    #[test]
    fn history_limit_is_untouched_without_the_flag() {
        assert_eq!(parse(&[], None).unwrap().history_limit, None);
    }

    /// `N > 0` vira o teto, e convive com as outras flags em qualquer ordem. 3 e 50 (não só um valor).
    #[test]
    fn history_limit_flag_sets_the_cap() {
        let nz = std::num::NonZeroUsize::new;
        assert_eq!(
            parse(&["--history-limit", "50"], None)
                .unwrap()
                .history_limit,
            Some(nz(50))
        );
        let args = parse(&["--no-mdns", "--history-limit", "3", "--no-nostr"], None).unwrap();
        assert_eq!(args.history_limit, Some(nz(3)));
        assert!(!args.mdns && args.no_nostr);
    }

    /// `0` na linha de comando é "sem teto" (o `None` do motor), nunca "teto de zero linhas".
    #[test]
    fn history_limit_zero_means_no_cap() {
        assert_eq!(
            parse(&["--history-limit", "0"], None)
                .unwrap()
                .history_limit,
            Some(None)
        );
    }

    /// Lixo é erro de uso, não teto silencioso: negativo, decimal, texto, vazio, espaço e estouro.
    #[test]
    fn history_limit_rejects_garbage_and_a_missing_value() {
        for bad in ["abc", "-1", "1.5", "", " 5", "99999999999999999999999"] {
            assert!(
                parse(&["--history-limit", bad], None).is_err(),
                "aceitou {bad:?}"
            );
        }
        let Err(error) = parse(&["--history-limit"], None) else {
            panic!("aceitou o flag sem valor");
        };
        assert!(error.contains("--history-limit"), "{error}");
    }

    /// O aviso diz o teto, que a poda é sem volta, e `0` diz que não há teto (cada texto só aparece no seu caso).
    #[test]
    fn history_limit_notice_states_the_cap_and_that_it_cannot_be_undone() {
        let capped = history_limit_notice(std::num::NonZeroUsize::new(3));
        assert!(
            capped.contains("teto de 3 linhas") && capped.contains("sem volta"),
            "{capped}"
        );
        let uncapped = history_limit_notice(None);
        assert!(
            uncapped.contains("sem teto") && !uncapped.contains("sem volta"),
            "{uncapped}"
        );
    }

    /// A ligação do flag ao motor, com um `Chat` real em memória e o teto lido pelo getter: sem o flag o
    /// padrão do motor segue valendo (10 000, o `DEFAULT_HISTORY_LIMIT` de `crates/chat/src/outbox.rs`, que
    /// é `pub(crate)`; por isso o literal aqui); `0` tira o teto; `N` o troca. Cada caso usa um `Chat` novo,
    /// para que o estado de um não esconda a falha do outro. Falha se `apply_history_limit` chamar
    /// `set_history_limit(None)` sem o flag (1º caso: `None` no lugar de `Some(10_000)`), se ignorar o flag
    /// (2º e 3º casos: ficam em `Some(10_000)`) ou se aplicar sempre o mesmo valor (o 3º diverge do 2º e do padrão).
    #[test]
    fn history_limit_flag_absent_keeps_the_engine_default_and_present_overrides_it() {
        let nz = std::num::NonZeroUsize::new;
        let fresh_chat = || {
            Chat::new(
                &StandaloneIdentity::generate(),
                &DeviceKey::generate(),
                NodeConfig {
                    mdns: false,
                    ..Default::default()
                },
            )
            .unwrap()
        };

        let mut without_flag = fresh_chat();
        assert_eq!(
            without_flag.history_limit(),
            nz(10_000),
            "premissa: padrão do motor"
        );
        apply_history_limit(&mut without_flag, None);
        assert_eq!(without_flag.history_limit(), nz(10_000));

        let mut zero = fresh_chat();
        apply_history_limit(&mut zero, Some(None));
        assert_eq!(zero.history_limit(), None);

        let mut capped = fresh_chat();
        apply_history_limit(&mut capped, Some(nz(3)));
        assert_eq!(capped.history_limit(), nz(3));
    }

    // ---- aprovação do convidante na CLI (P18 d PR 2, ADR 0039) ----

    #[test]
    fn approval_is_off_by_default_and_require_approval_turns_it_on() {
        assert!(!parse(&[], None).unwrap().require_approval);
        let args = parse(&["--no-mdns", "--require-approval", "--no-nostr"], None).unwrap();
        assert!(args.require_approval && !args.open_admission && !args.mdns);
    }

    /// A biblioteca ignora a aprovação com o portão aberto; na CLI isso seria uma falsa sensação de
    /// proteção, então a combinação é erro de uso, em qualquer ordem.
    #[test]
    fn require_approval_with_open_admission_is_a_usage_error() {
        for argv in [
            ["--require-approval", "--open-admission"],
            ["--open-admission", "--require-approval"],
        ] {
            let Err(error) = parse(&argv, None) else {
                panic!("{argv:?}: esperava erro de uso");
            };
            assert!(
                error.contains("--require-approval") && error.contains("--open-admission"),
                "{error}"
            );
        }
    }

    /// P26a: o relay (`--serve-relay`) retorna em `main` antes de ligar o teto do histórico e não guarda
    /// histórico nenhum, então `--history-limit` seria aceito e ignorado em silêncio. Vira erro de uso,
    /// em qualquer ordem e também com `0` (que é um uso do flag, "sem teto"). Todos os casos são
    /// coletados, para que um não esconda a falha do outro.
    #[test]
    fn history_limit_with_serve_relay_is_a_usage_error() {
        let mut wrong = Vec::new();
        for argv in [
            ["--serve-relay", "--history-limit", "3"],
            ["--history-limit", "3", "--serve-relay"],
            ["--serve-relay", "--history-limit", "0"],
        ] {
            match parse(&argv, None) {
                Ok(_) => wrong.push(format!("{argv:?}: aceitou")),
                Err(error)
                    if error.contains("--history-limit") && error.contains("--serve-relay") => {}
                Err(error) => wrong.push(format!("{argv:?}: erro sem os dois flags: {error}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// Controle do teste acima: cada flag sozinho segue valendo (a recusa é só da combinação).
    #[test]
    fn serve_relay_alone_and_history_limit_alone_still_parse() {
        assert!(parse(&["--serve-relay"], None).is_ok());
        assert!(parse(&["--history-limit", "3"], None).is_ok());
    }

    /// P26a (extensão): o relay retorna em `main` antes de tudo que é do chat (rede, descoberta, portão de
    /// admissão), então esses flags seriam aceitos e ignorados em silêncio. Cada um vira erro de uso que
    /// nomeia o flag e `--serve-relay`, em qualquer ordem. Os casos são coletados, para que um não esconda
    /// a falha do outro.
    #[test]
    fn serve_relay_with_a_chat_only_flag_is_a_usage_error() {
        let chat_only: [&[&str]; 9] = [
            &["--dial", "/ip4/127.0.0.1/tcp/4001"],
            &["--accept", "kin://invite/x"],
            &["--relay", "/ip4/127.0.0.1/tcp/4001"],
            &["--relay-count", "2"],
            &["--nostr-relay", "wss://relay.example"],
            &["--no-nostr"],
            &["--no-mdns"],
            &["--open-admission"],
            &["--require-approval"],
        ];
        let mut wrong = Vec::new();
        for flag in chat_only {
            let name = flag[0];
            let mut before = vec!["--serve-relay"];
            before.extend_from_slice(flag);
            let mut after = flag.to_vec();
            after.push("--serve-relay");
            for argv in [before, after] {
                match parse(&argv, None) {
                    Ok(_) => wrong.push(format!("{argv:?}: aceitou")),
                    Err(error) if error.contains(name) && error.contains("--serve-relay") => {}
                    Err(error) => {
                        wrong.push(format!("{argv:?}: erro sem o flag nem o relay: {error}"))
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// Dois flags do chat com `--serve-relay`: o erro nomeia os dois, para o usuário tirar tudo de uma vez.
    #[test]
    fn serve_relay_error_names_every_chat_only_flag() {
        let error = parse(&["--serve-relay", "--no-nostr", "--no-mdns"], None)
            .err()
            .expect("devia recusar");
        assert!(
            error.contains("--no-nostr") && error.contains("--no-mdns"),
            "{error}"
        );
    }

    /// Controle: o que o relay usa continua valendo com `--serve-relay` (a recusa é só do que ele ignora),
    /// e os flags do chat seguem valendo sem ele.
    #[test]
    fn serve_relay_still_accepts_what_the_relay_uses_and_chat_flags_still_parse_alone() {
        let relay = parse(
            &[
                "--serve-relay",
                "--data-dir",
                "/tmp/kin-r",
                "--listen",
                "/ip4/0.0.0.0/tcp/4001",
                "--external-addr",
                "/ip4/203.0.113.7/tcp/4001",
                "--relay-max-bytes",
                "1000",
                "--relay-max-circuits",
                "5",
                "--protect",
                "--no-passphrase",
            ],
            None,
        );
        assert!(relay.is_ok(), "{:?}", relay.err());
        let chat = parse(
            &[
                "--dial",
                "/ip4/127.0.0.1/tcp/4001",
                "--relay",
                "/ip4/127.0.0.1/tcp/4002",
                "--relay-count",
                "2",
                "--nostr-relay",
                "wss://relay.example",
                "--no-nostr",
                "--no-mdns",
                "--open-admission",
            ],
            None,
        );
        assert!(chat.is_ok(), "{:?}", chat.err());
        assert!(parse(&["--accept", "kin://invite/x", "--require-approval"], None).is_ok());
    }

    fn request() -> (PeerId, IdentityId) {
        (PeerId::random(), StandaloneIdentity::generate().id())
    }

    /// Sem pedido nenhum, diz isso. Com um pedido só, mas sem Peer ID (ou com prefixo curto ou que não casa),
    /// **não age**: lista (auditoria do #278, M1 e B7: o pedido único de agora pode não ser o que o dono viu).
    #[test]
    fn pick_request_never_acts_without_a_real_peer_id() {
        let Err(none) = pick_request("", &[]) else {
            panic!("sem pedidos devia ser erro");
        };
        assert!(none.contains("nenhum pedido"), "{none}");

        let only = request();
        let full = only.0.to_string();
        for prefix in ["", "1", "12D3KooW", &full[..11], "naoexiste00000"] {
            let Err(listing) = pick_request(prefix, std::slice::from_ref(&only)) else {
                panic!("{prefix:?}: devia listar, não agir");
            };
            assert!(listing.contains(&full), "{prefix:?}: {listing}");
        }
        assert_eq!(
            pick_request(&full[..12], std::slice::from_ref(&only)),
            Ok(only.0)
        );
    }

    /// Com vários pedidos e sem prefixo que decida, nada é aprovado: a resposta lista peer e identidade.
    #[test]
    fn pick_request_with_several_requests_lists_them_and_does_not_act() {
        let (a, b) = (request(), request());
        let pending = [a.clone(), b.clone()];
        for prefix in ["", "12D3KooW", "naoexiste"] {
            let Err(listing) = pick_request(prefix, &pending) else {
                panic!("{prefix:?}: devia listar, não agir");
            };
            for (peer, identity) in &pending {
                assert!(listing.contains(&peer.to_string()), "{prefix:?}: {listing}");
                assert!(
                    listing.contains(&identity.to_base58()),
                    "{prefix:?}: {listing}"
                );
            }
        }
    }

    /// O Peer ID inteiro, ou um prefixo que só um pedido tem, escolhe o pedido.
    #[test]
    fn pick_request_by_full_id_or_unique_prefix() {
        let (a, b) = (request(), request());
        let pending = [a.clone(), b.clone()];
        assert_eq!(pick_request(&a.0.to_string(), &pending), Ok(a.0));
        assert_eq!(pick_request(&b.0.to_string(), &pending), Ok(b.0));
        let unique = &b.0.to_string()[..16];
        assert_eq!(pick_request(unique, &pending), Ok(b.0));
    }

    #[test]
    fn allow_and_deny_replies_say_what_happened() {
        let approved = allow_reply("12D3KooWPeer", Ok(true));
        assert!(
            approved.contains("12D3KooWPeer") && approved.contains("aprovado"),
            "{approved}"
        );
        let stale = allow_reply("12D3KooWPeer", Ok(false));
        assert!(stale.contains("nada foi aprovado"), "{stale}");
        assert!(allow_reply("12D3KooWPeer", Err(Error::InvalidInvite)).contains("não deu"));

        let denied = deny_reply("12D3KooWPeer", true);
        assert!(
            denied.contains("12D3KooWPeer") && denied.contains("negado"),
            "{denied}"
        );
        // o `deny` não revoga o link (decisão do dono, 2026-11-21): a resposta diz como encerrá-lo
        assert!(
            denied.contains("segue vivo") && denied.contains("/revoke-invite"),
            "{denied}"
        );
        assert!(deny_reply("12D3KooWPeer", false).contains("nenhum pedido"));
    }

    /// O aviso do pedido diz **quem** (peer e identidade apresentada) e os dois comandos; o `/deny` não
    /// revoga. O prefixo "(pedido de entrada de" é o que o lab procura.
    #[test]
    fn the_admission_request_notice_names_who_and_the_commands() {
        let notice = admission_requested_notice("12D3KooWPeer", "IdentidadeBase58");
        assert!(
            notice.starts_with("(pedido de entrada de 12D3KooWPeer"),
            "{notice}"
        );
        assert!(notice.contains("IdentidadeBase58"), "{notice}");
        assert!(
            notice.contains("/allow") && notice.contains("/deny"),
            "{notice}"
        );
        assert!(notice.contains("segue vivo"), "{notice}");
        // a identidade é autodeclarada (auditoria do #278, M2): o aviso não a vende como "quem é"
        assert!(notice.contains("não verificada"), "{notice}");
    }

    #[test]
    fn the_approval_mode_is_announced_at_startup() {
        let notice = approval_notice();
        assert!(
            notice.contains("--require-approval") && notice.contains("/allow"),
            "{notice}"
        );
    }

    /// Conversa refeita (P16): o aviso diz **quem** (a identidade), que o sinal não é verificável e que, se não
    /// era esperado, deve ser confirmado por outro canal; e que mensagens podem ter se perdido.
    #[test]
    fn the_reset_notice_names_the_identity_and_asks_for_confirmation() {
        let notice = reset_notice("12D3KooWPeer", "IdentidadeBase58");
        assert!(notice.contains("12D3KooWPeer"), "{notice}");
        assert!(notice.contains("IdentidadeBase58"), "{notice}");
        assert!(notice.contains("confirme por outro canal"), "{notice}");
        assert!(notice.contains("perdid"), "{notice}");
    }

    /// P35: as linhas de entrega dizem de qual device vêm e mantêm os prefixos que o lab procura.
    #[test]
    fn delivery_lines_name_the_peer_and_keep_the_old_prefixes() {
        let delivered = delivered_notice("4a327655", "12D3KooWPeer");
        assert!(delivered.starts_with("(entregue 4a327655"), "{delivered}");
        assert!(delivered.contains("12D3KooWPeer"), "{delivered}");

        let queued = queued_notice("4a327655", "12D3KooWPeer");
        assert!(
            queued.starts_with("(na fila, sai quando o peer conectar"),
            "{queued}"
        );
        assert!(queued.contains("4a327655"), "{queued}");
        assert!(queued.contains("12D3KooWPeer"), "{queued}");

        let failed = send_failed_notice("4a327655", "12D3KooWPeer", "timeout");
        assert!(failed.starts_with("(falha no envio 4a327655"), "{failed}");
        assert!(failed.contains("12D3KooWPeer"), "{failed}");
        assert!(failed.contains("timeout"), "{failed}");
    }

    /// P26a, M8b: a configuração que o `main` aplica ao `Chat` (`configure_chat`) deixa o teto do
    /// histórico como o flag manda: sem `--history-limit` o padrão do motor (10 000, `pub(crate)` em
    /// `outbox.rs`, por isso o literal) segue valendo; `3` troca; `0` tira. Um `Chat` novo por caso.
    /// O 1º caso é o que pega um `set_history_limit(None)` colocado antes do `apply_history_limit`.
    #[test]
    fn configuring_the_chat_keeps_the_default_history_limit_without_the_flag() {
        let nz = std::num::NonZeroUsize::new;
        let configured = |argv: &[&str]| {
            let mut chat = Chat::new(
                &StandaloneIdentity::generate(),
                &DeviceKey::generate(),
                NodeConfig {
                    mdns: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let args = parse(argv, None).unwrap();
            configure_chat(&mut chat, &args);
            chat.history_limit()
        };

        assert_eq!(configured(&[]), nz(10_000), "sem o flag, o padrão do motor");
        assert_eq!(configured(&["--history-limit", "3"]), nz(3));
        assert_eq!(configured(&["--history-limit", "0"]), None);
        // Acima do padrão: o flag não é limitado por um teto escondido (P26a, `.min(10_000)`).
        assert_eq!(configured(&["--history-limit", "10001"]), nz(10_001));
        assert_eq!(configured(&["--history-limit", "1000000"]), nz(1_000_000));
    }

    /// P26a: o aviso da poda do histórico diz com quem, o teto, que as mais antigas somem sem volta
    /// e que o aviso não se repete (a poda seguinte é calada).
    #[test]
    fn the_history_pruned_notice_names_the_contact_the_limit_and_that_it_is_final() {
        let notice = history_pruned_notice("Contato58", 10_000);
        assert!(notice.contains("Contato58"), "{notice}");
        assert!(
            notice.contains("10000") || notice.contains("10 000"),
            "{notice}"
        );
        assert!(notice.contains("sem volta"), "{notice}");
        assert!(notice.contains("não se repete"), "{notice}");
    }

    /// P34: o aviso de peer não admitido diz quem e os caminhos para admitir.
    #[test]
    fn the_not_admitted_notice_names_the_peer_and_the_ways_in() {
        let notice = not_admitted_notice("12D3KooWPeer");
        assert!(notice.contains("12D3KooWPeer"), "{notice}");
        assert!(notice.contains("não admitido"), "{notice}");
        assert!(notice.contains("/invite"), "{notice}");
        assert!(notice.contains("/accept"), "{notice}");
        assert!(notice.contains("--dial"), "{notice}");
        // `/trust` não abre o portão para estranho (o `Hello` dele não traz certificado): fora do aviso.
        assert!(!notice.contains("/trust"), "{notice}");
    }

    /// P41 (a): o aviso de prova ignorada diz quem mandou, de quem é a prova e o fato (já há uma mais nova).
    /// Só o fato: nenhum conselho, porque como corrigir a causa provável (rotação com o relógio atrasado) não
    /// foi verificado no código (`cold.rs` não trata o relógio).
    #[test]
    fn the_ignored_proof_notice_states_the_fact_and_gives_no_advice() {
        let notice = freshness_not_kept_notice("12D3KooWPeer", "IdBase58");
        assert!(notice.contains("12D3KooWPeer"), "{notice}");
        assert!(notice.contains("IdBase58"), "{notice}");
        assert!(notice.contains("ignorada"), "{notice}");
        assert!(notice.contains("já guardo uma prova mais nova"), "{notice}");
        assert!(!notice.contains("rotat"), "{notice}");
        assert!(!notice.contains("rode"), "{notice}");
    }

    /// P41 (s) + P31 (bb): o aviso de linha substituída diz quem mandou, de quem é a prova e o limite: não
    /// dá para saber se a que havia era mais nova. A linha pode ser ilegível (não decodifica) ou inválida
    /// (decodifica, mas a assinatura não confere).
    #[test]
    fn the_replaced_row_notice_says_it_cannot_tell_if_the_old_proof_was_newer() {
        let notice = freshness_row_replaced_notice("12D3KooWPeer", "IdBase58");
        assert!(notice.contains("12D3KooWPeer"), "{notice}");
        assert!(notice.contains("IdBase58"), "{notice}");
        assert!(
            notice.contains("linha inválida ou ilegível do banco"),
            "{notice}"
        );
        assert!(
            notice.contains("não dá para saber se a anterior era mais nova"),
            "{notice}"
        );
    }

    /// O modo de admissão aparece na partida: aberto como aviso, fechado como informação.
    #[test]
    fn the_admission_mode_is_announced_at_startup() {
        let open = admission_notice(true);
        assert!(open.starts_with("aviso:") && open.contains("aberta"));
        assert!(admission_notice(false).contains("fechada"));
    }

    /// `--require-invite` virou o padrão (PR 3b): a flag antiga some, e quem a passava vê um erro claro.
    #[test]
    fn the_old_require_invite_flag_is_gone() {
        assert!(parse(&["--require-invite"], None).is_err());
    }

    #[test]
    fn slash_invites_without_any_invite_says_so() {
        let text = invites_reply(&[], 1_000);
        assert!(text.contains("nenhum convite"), "{text:?}");
    }

    #[test]
    fn slash_invites_lists_each_id_with_the_time_left() {
        let now = 1_000_000;
        let text = invites_reply(
            &[
                live("a1b2c3d4", now + 24 * 3600 - 60),
                live("0f0f0f0f", now + 90 * 60),
                live("deadbeef", now + 5 * 60),
                live("cafe0001", now + 20),
            ],
            now,
        );
        assert_eq!(text.lines().count(), 4, "uma linha por convite: {text}");
        for (id, left) in [
            ("a1b2c3d4", "23 h 59 min"),
            ("0f0f0f0f", "1 h 30 min"),
            ("deadbeef", "5 min"),
            ("cafe0001", "menos de 1 min"),
        ] {
            let line = text.lines().find(|l| l.contains(id)).expect(id);
            assert!(line.contains(left), "{id} deveria mostrar {left:?}: {line}");
        }
    }

    #[test]
    fn slash_invites_never_prints_a_link_or_more_than_the_id() {
        let text = invites_reply(&[live("a1b2c3d4", 2_000)], 1_000);
        assert!(!text.contains("kin://"), "{text}");
        assert!(text.contains("a1b2c3d4"), "{text}");
    }

    #[test]
    fn slash_revoke_invite_replies_for_each_outcome() {
        let revoked = revoke_invite_reply("a1b2", Ok(true));
        assert!(
            revoked.contains("revogado") && revoked.contains("a1b2"),
            "{revoked}"
        );

        let none = revoke_invite_reply("zzzz", Ok(false));
        assert!(
            none.contains("nenhum convite") && none.contains("zzzz"),
            "{none}"
        );

        // Prefixo curto ou ambíguo: o erro da biblioteca vira uma dica que diz o mínimo.
        let invalid = revoke_invite_reply("a1", Err(Error::InvalidInvite));
        assert!(
            invalid.contains('4') && invalid.contains("mais de um"),
            "{invalid}"
        );

        let other = revoke_invite_reply("a1b2", Err(Error::Malformed));
        assert!(other.contains("não deu para revogar"), "{other}");
    }

    // ---- remoção da cópia da mestra (P30 fatia 6, ADR 0035) ----

    #[test]
    fn the_pair_flag_no_longer_exists() {
        // `--pair ARQUIVO` importava a mestra de outro device: agora é uma flag desconhecida.
        assert!(parse(&["--pair", "arquivo"], None).is_err());
        assert!(parse(&["--pair", "-"], None).is_err());
        // controle: uma flag válida segue sendo aceita
        assert!(parse(&["--no-nostr"], None).is_ok());
    }

    #[test]
    fn the_slash_pair_reply_depends_on_the_mode_and_carries_no_link() {
        let master = StandaloneIdentity::generate();
        let key = kin_identity::AuthorityKey::generate();
        let chain = master.certify_authority(&key.public_key(), 1).unwrap();
        let primary = kin_identity::AuthorityIdentity::new(key, chain).unwrap();
        let paired = keys::LocalIdentity::Paired(master.id());
        let master = keys::LocalIdentity::Master(Box::new(master));
        let primary = keys::LocalIdentity::Primary(Box::new(primary));

        // Master: o caminho é uma identidade NOVA, e o texto tem de dizer isso.
        let text = pair_reply(&master);
        for needle in [
            "kin cold init",
            "kin pair request",
            "identidade NOVA",
            "identity.key",
        ] {
            assert!(text.contains(needle), "o Master não ouve {needle}: {text}");
        }
        // Primário: só `kin pair answer`; mandá-lo rodar `kin cold init` criaria uma segunda identidade.
        let text = pair_reply(&primary);
        assert!(text.contains("kin pair answer"), "{text}");
        assert!(!text.contains("kin cold init"), "{text}");
        // Pareado: quem adiciona devices é o primário.
        let text = pair_reply(&paired);
        assert!(text.contains("primário"), "{text}");
        assert!(!text.contains("kin cold init"), "{text}");
        // Nenhuma resposta pode disparar a própria trava nem sugerir o link antigo.
        for mode in [&master, &primary, &paired] {
            assert!(!is_pair_link(pair_reply(mode)));
        }
    }

    #[test]
    fn the_send_guard_still_blocks_an_old_pair_link_but_not_other_links() {
        assert!(is_pair_link("kin://pair/AAAA"));
        assert!(is_pair_link("olha isso kin://pair/AAAA ok?"));
        // pedido e certificado do pareamento novo não carregam a mestra
        assert!(!is_pair_link("kin://pair-request/AAAA"));
        assert!(!is_pair_link("kin://pair-cert/AAAA"));
        assert!(!is_pair_link("kin://invite/AAAA"));
        assert!(!is_pair_link("oi, tudo bem?"));
    }

    #[test]
    fn key_flags_are_parsed() {
        let args = parse(&["--passphrase-file", "/s/p", "--protect"], None).unwrap();
        assert_eq!(args.keys.passphrase_file, Some(PathBuf::from("/s/p")));
        assert!(args.keys.protect);
        assert!(!args.keys.no_passphrase);
        let args = parse(&["--no-passphrase"], None).unwrap();
        assert!(args.keys.no_passphrase);
        assert_eq!(args.keys.passphrase_file, None);
    }

    #[test]
    fn key_options_default_to_nothing_requested() {
        let args = parse(&[], None).unwrap();
        assert_eq!(args.keys, keys::KeyOptions::default());
    }

    #[test]
    fn the_environment_variable_supplies_the_passphrase_file() {
        let args = parse(&[], Some("/env/p")).unwrap();
        assert_eq!(args.keys.passphrase_file, Some(PathBuf::from("/env/p")));
    }

    #[test]
    fn the_flag_beats_the_environment_variable() {
        let args = parse(&["--passphrase-file", "/flag/p"], Some("/env/p")).unwrap();
        assert_eq!(args.keys.passphrase_file, Some(PathBuf::from("/flag/p")));
    }

    #[test]
    fn an_empty_environment_variable_counts_as_unset() {
        let args = parse(&[], Some("")).unwrap();
        assert_eq!(args.keys.passphrase_file, None);
    }

    #[test]
    fn no_passphrase_ignores_the_environment_variable() {
        let args = parse(&["--no-passphrase"], Some("/env/p")).unwrap();
        assert!(args.keys.no_passphrase);
        assert_eq!(args.keys.passphrase_file, None);
    }

    /// `--keyring` (P13, ADR 0047) vence a variável de ambiente, como `--no-passphrase`: quem a deixou
    /// no shell não pode ver `--keyring` recusado por causa dela.
    #[test]
    fn keyring_ignores_the_environment_variable() {
        let args = parse(&["--keyring"], Some("/env/p")).unwrap();
        assert!(args.keys.keyring);
        assert_eq!(args.keys.passphrase_file, None);
        // Controle: sem `--keyring` a variável segue valendo.
        let without = parse(&[], Some("/env/p")).unwrap();
        assert!(!without.keys.keyring);
        assert_eq!(without.keys.passphrase_file, Some(PathBuf::from("/env/p")));
    }

    #[test]
    fn passphrase_file_without_a_value_is_an_error() {
        assert!(parse(&["--passphrase-file"], None).is_err());
    }

    #[test]
    fn unknown_flags_are_still_refused() {
        assert!(parse(&["--nao-existe"], None).is_err());
    }

    fn entry(seq: u64, outgoing: bool, id: u8, parent: Option<u8>, text: &str) -> HistoryEntry {
        HistoryEntry {
            seq,
            outgoing,
            message: Message {
                id: MessageId::from_bytes([id; 16]),
                parent: parent.map(|p| MessageId::from_bytes([p; 16])),
                sent_at_ms: 0,
                text: text.to_string(),
            },
        }
    }

    #[test]
    fn history_without_arguments_uses_the_current_conversation_and_the_default_count() {
        assert_eq!(parse_history_args(""), Ok((String::new(), DEFAULT_HISTORY)));
    }

    #[test]
    fn history_with_only_digits_is_a_count() {
        assert_eq!(parse_history_args("5"), Ok((String::new(), 5)));
    }

    #[test]
    fn history_with_a_prefix_and_a_count() {
        assert_eq!(parse_history_args("3xK 7"), Ok(("3xK".to_string(), 7)));
    }

    #[test]
    fn history_with_only_a_prefix_uses_the_default_count() {
        assert_eq!(
            parse_history_args("3xK"),
            Ok(("3xK".to_string(), DEFAULT_HISTORY))
        );
    }

    #[test]
    fn history_with_a_numeric_prefix_needs_the_count_too() {
        assert_eq!(parse_history_args("12 4"), Ok(("12".to_string(), 4)));
    }

    #[test]
    fn history_count_above_the_cap_becomes_the_cap() {
        assert_eq!(parse_history_args("999"), Ok((String::new(), MAX_HISTORY)));
    }

    #[test]
    fn history_rejects_a_zero_or_non_numeric_count_and_extra_arguments() {
        assert!(parse_history_args("0").is_err());
        assert!(parse_history_args("3xK 0").is_err());
        assert!(parse_history_args("3xK abc").is_err());
        assert!(parse_history_args("3xK 5 9").is_err());
    }

    #[test]
    fn a_sent_entry_reads_voce_and_a_received_one_reads_peer() {
        assert_eq!(
            format_entry(&entry(1, true, 0xab, None, "oi")),
            "[abababab] você: oi"
        );
        assert_eq!(
            format_entry(&entry(2, false, 0xcd, None, "olá")),
            "[cdcdcdcd] peer: olá"
        );
    }

    #[test]
    fn a_reply_shows_the_short_id_of_its_parent() {
        assert_eq!(
            format_entry(&entry(3, false, 0xcd, Some(0xab), "sim")),
            "[cdcdcdcd] peer ↳ abababab: sim"
        );
        assert_eq!(
            format_entry(&entry(4, true, 0xef, Some(0xcd), "ok")),
            "[efefefef] você ↳ cdcdcdcd: ok"
        );
    }

    #[test]
    fn tail_keeps_the_last_n_in_the_original_order() {
        let all: Vec<_> = (1..=5)
            .map(|i| entry(i, true, i as u8, None, "x"))
            .collect();
        let last: Vec<u64> = tail(all, 2).iter().map(|e| e.seq).collect();
        assert_eq!(last, vec![4, 5]);
    }

    #[test]
    fn tail_of_a_short_or_empty_history_returns_all_of_it() {
        let all: Vec<_> = (1..=3)
            .map(|i| entry(i, true, i as u8, None, "x"))
            .collect();
        assert_eq!(tail(all, 10).len(), 3);
        assert!(tail(Vec::new(), 10).is_empty());
    }

    #[test]
    fn hints_trust_for_another_person() {
        let me = StandaloneIdentity::generate().id();
        let other = StandaloneIdentity::generate().id();
        assert!(should_hint_trust(&other, &me));
    }

    #[test]
    fn no_trust_hint_for_a_sibling() {
        let me = StandaloneIdentity::generate().id();
        assert!(!should_hint_trust(&me.clone(), &me));
    }

    #[test]
    fn identity_of_finds_the_identity_seen_for_that_peer() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let (x, y) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let met = vec![(a, x.clone()), (b, y.clone())];
        assert_eq!(identity_of(&met, a), Some(x));
        assert_eq!(identity_of(&met, b), Some(y));
    }

    #[test]
    fn without_a_prefix_the_current_conversations_identity_is_chosen() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let (x, y) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let met = vec![(a, x.clone()), (b, y.clone())];
        assert_eq!(resolve_identity("", Some(b), &met), Resolved::One(y));
        assert_eq!(resolve_identity("", Some(a), &met), Resolved::One(x));
    }

    #[test]
    fn without_a_prefix_and_without_a_conversation_nothing_is_chosen() {
        let met = vec![(PeerId::random(), StandaloneIdentity::generate().id())];
        assert_eq!(resolve_identity("", None, &met), Resolved::Unknown);
        assert_eq!(
            resolve_identity("", Some(PeerId::random()), &met),
            Resolved::Unknown
        );
    }

    #[test]
    fn a_unique_prefix_chooses_that_identity() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let (x, y) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        let met = vec![(a, x.clone()), (b, y)];
        // O base58 inteiro de `x` é um prefixo que só `x` tem.
        assert_eq!(
            resolve_identity(&x.to_base58(), None, &met),
            Resolved::One(x)
        );
    }

    #[test]
    fn a_prefix_shared_by_two_identities_is_ambiguous_and_one_matching_nothing_is_unknown() {
        let met = vec![
            (PeerId::random(), StandaloneIdentity::generate().id()),
            (PeerId::random(), StandaloneIdentity::generate().id()),
        ];
        let shared = &met[0].1.to_base58()[..4];
        assert!(met[1].1.to_base58().starts_with(shared));
        assert_eq!(resolve_identity(shared, None, &met), Resolved::Ambiguous);
        assert_eq!(resolve_identity("zzzzzz", None, &met), Resolved::Unknown);
    }

    #[test]
    fn two_devices_of_the_same_identity_are_one_choice() {
        let (a, b, c) = (PeerId::random(), PeerId::random(), PeerId::random());
        let (x, y) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        // Não consecutivos: `dedup` sozinho não os juntaria.
        let met = vec![(a, x.clone()), (b, y), (c, x.clone())];
        assert_eq!(
            resolve_identity(&x.to_base58(), None, &met),
            Resolved::One(x)
        );
    }

    #[test]
    fn identity_of_is_none_for_a_peer_never_ready() {
        let met = vec![(PeerId::random(), StandaloneIdentity::generate().id())];
        assert_eq!(identity_of(&met, PeerId::random()), None);
        assert_eq!(identity_of(&[], PeerId::random()), None);
    }

    #[test]
    fn two_devices_of_one_identity_resolve_to_the_same_identity() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let x = StandaloneIdentity::generate().id();
        let met = vec![(a, x.clone()), (b, x.clone())];
        assert_eq!(identity_of(&met, a), identity_of(&met, b));
        assert_eq!(identity_of(&met, a), Some(x));
    }

    // ---- `--serve-relay` não toca no `db.key` nem nos bancos (P13, ADR 0045) ----

    /// Custo mínimo do Argon2 (o `open_keys` de produção recebe `DEFAULT`).
    const FAST: kin_identity::KdfParams = kin_identity::KdfParams::MIN;

    /// Diretório de dados novo + arquivo de senha (0600, como o `read_passphrase_file` exige).
    fn data_dir_and_passphrase() -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let pass = dir.path().join("senha.txt");
        std::fs::write(&pass, "senha-de-teste-p13\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        (dir, pass)
    }

    /// `kin --data-dir <dir> --passphrase-file <pass> [extra...]`; `relay` acrescenta `--serve-relay`.
    fn key_args(dir: &Path, pass: &Path, relay: bool, extra: &[&str]) -> Args {
        let mut argv = vec![
            "--data-dir",
            dir.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        if relay {
            argv.push("--serve-relay");
        }
        parse(&argv, None).unwrap()
    }

    fn plain_database(path: &Path) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE t (v TEXT NOT NULL); INSERT INTO t (v) VALUES ('p13'); PRAGMA user_version = 3;",
        )
        .unwrap();
    }

    /// O relay não abre banco: com chaves seladas e sem `db.key`, não cria um (o caminho normal cria,
    /// como no teste seguinte). Só o `device.key` é criado e devolvido: a identidade não (P31 (g)).
    #[test]
    fn serve_relay_with_sealed_keys_does_not_create_a_db_key() {
        let (dir, pass) = data_dir_and_passphrase();
        let args = key_args(dir.path(), &pass, true, &[]);
        let (identity, _, db_key, _, _) = open_keys(&args, FAST).unwrap();
        assert!(identity.is_none(), "o relay não abre identidade");
        assert!(db_key.is_none(), "o relay não devolve chave de banco");
        assert!(
            !dir.path().join(keys::DB_KEY_FILE).exists(),
            "o relay criou o db.key"
        );
        let device = dir.path().join("device.key");
        assert!(
            kin_identity::key_file_is_sealed(&device).unwrap(),
            "device.key devia existir e estar selado"
        );
        assert!(
            !dir.path().join("identity.key").exists(),
            "o relay criou a mestra, que não usa"
        );
    }

    /// A outra metade: o caminho do chat, com as mesmas chaves seladas, segue criando o `db.key`. Sem isto
    /// a correção do relay poderia ter removido a criação no caminho errado.
    #[test]
    fn the_chat_path_with_sealed_keys_still_creates_the_db_key() {
        let (dir, pass) = data_dir_and_passphrase();
        let args = key_args(dir.path(), &pass, false, &[]);
        let (_, _, db_key, _, _) = open_keys(&args, FAST).unwrap();
        assert!(db_key.is_some(), "o chat precisa da chave dos bancos");
        let path = dir.path().join(keys::DB_KEY_FILE);
        assert!(kin_identity::key_file_is_sealed(&path).unwrap());
    }

    // ---- `--keyring` em `open_keys` (P13, ADR 0047); o store é o mock do `keyring-core` ----

    fn keyring_args(dir: &Path, relay: bool) -> Args {
        let mut argv = vec!["--data-dir", dir.to_str().unwrap(), "--keyring"];
        if relay {
            argv.push("--serve-relay");
        }
        parse(&argv, None).unwrap()
    }

    /// Cria as chaves com a senha do arquivo e grava essa senha no keyring (como `kin keyring save`).
    fn dir_with_the_passphrase_in_the_keyring(relay: bool) -> (tempfile::TempDir, PathBuf) {
        os_keyring::use_mock_store();
        let (dir, pass) = data_dir_and_passphrase();
        let _ = open_keys(&key_args(dir.path(), &pass, relay, &[]), FAST).unwrap();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        os_keyring::save_verified(dir.path(), &secret).unwrap();
        (dir, pass)
    }

    /// A ligação que faltava entre `decide` e `os_keyring::load`: com `--keyring`, `open_keys` abre as
    /// chaves do diretório com a senha que veio do keyring (a mesma identidade que o arquivo abriria).
    #[test]
    fn open_keys_with_keyring_opens_the_keys_with_the_stored_passphrase() {
        let (dir, pass) = dir_with_the_passphrase_in_the_keyring(false);
        let (by_file, _, _, _, _) =
            open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
        let (by_keyring, _, db_key, _, _) =
            open_keys(&keyring_args(dir.path(), false), FAST).unwrap();
        assert_eq!(
            by_keyring.expect("o chat devolve a identidade").id(),
            by_file.expect("o chat devolve a identidade").id()
        );
        assert!(db_key.is_some(), "o chat precisa da chave dos bancos");
    }

    /// O relay com `--keyring`: abre as chaves e segue sem `db.key` (nem cria um).
    #[test]
    fn open_keys_with_keyring_serves_a_relay_without_a_db_key() {
        let (dir, _) = dir_with_the_passphrase_in_the_keyring(true);
        let (_, _, db_key, _, _) = open_keys(&keyring_args(dir.path(), true), FAST).unwrap();
        assert!(db_key.is_none());
        assert!(!dir.path().join(keys::DB_KEY_FILE).exists());
    }

    /// A recusa do relay de criar o `device.key` ao lado da mestra não tem a ver com a senha do keyring: a
    /// dica de `kin keyring save` só vale para erro de senha (achado da revisão do #677).
    #[test]
    fn the_relay_refusal_to_create_a_device_key_gets_no_keyring_hint() {
        os_keyring::use_mock_store();
        let (dir, pass) = data_dir_and_passphrase();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
        std::fs::remove_file(dir.path().join("device.key")).unwrap();
        os_keyring::save_verified(dir.path(), &secret).unwrap();

        let err = open_keys(&keyring_args(dir.path(), true), FAST)
            .err()
            .expect("o relay devia recusar")
            .to_string();

        assert!(err.contains("device.key"), "{err}");
        assert!(!err.contains("kin keyring save"), "{err}");
    }

    /// P31 (f8): a recusa de criar a mestra num diretório sem `identity.key` (só `device.key`, com ou sem
    /// `mls.sqlite`) também não é de senha, então não ganha a dica do keyring.
    #[test]
    fn the_missing_master_refusal_gets_no_keyring_hint() {
        os_keyring::use_mock_store();
        for with_state in [false, true] {
            let (dir, pass) = data_dir_and_passphrase();
            let secret = keys::read_passphrase_file(&pass).unwrap();
            keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
            std::fs::remove_file(dir.path().join("identity.key")).unwrap();
            if with_state {
                std::fs::write(dir.path().join("mls.sqlite"), b"").unwrap();
            }
            os_keyring::save_verified(dir.path(), &secret).unwrap();

            let err = open_keys(&keyring_args(dir.path(), false), FAST)
                .err()
                .expect("o chat devia recusar")
                .to_string();

            assert!(
                err.contains("identity.key"),
                "with_state={with_state}: {err}"
            );
            assert!(
                !err.contains("kin keyring save"),
                "with_state={with_state}: {err}"
            );
        }
    }

    /// Entrada velha (senha trocada por `kin passwd`): erro que cita o keyring e manda regravar, sem
    /// alterar arquivo. Controle: uma senha errada por arquivo NÃO recebe a dica do keyring.
    #[test]
    fn open_keys_with_a_stale_keyring_entry_points_to_keyring_save() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, pass) = dir_with_the_passphrase_in_the_keyring(false);
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::change_passphrase(dir.path(), &secret, b"senha nova", FAST).unwrap();
        let before = std::fs::read(dir.path().join("identity.key")).unwrap();

        let err = open_keys(&keyring_args(dir.path(), false), FAST)
            .err()
            .expect("a entrada velha não abre as chaves")
            .to_string();
        assert!(err.contains("kin keyring save"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join("identity.key")).unwrap(),
            before
        );

        let wrong = dir.path().join("errada.txt");
        std::fs::write(&wrong, "outra senha qualquer\n").unwrap();
        std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o600)).unwrap();
        let by_file = open_keys(&key_args(dir.path(), &wrong, false, &[]), FAST)
            .err()
            .expect("senha errada por arquivo falha")
            .to_string();
        assert!(!by_file.contains("keyring"), "{by_file}");
    }

    /// Fora do caso feliz (dir novo): o relay num diretório do chat com `db.key` ilegível não falha por
    /// ele. O chat falha neste mesmo diretório (premissa: é o `db.key` que o derruba), o relay não, e o
    /// arquivo fica byte a byte igual.
    #[test]
    fn serve_relay_ignores_a_db_key_it_could_not_open() {
        let (dir, pass) = data_dir_and_passphrase();
        // Chaves (com a identidade) pelo caminho do chat: o relay não cria a mestra.
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
        let db_key = dir.path().join(keys::DB_KEY_FILE);
        std::fs::write(&db_key, b"isto nao e um db.key").unwrap();

        let chat = key_args(dir.path(), &pass, false, &[]);
        assert!(open_keys(&chat, FAST).is_err(), "o chat devia recusar");

        let relay = key_args(dir.path(), &pass, true, &[]);
        let (_, _, opened, _, _) = open_keys(&relay, FAST).unwrap();
        assert!(opened.is_none());
        assert_eq!(std::fs::read(&db_key).unwrap(), b"isto nao e um db.key");
    }

    /// Com `--protect` o caminho do chat cifra no lugar o banco em claro; o relay não pode migrar banco
    /// nenhum (nem ler: o arquivo e o `db.key` ficam byte a byte iguais).
    #[test]
    fn serve_relay_with_protect_leaves_a_plain_database_and_the_db_key_untouched() {
        let (dir, pass) = data_dir_and_passphrase();
        let _ = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
        let database = dir.path().join("mls.sqlite");
        plain_database(&database);
        let (database_before, key_before) = (
            std::fs::read(&database).unwrap(),
            std::fs::read(dir.path().join(keys::DB_KEY_FILE)).unwrap(),
        );

        // Controle: o chat, numa cópia do mesmo estado, migra o banco (é o que o relay não pode fazer).
        let copy = tempfile::tempdir().unwrap();
        for name in [
            "identity.key",
            "device.key",
            keys::DB_KEY_FILE,
            "mls.sqlite",
        ] {
            std::fs::copy(dir.path().join(name), copy.path().join(name)).unwrap();
        }
        let chat = key_args(copy.path(), &pass, false, &["--protect"]);
        let _ = open_keys(&chat, FAST).unwrap();
        assert_eq!(
            kin_crypto::db_kind(&copy.path().join("mls.sqlite")).unwrap(),
            kin_crypto::DbKind::Encrypted,
            "o chat com --protect devia migrar o banco"
        );

        let relay = key_args(dir.path(), &pass, true, &["--protect"]);
        let _ = open_keys(&relay, FAST).unwrap();

        assert_eq!(
            kin_crypto::db_kind(&database).unwrap(),
            kin_crypto::DbKind::Plain,
            "o relay migrou o banco"
        );
        assert_eq!(std::fs::read(&database).unwrap(), database_before);
        assert_eq!(
            std::fs::read(dir.path().join(keys::DB_KEY_FILE)).unwrap(),
            key_before
        );
    }

    /// Sem `--protect`, o chat recusa banco em claro com chaves seladas; o relay não olha o banco: abre,
    /// não cria `db.key` e deixa o banco byte a byte igual.
    #[test]
    fn serve_relay_ignores_a_plain_database_without_protect() {
        let (dir, pass) = data_dir_and_passphrase();
        // As chaves (com a identidade) vêm do caminho do chat, sem `db.key`: o relay já não cria a mestra, e
        // um `mls.sqlite` sem identidade não é um diretório que o relay aceite.
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
        let database = dir.path().join("mls.sqlite");
        plain_database(&database);
        let before = std::fs::read(&database).unwrap();

        let chat = key_args(dir.path(), &pass, false, &[]);
        assert!(open_keys(&chat, FAST).is_err(), "o chat devia recusar");
        assert!(!dir.path().join(keys::DB_KEY_FILE).exists());

        let relay = key_args(dir.path(), &pass, true, &[]);
        let (_, _, db_key, _, _) = open_keys(&relay, FAST).unwrap();
        assert!(db_key.is_none());
        assert!(!dir.path().join(keys::DB_KEY_FILE).exists());
        assert_eq!(
            kin_crypto::db_kind(&database).unwrap(),
            kin_crypto::DbKind::Plain
        );
        assert_eq!(std::fs::read(&database).unwrap(), before);
    }

    /// Banco cifrado sem `db.key` é erro para o chat (nunca "sem chave"); o relay não abre banco, então
    /// sobe, e não inventa um `db.key` novo (que não abriria o banco).
    #[test]
    fn serve_relay_ignores_an_encrypted_database_with_no_db_key() {
        let (dir, pass) = data_dir_and_passphrase();
        let _ = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
        let database = dir.path().join("mls.sqlite");
        plain_database(&database);
        let _ = open_keys(&key_args(dir.path(), &pass, false, &["--protect"]), FAST).unwrap();
        assert_eq!(
            kin_crypto::db_kind(&database).unwrap(),
            kin_crypto::DbKind::Encrypted
        );
        std::fs::remove_file(dir.path().join(keys::DB_KEY_FILE)).unwrap();
        let before = std::fs::read(&database).unwrap();

        let chat = key_args(dir.path(), &pass, false, &[]);
        assert!(open_keys(&chat, FAST).is_err(), "o chat devia recusar");

        let relay = key_args(dir.path(), &pass, true, &[]);
        let (_, _, db_key, _, _) = open_keys(&relay, FAST).unwrap();
        assert!(db_key.is_none());
        assert!(
            !dir.path().join(keys::DB_KEY_FILE).exists(),
            "o relay criou um db.key"
        );
        assert_eq!(std::fs::read(&database).unwrap(), before);
    }

    /// O `--protect` das chaves segue valendo no relay: identidade e `device.key` em claro terminam
    /// seladas, e ainda assim nenhum `db.key` é criado.
    #[test]
    fn serve_relay_with_protect_still_seals_the_plain_keys() {
        let (dir, pass) = data_dir_and_passphrase();
        let plain = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();
        // Pelo caminho do chat: o relay já não cria a identidade (P31 (g)).
        let _ = open_keys(&plain, FAST).unwrap();
        for name in ["identity.key", "device.key"] {
            let path = dir.path().join(name);
            assert!(
                !kin_identity::key_file_is_sealed(&path).unwrap(),
                "{name} devia começar em claro"
            );
        }

        let relay = key_args(dir.path(), &pass, true, &["--protect"]);
        let (_, _, db_key, _, _) = open_keys(&relay, FAST).unwrap();
        assert!(db_key.is_none());
        for name in ["identity.key", "device.key"] {
            let path = dir.path().join(name);
            assert!(
                kin_identity::key_file_is_sealed(&path).unwrap(),
                "{name} devia ter sido selado pelo --protect"
            );
        }
        assert!(!dir.path().join(keys::DB_KEY_FILE).exists());
    }

    /// O relay só fala de chaves no aviso do `--protect`; o chat segue falando de bancos e histórico.
    #[test]
    fn the_protect_warning_mentions_databases_only_for_the_chat() {
        let relay = protect_warning(true);
        assert!(relay.contains("(chaves)"), "{relay}");
        assert!(
            !relay.contains("bancos") && !relay.contains("histórico"),
            "{relay}"
        );
        let chat = protect_warning(false);
        assert!(
            chat.contains("(chaves e bancos)") && chat.contains("histórico"),
            "{chat}"
        );
    }

    /// Antes do Argon2id (segundos de CPU, sem saída nenhuma) o kin avisa que está derivando a chave.
    #[test]
    fn the_kdf_notice_says_the_key_is_being_derived() {
        for protect in [false, true] {
            let notice = kdf_notice(protect);
            assert!(
                notice.contains("Argon2id") && notice.contains("derivando"),
                "protect={protect}: {notice}"
            );
        }
    }

    /// P31 (f3): o estado pela metade inclui "uma chave selada e a outra em claro", não só "bancos em claro".
    #[test]
    fn the_protect_notice_names_the_half_sealed_keys_state() {
        let protect = kdf_notice(true);
        assert!(
            protect.contains("uma chave selada e a outra em claro"),
            "{protect}"
        );
        assert!(
            !kdf_notice(false).contains("uma chave selada"),
            "o aviso sem --protect não tem esse estado"
        );
    }

    /// Só o `--protect` deixa um estado pela metade se interrompido, e só ele avisa disso e diz o conserto.
    #[test]
    fn only_the_protect_notice_warns_about_interrupting() {
        let protect = kdf_notice(true);
        assert!(
            protect.contains("Ctrl-C") && protect.contains("--protect de novo"),
            "{protect}"
        );
        let plain = kdf_notice(false);
        assert!(
            !plain.contains("Ctrl-C") && !plain.contains("--protect"),
            "{plain}"
        );
    }

    // ---- P31 (e): recusa depois de criar o `device.key` não pode deixar o arquivo ----

    fn plain_db_of_another_identity(path: &Path) {
        let other = tempfile::tempdir().unwrap();
        let db = other.path().join("mls.sqlite");
        let identity = StandaloneIdentity::generate();
        let device = DeviceKey::generate();
        {
            let _chat = Chat::open(&identity, &device, chat_config(), &db, None).unwrap();
        }
        std::fs::copy(db, path).unwrap();
    }

    fn encrypted_db_of_another_identity(db: &Path, db_key_path: &Path, secret: &[u8]) {
        let other = tempfile::tempdir().unwrap();
        let other_db = other.path().join("mls.sqlite");
        let other_key_path = other.path().join(keys::DB_KEY_FILE);
        let db_key = kin_identity::DbKey::generate();
        db_key.save_sealed(&other_key_path, secret, FAST).unwrap();
        let identity = StandaloneIdentity::generate();
        let device = DeviceKey::generate();
        {
            let _chat =
                Chat::open(&identity, &device, chat_config(), &other_db, Some(&db_key)).unwrap();
        }
        std::fs::copy(other_db, db).unwrap();
        std::fs::copy(other_key_path, db_key_path).unwrap();
    }

    fn chat_config() -> NodeConfig {
        NodeConfig {
            mdns: false,
            ..Default::default()
        }
    }

    #[test]
    fn a_refused_chat_open_removes_the_device_key_it_created_in_master_mode() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&dir.path().join("identity.key"))
            .unwrap();
        plain_db_of_another_identity(&dir.path().join("mls.sqlite"));
        assert!(
            !dir.path().join("device.key").exists(),
            "premissa: o diretório começa sem device.key"
        );
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();

        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            created.device_created(),
            "premissa: open_keys criou o device.key"
        );
        assert!(dir.path().join("device.key").exists());
        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::IdentityMismatch))
            ),
            "erro inesperado: {err}"
        );
        assert!(
            !dir.path().join("device.key").exists(),
            "deixou o device.key que acabou de criar depois da recusa"
        );
    }

    #[test]
    fn a_refused_chat_open_keeps_a_device_key_that_already_existed() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&dir.path().join("identity.key"))
            .unwrap();
        let device_bytes = DeviceKey::generate().to_bytes().unwrap();
        std::fs::write(dir.path().join("device.key"), &device_bytes).unwrap();
        plain_db_of_another_identity(&dir.path().join("mls.sqlite"));
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();

        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            !created.device_created(),
            "premissa: o device.key já existia"
        );
        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::IdentityMismatch))
            ),
            "erro inesperado: {err}"
        );
        assert_eq!(
            std::fs::read(dir.path().join("device.key")).unwrap(),
            device_bytes
        );
    }

    #[test]
    fn a_refused_chat_open_removes_the_device_key_it_created_in_primary_mode() {
        let (root, pass) = data_dir_and_passphrase();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        let primary = root.path().join("primary");
        crate::cold::init(
            &root.path().join("offline.key"),
            &primary,
            b"senha da mestra fria",
            secret.as_slice(),
            FAST,
            1_000,
        )
        .unwrap();
        encrypted_db_of_another_identity(
            &primary.join("mls.sqlite"),
            &primary.join(keys::DB_KEY_FILE),
            secret.as_slice(),
        );
        assert!(
            !primary.join("device.key").exists(),
            "premissa: o primário começa sem device.key"
        );
        let args = key_args(&primary, &pass, false, &[]);

        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            created.device_created(),
            "premissa: open_keys criou o device.key"
        );
        assert!(
            matches!(identity, Some(keys::LocalIdentity::Primary(_))),
            "premissa: modo primário"
        );
        let err = open_chat(
            &primary,
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::IdentityMismatch))
            ),
            "erro inesperado: {err}"
        );
        assert!(
            !primary.join("device.key").exists(),
            "deixou o device.key que acabou de criar depois da recusa"
        );
    }

    /// Texto do P31 (ab), em cópia própria do teste (mudar a produção sem querer derruba o teste).
    const PAIRED_CERTIFICATE_MISSING_TEXT: &str = "device pareado ainda sem certificado instalado: rode `kin pair accept` com o certificado que o primário devolveu (se não houver pedido pendente neste banco, peça de novo com `kin pair request`)";

    #[test]
    fn a_refused_open_paired_keeps_the_paired_device_key() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(pair::PRIMARY_ID_FILE),
            StandaloneIdentity::generate().id().to_base58(),
        )
        .unwrap();
        let device_bytes = DeviceKey::generate().to_bytes().unwrap();
        std::fs::write(dir.path().join("device.key"), &device_bytes).unwrap();
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();

        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            !created.device_created(),
            "premissa: device pareado não cria device.key"
        );
        assert!(
            matches!(identity, Some(keys::LocalIdentity::Paired(_))),
            "premissa: modo pareado"
        );
        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert_eq!(err.to_string(), PAIRED_CERTIFICATE_MISSING_TEXT);
        assert_eq!(
            format!("{err:?}"),
            PAIRED_CERTIFICATE_MISSING_TEXT,
            "Debug tem de imprimir o texto"
        );
        assert_eq!(
            std::fs::read(dir.path().join("device.key")).unwrap(),
            device_bytes
        );
    }

    /// Pareado válido (fluxo real de `pair`) com `device.key` em claro: ponto de partida do `--protect`
    /// do `open_keys` num pareado.
    fn plain_paired_dir(root: &Path) -> (PathBuf, String) {
        let primary = root.join("primary");
        let outcome = crate::cold::init(
            &root.join("offline/master.key"),
            &primary,
            b"senha da mestra",
            b"senha de teste",
            FAST,
            1_000,
        )
        .unwrap();
        let authority = keys::load_primary_identity(&primary, Some(b"senha de teste")).unwrap();
        let dir = root.join("paired");
        let shown = pair::request(&dir, &outcome.identity, None, FAST, 1_000).unwrap();
        let link = pair::answer(&authority, &shown.link, &shown.sas, 1_000).unwrap();
        pair::accept(&dir, &link, None, 1_000).unwrap();
        (dir, outcome.identity.to_base58())
    }

    /// P31 (ae): `open_keys` com `--protect` num pareado válido sela o `device.key` em claro, cria o
    /// `db.key`, migra o `mls.sqlite` em claro e mantém identidade/device; repetir é idempotente.
    #[test]
    fn open_keys_with_protect_seals_the_device_key_of_a_valid_paired_dir() {
        let (root, pass) = data_dir_and_passphrase();
        let (dir, identity) = plain_paired_dir(root.path());
        let device_path = dir.join("device.key");
        let db_path = dir.join("mls.sqlite");
        let peer_before = DeviceKey::load_with(&device_path, None).unwrap().peer_id();
        assert!(!kin_identity::key_file_is_sealed(&device_path).unwrap());
        assert_eq!(
            kin_crypto::db_kind(&db_path).unwrap(),
            kin_crypto::DbKind::Plain
        );
        assert!(!dir.join(keys::DB_KEY_FILE).exists());

        let args = key_args(&dir, &pass, false, &["--protect"]);
        let (loaded, device, db_key, created, _) = open_keys(&args, FAST).unwrap();

        let loaded = loaded.expect("pareado devolve a identidade");
        assert!(matches!(loaded, keys::LocalIdentity::Paired(_)));
        assert_eq!(loaded.id().to_base58(), identity);
        assert_eq!(device.peer_id(), peer_before);
        assert!(db_key.is_some(), "open_keys devia criar/abrir o db.key");
        assert!(!created.device_created(), "pareado não cria device.key");
        assert!(kin_identity::key_file_is_sealed(&device_path).unwrap());
        assert!(kin_identity::key_file_is_sealed(&dir.join(keys::DB_KEY_FILE)).unwrap());
        assert_eq!(
            kin_crypto::db_kind(&db_path).unwrap(),
            kin_crypto::DbKind::Encrypted
        );
        for name in ["identity.key", "authority.key", "authority.cert"] {
            assert!(
                !dir.join(name).exists(),
                "o --protect do pareado criou {name}"
            );
        }
        let device_bytes = std::fs::read(&device_path).unwrap();
        let db_key_path = dir.join(keys::DB_KEY_FILE);
        let db_key_bytes = std::fs::read(&db_key_path).unwrap();
        let db_bytes = std::fs::read(&db_path).unwrap();
        let (again, device_again, db_key_again, _, _) = open_keys(&args, FAST).unwrap();
        let again = again.expect("pareado devolve a identidade");
        assert_eq!(again.id().to_base58(), identity);
        assert_eq!(device_again.peer_id(), peer_before);
        assert!(db_key_again.is_some());
        assert_eq!(std::fs::read(&device_path).unwrap(), device_bytes);
        assert_eq!(std::fs::read(&db_key_path).unwrap(), db_key_bytes);
        assert_eq!(std::fs::read(&db_path).unwrap(), db_bytes);
    }

    /// P31 (ae): com `device.key` presente, `primary.id` inválido falha em `open_keys` antes de a senha
    /// ser lida (antes, `files_state` só via a presença e o arquivo de senha vinha primeiro).
    #[cfg(unix)]
    #[test]
    fn open_keys_refuses_an_invalid_primary_id_with_device_key_present_before_reading_the_passphrase_file()
     {
        for dangling in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let primary = dir.path().join(pair::PRIMARY_ID_FILE);
            if dangling {
                std::os::unix::fs::symlink("nao-existe", &primary).unwrap();
            } else {
                std::fs::write(&primary, "lixo").unwrap();
            }
            DeviceKey::generate()
                .save_sealed(&dir.path().join("device.key"), b"senha de teste", FAST)
                .unwrap();
            let missing_pass = dir.path().join("nao-existe.txt");
            let args = parse(
                &[
                    "--data-dir",
                    dir.path().to_str().unwrap(),
                    "--passphrase-file",
                    missing_pass.to_str().unwrap(),
                ],
                None,
            )
            .unwrap();

            let err = open_keys(&args, FAST)
                .err()
                .expect("primary.id inválido com device.key devia recusar");
            let message = err.to_string();
            if dangling {
                assert_eq!(message, "primary.id sumiu enquanto o diretório era aberto");
            } else {
                assert!(
                    message.contains("primary.id") && message.contains("corrompido"),
                    "{message}"
                );
            }
            assert!(!message.contains("arquivo de senha"), "{message}");
        }
    }

    /// P31 (ae): o `Chat` de um device pareado válido abre pelos helpers da CLI (`open_keys` +
    /// `open_chat`) sem criar mestra nem autoridade, e devolve o device e a identidade de `primary.id`.
    /// Não passa por `main`/`run` (fiação do processo real: `configure_chat`, anúncio, relays) nem
    /// pelos bancos de senha. Caracterização: passa antes e depois da correção do FIFO.
    #[test]
    fn open_chat_opens_a_valid_paired_directory_from_the_cli() {
        let root = tempfile::tempdir().unwrap();
        let (dir, identity) = plain_paired_dir(root.path());
        let primary_bytes = std::fs::read(dir.join(pair::PRIMARY_ID_FILE)).unwrap();
        let device_bytes = std::fs::read(dir.join("device.key")).unwrap();
        let args = parse(
            &["--data-dir", dir.to_str().unwrap(), "--no-passphrase"],
            None,
        )
        .unwrap();

        let (loaded, device, db_key, created, _lock) = open_keys(&args, FAST).unwrap();
        let loaded = loaded.expect("pareado devolve a identidade");
        assert!(matches!(loaded, keys::LocalIdentity::Paired(_)));
        assert!(
            !created.device_created(),
            "pareado não cria device.key (o arquivo já existia)"
        );
        let chat = open_chat(
            &dir,
            &loaded,
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .unwrap();

        assert_eq!(chat.certificate().identity().to_base58(), identity);
        assert_eq!(chat.peer_id(), device.peer_id());
        for name in ["identity.key", "authority.key", "authority.cert"] {
            assert!(!dir.join(name).exists(), "o chat criou {name}");
        }
        assert_eq!(
            std::fs::read(dir.join(pair::PRIMARY_ID_FILE)).unwrap(),
            primary_bytes
        );
        assert_eq!(std::fs::read(dir.join("device.key")).unwrap(), device_bytes);
    }

    /// P31 (ab): pareado sem `device.key` recusa antes de ler o arquivo de senha (sem prompt duplo).
    #[test]
    fn open_keys_refuses_a_paired_directory_without_device_key_before_reading_the_passphrase_file()
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(pair::PRIMARY_ID_FILE),
            StandaloneIdentity::generate().id().to_base58(),
        )
        .unwrap();
        let missing_pass = dir.path().join("nao-existe.txt");
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--passphrase-file",
                missing_pass.to_str().unwrap(),
            ],
            None,
        )
        .unwrap();

        let err = open_keys(&args, FAST)
            .err()
            .expect("pareado sem device.key devia recusar");

        let expected = "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)";
        assert_eq!(err.to_string(), expected);
        assert!(!err.to_string().contains("arquivo de senha"), "{err}");
    }

    /// P31 (ac): chave proibida junto de `primary.id` também recusa em `open_keys` antes de ler o arquivo
    /// de senha (mesmo com `--protect`, que antes motivava a orientação de chave em claro).
    #[test]
    fn open_keys_refuses_a_paired_directory_with_a_forbidden_key_before_reading_the_passphrase_file()
     {
        for name in ["identity.key", "authority.key", "authority.cert"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(pair::PRIMARY_ID_FILE),
                StandaloneIdentity::generate().id().to_base58(),
            )
            .unwrap();
            std::fs::write(dir.path().join(name), b"conteudo").unwrap();
            let missing_pass = dir.path().join("nao-existe.txt");
            let args = parse(
                &[
                    "--data-dir",
                    dir.path().to_str().unwrap(),
                    "--passphrase-file",
                    missing_pass.to_str().unwrap(),
                    "--protect",
                ],
                None,
            )
            .unwrap();
            let err = open_keys(&args, FAST)
                .err()
                .expect("chave proibida no pareado devia recusar");
            let expected = format!(
                "este --data-dir tem {name} e primary.id: um device pareado não guarda a mestra nem a autoridade; leve {name} para fora"
            );
            assert_eq!(err.to_string(), expected);
            assert!(!err.to_string().contains("arquivo de senha"), "{err}");
        }
    }

    /// P31 (ab)/(ac): o ramo `--serve-relay` passa pelo mesmo `files_state`/`decide` e recusa os dois
    /// estados pareados inválidos antes de ler o arquivo de senha.
    #[test]
    fn the_relay_refuses_invalid_paired_directories_before_reading_the_passphrase_file() {
        for (forbidden, expected) in [
            (
                None,
                "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)",
            ),
            (
                Some("authority.key"),
                "este --data-dir tem authority.key e primary.id: um device pareado não guarda a mestra nem a autoridade; leve authority.key para fora",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(pair::PRIMARY_ID_FILE),
                StandaloneIdentity::generate().id().to_base58(),
            )
            .unwrap();
            if let Some(name) = forbidden {
                std::fs::write(dir.path().join(name), b"conteudo").unwrap();
            }
            let missing_pass = dir.path().join("nao-existe.txt");
            let args = key_args(dir.path(), &missing_pass, true, &[]);
            let err = open_keys(&args, FAST).err().expect("o relay devia recusar");
            assert_eq!(err.to_string(), expected, "forbidden={forbidden:?}");
            assert!(!err.to_string().contains("arquivo de senha"), "{err}");
        }
    }

    /// P31 (ab): diretório pendente (request feito, certificado ainda não instalado) nomeia o comando
    /// que falta, em vez de `Crypto(NotPaired)`; o `Termination` imprime `Debug`, então `Debug` é o texto.
    #[test]
    fn opening_a_pending_paired_directory_points_to_kin_pair_accept() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let pass = root.path().join("senha.txt");
        std::fs::write(&pass, "senha de teste\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        let primary = root.path().join("primary");
        let outcome = crate::cold::init(
            &root.path().join("offline/master.key"),
            &primary,
            b"senha da mestra",
            b"senha de teste",
            FAST,
            1_000,
        )
        .unwrap();
        let pending = root.path().join("pending");
        crate::pair::request(
            &pending,
            &outcome.identity,
            Some(b"senha de teste"),
            FAST,
            1_000,
        )
        .unwrap();
        let args = key_args(&pending, &pass, false, &[]);
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            matches!(identity, Some(keys::LocalIdentity::Paired(_))),
            "premissa: modo pareado"
        );

        let err = open_chat(
            &pending,
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert_eq!(err.to_string(), PAIRED_CERTIFICATE_MISSING_TEXT);
        assert_eq!(
            format!("{err:?}"),
            PAIRED_CERTIFICATE_MISSING_TEXT,
            "Debug tem de imprimir o texto"
        );
    }

    #[test]
    fn a_refused_db_key_open_removes_the_device_key_it_created() {
        let (dir, pass) = data_dir_and_passphrase();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
        std::fs::remove_file(dir.path().join("device.key")).unwrap();
        plain_database(&dir.path().join("mls.sqlite"));
        assert!(!dir.path().join("device.key").exists());
        let args = key_args(dir.path(), &pass, false, &[]);

        let err = open_keys(&args, FAST)
            .err()
            .expect("o chat devia recusar banco em claro com chaves seladas");

        assert!(err.to_string().contains("banco em claro"), "{err}");
        assert!(
            !dir.path().join("device.key").exists(),
            "deixou o device.key que acabou de criar depois da recusa"
        );
        assert!(
            dir.path().join("identity.key").exists(),
            "apagou a identity.key que já existia"
        );
    }

    #[test]
    fn a_refused_db_key_open_removes_the_master_it_created() {
        let (dir, pass) = data_dir_and_passphrase();
        plain_database(&dir.path().join("mls.outbox.db"));
        let args = key_args(dir.path(), &pass, false, &[]);

        let err = open_keys(&args, FAST)
            .err()
            .expect("o chat devia recusar banco em claro com chaves seladas");

        assert!(err.to_string().contains("banco em claro"), "{err}");
        assert!(
            !dir.path().join("identity.key").exists(),
            "deixou a mestra que acabou de criar depois da recusa"
        );
        assert!(
            !dir.path().join("device.key").exists(),
            "deixou o device.key que acabou de criar depois da recusa"
        );
    }

    #[test]
    fn a_refused_db_key_open_keeps_a_device_key_that_already_existed() {
        let (dir, pass) = data_dir_and_passphrase();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        keys::load(dir.path(), Some(secret.as_slice()), false, FAST).unwrap();
        plain_database(&dir.path().join("mls.sqlite"));
        let before = std::fs::read(dir.path().join("device.key")).unwrap();
        let args = key_args(dir.path(), &pass, false, &[]);

        let err = open_keys(&args, FAST)
            .err()
            .expect("o chat devia recusar banco em claro com chaves seladas");

        assert!(err.to_string().contains("banco em claro"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join("device.key")).unwrap(),
            before,
            "apagou um device.key preexistente na recusa do open_db_key"
        );
    }

    #[test]
    fn a_successful_chat_open_keeps_the_device_key_it_created() {
        let dir = tempfile::tempdir().unwrap();
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();

        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            created.device_created(),
            "premissa: open_keys criou o device.key"
        );
        let _chat = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .unwrap();

        assert!(
            dir.path().join("device.key").exists(),
            "apagou o device.key de uma abertura bem-sucedida"
        );
    }

    /// P31 (e), achado da revisão: erro depois de `Chat::open` gravar o estado MLS com a chave nova
    /// não pode apagar o `device.key`, senão a próxima abertura recusa por `DeviceMismatch`. O symlink
    /// pendurado em `mls.outbox.db` passa em `check_db` e falha em `Outbox::open`, depois do certificado
    /// já gravado em `mls.sqlite`. Retirar o symlink e repetir tem de funcionar com a mesma chave.
    #[cfg(unix)]
    #[test]
    fn a_failure_after_chat_open_wrote_state_keeps_the_new_keys() {
        let dir = tempfile::tempdir().unwrap();
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(created.device_created());
        std::os::unix::fs::symlink(
            dir.path().join("nao-existe/outbox"),
            dir.path().join("mls.outbox.db"),
        )
        .unwrap();

        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::Storage(_)))
            ),
            "erro inesperado: {err}"
        );
        assert!(
            dir.path().join("mls.sqlite").exists(),
            "premissa: o Chat::open gravou o estado com a chave nova"
        );
        assert!(
            dir.path().join("device.key").exists(),
            "apagou o device.key de um estado MLS que já o referencia"
        );
        assert!(
            dir.path().join("identity.key").exists(),
            "apagou a identity.key de um estado MLS que já o referencia"
        );

        std::fs::remove_file(dir.path().join("mls.outbox.db")).unwrap();
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            !created.device_created(),
            "premissa: a chave sobreviveu à falha"
        );
        let _chat = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .unwrap();
    }

    /// P31 (e), achado da revisão adversarial do delta: `DbWrongKey` também sai de `Outbox::open`
    /// depois de `Chat::open` gravar `mls.sqlite` com a chave nova; não pode apagar o `device.key` que
    /// o estado já referencia.
    #[test]
    fn a_db_wrong_key_after_chat_open_wrote_state_keeps_the_new_device_key() {
        let (dir, pass) = data_dir_and_passphrase();
        let secret = keys::read_passphrase_file(&pass).unwrap();
        let db_key = kin_identity::DbKey::generate();
        db_key
            .save_sealed(&dir.path().join(keys::DB_KEY_FILE), secret.as_slice(), FAST)
            .unwrap();
        let wrong = kin_identity::DbKey::generate();
        {
            let conn =
                kin_crypto::open_db(&dir.path().join("mls.outbox.db"), Some(&wrong)).unwrap();
            conn.execute_batch("CREATE TABLE t (v TEXT);").unwrap();
        }
        let args = key_args(dir.path(), &pass, false, &[]);
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(created.device_created());

        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::DbWrongKey))
            ),
            "erro inesperado: {err}"
        );
        assert!(
            dir.path().join("mls.sqlite").exists(),
            "premissa: o Chat::open gravou o estado com a chave nova"
        );
        assert!(
            dir.path().join("device.key").exists(),
            "apagou o device.key de um estado MLS que já o referencia"
        );
        assert!(
            dir.path().join("identity.key").exists(),
            "apagou a identity.key de um estado MLS que já o referencia"
        );

        std::fs::remove_file(dir.path().join("mls.outbox.db")).unwrap();
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(
            !created.device_created(),
            "premissa: a chave sobreviveu à falha"
        );
        let _chat = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .unwrap();
    }

    // ---- P31 (f): trava de diretório entre processos ----

    /// Texto T1 do diretório ocupado (P31 (f)), copiado para o teste prender mudança acidental.
    const BUSY_TEXT: &str =
        "outro comando do kin está usando este --data-dir; espere ele terminar e tente de novo";

    #[test]
    fn open_keys_refuses_while_another_command_holds_the_data_dir_lock() {
        let (dir, pass) = data_dir_and_passphrase();
        let _ = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
        let held = keys::lock_dir(dir.path()).unwrap();

        let result = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST);

        assert!(
            result.is_err(),
            "open_keys rodou enquanto outro processo tinha a trava"
        );
        let err = result.err().unwrap();
        assert_eq!(err.to_string(), BUSY_TEXT);
        assert_eq!(format!("{err:?}"), BUSY_TEXT);
        drop(held);
        let _ = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
    }

    #[test]
    fn the_relay_also_refuses_while_another_command_holds_the_data_dir_lock() {
        let (dir, pass) = data_dir_and_passphrase();
        let _ = open_keys(&key_args(dir.path(), &pass, true, &[]), FAST).unwrap();
        let held = keys::lock_dir(dir.path()).unwrap();

        let result = open_keys(&key_args(dir.path(), &pass, true, &[]), FAST);

        assert!(
            result.is_err(),
            "o relay rodou enquanto outro processo tinha a trava"
        );
        assert_eq!(result.err().unwrap().to_string(), BUSY_TEXT);
        drop(held);
        let _ = open_keys(&key_args(dir.path(), &pass, true, &[]), FAST).unwrap();
    }

    /// P31 (f): dois `--protect` com senhas diferentes não podem selar arquivos com senhas mistas. O
    /// primeiro para entre a conferência e o 1º selo; o segundo tem de falhar com o diretório ocupado, e
    /// os arquivos têm de abrir só com a senha do primeiro.
    #[test]
    fn two_protects_with_different_passphrases_do_not_mix_passwords() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::mpsc;
        use std::time::Duration;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let plain = parse(
            &["--data-dir", dir.to_str().unwrap(), "--no-passphrase"],
            None,
        )
        .unwrap();
        let _ = open_keys(&plain, FAST).unwrap();
        let (pass_a, pass_b) = (root.path().join("a.txt"), root.path().join("b.txt"));
        for (path, text) in [(&pass_a, "senha A\n"), (&pass_b, "senha B\n")] {
            std::fs::write(path, text).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let dir_a = dir.clone();
        let pass_a_thread = pass_a.clone();
        let handle = std::thread::spawn(move || {
            keys::set_test_hook(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            let args = key_args(&dir_a, &pass_a_thread, false, &["--protect"]);
            open_keys(&args, FAST)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = entered_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            panic!("o primeiro --protect não chegou ao ponto de pausa: {e}");
        }

        let b_result = open_keys(&key_args(&dir, &pass_b, false, &["--protect"]), FAST);
        let _ = release_tx.send(());
        let a_result = handle.join().expect("a thread do 1º --protect caiu");

        assert!(
            b_result.is_err(),
            "o 2º --protect rodou enquanto o 1º estava entre a conferência e o selo"
        );
        let b_err = b_result.err().unwrap();
        assert_eq!(b_err.to_string(), BUSY_TEXT);
        assert_eq!(format!("{b_err:?}"), BUSY_TEXT);
        a_result.expect("o 1º --protect devia terminar selado com a senha A");
        keys::load(&dir, Some(b"senha A"), false, kin_identity::KdfParams::MIN)
            .expect("os arquivos deviam abrir com a senha A");
        assert!(
            keys::load(&dir, Some(b"senha B"), false, kin_identity::KdfParams::MIN).is_err(),
            "os arquivos abriram com a senha B: senhas mistas"
        );
        assert!(
            kin_identity::DbKey::load_with(&dir.join(keys::DB_KEY_FILE), b"senha A").is_ok(),
            "o db.key devia abrir com a senha A"
        );
    }

    #[test]
    fn open_keys_checks_the_lock_before_deciding_the_access() {
        let dir = tempfile::tempdir().unwrap();
        let held = keys::lock_dir(dir.path()).unwrap();
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
                "--protect",
            ],
            None,
        )
        .unwrap();

        let result = open_keys(&args, FAST);

        assert!(result.is_err(), "open_keys passou com o diretório travado");
        assert_eq!(result.err().unwrap().to_string(), BUSY_TEXT);
        drop(held);
    }

    #[test]
    fn open_keys_checks_the_lock_before_files_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("identity.key")).unwrap();
        let held = keys::lock_dir(dir.path()).unwrap();
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();

        let result = open_keys(&args, FAST);

        assert!(result.is_err(), "open_keys passou com o diretório travado");
        assert_eq!(result.err().unwrap().to_string(), BUSY_TEXT);
        drop(held);
        let err = open_keys(&args, FAST)
            .err()
            .expect("identity.key como diretório devia falhar em files_state")
            .to_string();
        assert!(
            !err.contains("outro comando do kin"),
            "sem a trava, esperava erro de files_state, veio: {err}"
        );
    }

    #[test]
    fn open_keys_returns_the_held_lock_until_dropped() {
        let (dir, pass) = data_dir_and_passphrase();
        let (_, _, _, _, lock) = open_keys(&key_args(dir.path(), &pass, false, &[]), FAST).unwrap();
        let busy = keys::lock_dir(dir.path());
        assert!(busy.is_err(), "open_keys soltou a trava ao retornar");
        assert_eq!(
            busy.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        drop(lock);
        let _released = keys::lock_dir(dir.path()).unwrap();
    }

    #[test]
    fn open_keys_keeps_the_lock_through_open_db_key() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (dir, pass) = data_dir_and_passphrase();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let dir_thread = dir.path().to_path_buf();
        let pass_thread = pass.clone();
        let handle = std::thread::spawn(move || {
            keys::set_test_hook(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            open_keys(&key_args(&dir_thread, &pass_thread, false, &[]), FAST)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = entered_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            panic!("open_keys não chegou ao ponto antes de open_db_key: {e}");
        }

        let busy = keys::lock_dir(dir.path());
        let _ = release_tx.send(());
        let result = handle.join().expect("a thread de open_keys caiu");

        assert!(
            busy.is_err(),
            "a trava foi solta antes de open_db_key (db.key/bancos fora da trava)"
        );
        assert_eq!(
            busy.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        result.expect("open_keys devia terminar");
        assert!(dir.path().join(keys::DB_KEY_FILE).exists());
    }

    /// P31 (e), achado da revisão (corrida/`--protect` concorrente): o guard só apaga o mesmo arquivo
    /// que esta execução criou; um `device.key` trocado no caminho depois da criação fica.
    #[cfg(unix)]
    #[test]
    fn a_refused_chat_open_keeps_a_device_key_replaced_after_creation() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&dir.path().join("identity.key"))
            .unwrap();
        plain_db_of_another_identity(&dir.path().join("mls.sqlite"));
        let args = parse(
            &[
                "--data-dir",
                dir.path().to_str().unwrap(),
                "--no-passphrase",
            ],
            None,
        )
        .unwrap();
        let (identity, device, db_key, created, _) = open_keys(&args, FAST).unwrap();
        assert!(created.device_created());
        let replacement = dir.path().join("outro-device.key");
        std::fs::write(&replacement, b"arquivo de outro processo").unwrap();
        std::fs::rename(&replacement, dir.path().join("device.key")).unwrap();

        let err = open_chat(
            dir.path(),
            identity.as_ref().unwrap(),
            &device,
            db_key.as_ref(),
            chat_config(),
            created,
        )
        .map(|_| ())
        .unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<Error>(),
                Some(Error::Crypto(kin_crypto::Error::IdentityMismatch))
            ),
            "erro inesperado: {err}"
        );
        assert_eq!(
            std::fs::read(dir.path().join("device.key")).unwrap(),
            b"arquivo de outro processo"
        );
    }
}
