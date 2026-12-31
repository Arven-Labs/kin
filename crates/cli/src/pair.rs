//! `kin pair request | answer | accept`: pareamento autenticado de um device novo com o primário
//! (P30 fatia 2d-ii-a2, ADR 0020), **sem rede e sem `Chat`**, como o `kin cold`.
//!
//! Fluxo (links de texto; o transporte entre as máquinas é manual):
//! 1. primário: já mostra a sua identidade (base58) ao abrir; ela vai ao device novo **antes** do pedido;
//! 2. device novo: `kin pair request --identity BASE58` grava `primary.id`, gera as chaves e mostra o
//!    link do pedido e o código de comparação (SAS);
//! 3. primário: `kin pair answer --request ARQ` pede o SAS (digitado, lido da tela do device novo) e
//!    só então imprime o link do certificado v4;
//! 4. device novo: `kin pair accept --certificate ARQ|-` confere e instala o certificado.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kin_crypto::PendingDevice;
use kin_identity::{
    AuthorityIdentity, DeviceCertificate, DeviceKey, Error as IdentityError, IdentityId, KdfParams,
    PairRequest,
};

/// Arquivo (texto, 0600) com a identidade do primário, recebida fora de banda **antes** do pedido.
/// Fica fora do `mls.sqlite` (ADR 0017: quem escreve no banco não troca a identidade esperada).
pub(crate) const PRIMARY_ID_FILE: &str = "primary.id";

pub(crate) const REQUEST_PREFIX: &str = "kin://pair-request/";
pub(crate) const CERTIFICATE_PREFIX: &str = "kin://pair-cert/";

/// Subcomando pedido, já com os caminhos.
#[derive(Debug, PartialEq, Eq)]
pub enum PairCommand {
    /// `kin pair request --data-dir DIR --identity BASE58`
    Request {
        data_dir: PathBuf,
        identity: String,
        passphrase_file: Option<PathBuf>,
    },
    /// `kin pair answer --data-dir DIR --request ARQUIVO` (o SAS é pedido no terminal)
    Answer {
        data_dir: PathBuf,
        request: PathBuf,
        passphrase_file: Option<PathBuf>,
    },
    /// `kin pair accept --data-dir DIR --certificate ARQUIVO|-`
    Accept {
        data_dir: PathBuf,
        certificate: String,
        passphrase_file: Option<PathBuf>,
    },
}

/// Lê os argumentos **depois** da palavra `pair`.
pub fn parse(argv: impl IntoIterator<Item = String>) -> Result<PairCommand, String> {
    let mut it = argv.into_iter();
    let sub = it.next().ok_or("uso: kin pair request|answer|accept ...")?;
    if !matches!(sub.as_str(), "request" | "answer" | "accept") {
        return Err(format!("subcomando desconhecido: pair {sub}"));
    }
    // A flag que carrega o dado de cada subcomando; as outras duas só valem nos seus.
    let own_flag = match sub.as_str() {
        "request" => "--identity",
        "answer" => "--request",
        _ => "--certificate",
    };
    let mut data_dir = None;
    let mut input = None;
    let mut passphrase_file = None;
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("{flag} precisa de um valor"));
        match flag.as_str() {
            "--data-dir" => data_dir = Some(PathBuf::from(value()?)),
            "--passphrase-file" => passphrase_file = Some(PathBuf::from(value()?)),
            f if f == own_flag => input = Some(value()?),
            other => {
                // Só o nome: `--passphrase=segredo` não pode ser ecoado no terminal.
                let name = other.split('=').next().unwrap_or(other);
                return Err(format!("argumento desconhecido em pair {sub}: {name}"));
            }
        }
    }
    let data_dir = data_dir.ok_or(format!("pair {sub} exige --data-dir"))?;
    let input = input.ok_or(format!("pair {sub} exige {own_flag}"))?;
    Ok(match sub.as_str() {
        "request" => PairCommand::Request {
            data_dir,
            identity: input,
            passphrase_file,
        },
        "answer" => {
            if input == "-" {
                return Err(
                    "pair answer: --request não aceita `-` (o stdin é do prompt do código); use um arquivo"
                        .into(),
                );
            }
            PairCommand::Answer {
                data_dir,
                request: PathBuf::from(input),
                passphrase_file,
            }
        }
        _ => PairCommand::Accept {
            data_dir,
            certificate: input,
            passphrase_file,
        },
    })
}

/// O que o device novo mostra depois de `request`.
#[derive(Debug, PartialEq, Eq)]
pub struct RequestShown {
    /// A identidade gravada em `primary.id`, para conferir com a tela do primário (typo no base58 não
    /// tem checksum: outra identidade válida seria gravada em silêncio).
    pub identity: String,
    pub link: String,
    /// Código de comparação (24 dígitos), a ser digitado no primário.
    pub sas: String,
}

/// Teto do texto depois do prefixo (o pedido tem ≤ 1 KiB = ~1,4 mil caracteres; o certificado, bem menos).
const LINK_BODY_LIMIT: usize = 8192;

fn to_link(prefix: &str, bytes: &[u8]) -> String {
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Tira o prefixo e decodifica. Sem detalhe no erro além do tipo de link: o conteúdo veio de fora.
fn link_bytes(prefix: &str, what: &str, link: &str) -> Result<Vec<u8>, String> {
    let invalid = || format!("{what} inválido (esperado {prefix}... inteiro, numa linha só)");
    let body = link.trim().strip_prefix(prefix).ok_or_else(invalid)?;
    if body.is_empty() || body.len() > LINK_BODY_LIMIT {
        return Err(invalid());
    }
    URL_SAFE_NO_PAD.decode(body).map_err(|_| invalid())
}

pub fn request_to_link(request: &PairRequest) -> String {
    to_link(REQUEST_PREFIX, &request.to_bytes())
}

pub fn request_from_link(link: &str) -> Result<PairRequest, String> {
    let bytes = link_bytes(REQUEST_PREFIX, "link do pedido de pareamento", link)?;
    PairRequest::from_bytes(&bytes).map_err(|e| e.to_string())
}

pub fn certificate_to_link(certificate: &DeviceCertificate) -> String {
    to_link(CERTIFICATE_PREFIX, &certificate.to_bytes())
}

pub fn certificate_from_link(link: &str) -> Result<DeviceCertificate, String> {
    let bytes = link_bytes(CERTIFICATE_PREFIX, "link do certificado", link)?;
    DeviceCertificate::from_bytes(&bytes).map_err(|e| e.to_string())
}

/// Grava `bytes` em `path` (0600) **sem nunca substituir** e sem expor arquivo pela metade: escreve num
/// temporário do mesmo diretório e o publica com `hard_link` (falha com `AlreadyExists` se `path`
/// existe, mesmo que apareça no meio). O temporário some em qualquer desfecho. Auditoria da 2d-ii-a2, I1.
pub(crate) fn write_new_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "caminho sem nome de arquivo",
        )
    })?;
    // Nome por processo: uma sobra de queda do mesmo PID faz o `create_new` falhar (erro claro), em vez
    // de ser apagada às cegas.
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::hard_link(&tmp, path));
    drop(file);
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Lê uma linha de `reader` com teto de `limit` bytes (sem a quebra de linha). Mais que isso é erro:
/// o código de comparação tem 27 caracteres. Auditoria da 2d-ii-a2, S2.
fn read_bounded_line(reader: impl std::io::BufRead, limit: usize) -> Result<String, String> {
    use std::io::BufRead as _;
    let mut raw = Vec::new();
    // Lê no máximo `limit + 1` bytes (a quebra de linha não conta): mais que isso não é um código.
    reader
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|e| e.to_string())?;
    let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > limit {
        return Err(format!("entrada longa demais (máximo {limit} caracteres)"));
    }
    String::from_utf8(line.to_vec()).map_err(|_| "entrada não é UTF-8".to_string())
}

/// Lê `primary.id` (texto pequeno) e o converte; erro sem ecoar o conteúdo.
pub(crate) fn read_primary_id(dir: &Path) -> Result<Option<IdentityId>, String> {
    let path = dir.join(PRIMARY_ID_FILE);
    use std::io::Read as _;
    let shown = path.display();
    // P31 (ae): confere o tipo com `metadata` (segue link; link pendurado = `NotFound`, como o `open`
    // antigo) ANTES de abrir, porque um FIFO sem escritor bloqueia no `File::open`. O `file.metadata()`
    // depois do open repete a checagem. Limite: a troca do caminho entre as duas chamadas ainda pode
    // abrir um FIFO (fechar essa janela pediria `O_NONBLOCK`, e uma dependência nova).
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("ler {shown}: {e}")),
    };
    if !metadata.is_file() {
        return Err(format!("{shown} não é um arquivo regular"));
    }
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("ler {shown}: {e}")),
    };
    // Só arquivo regular e no máximo 256 bytes na leitura: `primary.id` como link para `/dev/zero`,
    // FIFO ou arquivo enorme não pode travar nem alocar (auditoria S1).
    let metadata = file.metadata().map_err(|e| format!("ler {shown}: {e}"))?;
    if !metadata.is_file() {
        return Err(format!("{shown} não é um arquivo regular"));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(257)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("ler {shown}: {e}"))?;
    // Vazio, truncado ou lixo: não adivinhar. Apagar muda a âncora de confiança, então a mensagem manda
    // conferir a identidade impressa pelo `request` com a tela do primário.
    let corrupted = || {
        format!(
            "{shown} está vazio ou corrompido: regrave-o com a identidade do primário (conferida na tela dele), ou use um diretório novo e rode `kin pair request` (apagar o arquivo deixaria o diretório sem identidade)"
        )
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| corrupted())?;
    IdentityId::from_base58(text)
        .map(Some)
        .map_err(|_| corrupted())
}

/// Recusa de estado de `PendingDevice::open` que não pode ter persistido referência à `device.key`
/// criada nesta chamada (P45, mesmo critério do P31 (e)): só nesses erros o guard apaga as chaves.
/// Erro de banco/armazenamento fica com as chaves para não orfanar estado que possa tê-las gravado.
fn pending_open_refusal(error: &kin_crypto::Error) -> bool {
    matches!(
        error,
        kin_crypto::Error::AlreadyPaired
            | kin_crypto::Error::IncompleteDeviceState
            | kin_crypto::Error::SignerKeyMismatch
    )
}

/// Recusa determinística de `PendingDevice::request_at` que não referencia a `device.key` nova (P45):
/// `Storage` pode ter gravado o pedido apesar do erro (commit ambíguo), então fica com as chaves.
fn request_at_refusal(error: &kin_crypto::Error) -> bool {
    matches!(
        error,
        kin_crypto::Error::DeviceMismatch | kin_crypto::Error::Identity(_)
    )
}

/// Device novo: grava `primary.id`, abre (ou cria) o `device.key` e o `mls.sqlite` pendente e devolve o
/// pedido guardado. Repetir devolve o mesmo pedido até vencer (ADR 0019).
///
/// P45: falha ao carregar/criar o `device.key` e falha em `open_db_key` apagam o `primary.id`/`device.key`
/// criados por esta chamada. Em `PendingDevice::open` e `request_at`, só as recusas de estado
/// determinísticas (`AlreadyPaired`/`IncompleteDeviceState`/`SignerKeyMismatch` em `open`;
/// `DeviceMismatch`/`Error::Identity` em `request_at`) apagam; qualquer outro erro dessas duas etapas
/// (banco/armazenamento) **mantém** as chaves criadas, como no P31 (e), porque o `mls.sqlite` pode ter
/// recebido estado que as referencia (um `Storage` do `request_at` pode ser commit ambíguo). `db.key` e
/// `mls.sqlite` criados aqui não são apagados em nenhum caso (limite): uma recusa depois de criados pode
/// deixar um estado parcial que a abertura normal do `kin` recusa até um `--data-dir` novo.
pub fn request(
    dir: &Path,
    identity: &IdentityId,
    passphrase: Option<&[u8]>,
    params: KdfParams,
    now: u64,
) -> Result<RequestShown, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let _lock = crate::keys::lock_dir(dir).map_err(|e| e.to_string())?;
    // Diretório de primário ou de mestra nunca vira device pareado. A conferência vem DEPOIS da trava:
    // um `kin` concorrente pode criar `identity.key`/`authority.key` entre a leitura e a escrita.
    for name in ["authority.key", "authority.cert", "identity.key"] {
        if dir
            .join(name)
            .symlink_metadata()
            .map_or_else(|e| e.kind() != std::io::ErrorKind::NotFound, |_| true)
        {
            return Err(format!(
                "este --data-dir tem {name}: use um diretório novo para o device a parear"
            ));
        }
    }
    // A identidade esperada vem de fora de banda e é gravada ANTES do pedido; trocar de primário num
    // diretório que já tem uma é erro (apague o diretório), nunca sobrescrita silenciosa.
    let primary_path = dir.join(PRIMARY_ID_FILE);
    let primary_created = match read_primary_id(dir)? {
        Some(recorded) if &recorded != identity => {
            return Err(format!(
                "este --data-dir já está ligado à identidade {}: use um diretório novo para outro primário",
                recorded.to_base58()
            ));
        }
        Some(_) => None,
        // Atômico: nunca fica um `primary.id` vazio ou pela metade depois de uma queda (auditoria I1).
        None => {
            write_new_atomic(&primary_path, identity.to_base58().as_bytes())
                .map_err(|e| format!("gravar {PRIMARY_ID_FILE}: {e}"))?;
            crate::keys::CreatedFile::capture(&primary_path)
        }
    };
    // P45: o guard apaga o `primary.id`/`device.key` que esta chamada criou (e nada preexistente) ao falhar
    // em `load_or_create_device_created`/`open_db_key` e nas recusas de estado de
    // `PendingDevice::open`/`request_at` (`pending_open_refusal`/`request_at_refusal`); `keep` no sucesso e
    // em qualquer outro erro dessas duas etapas (banco/armazenamento, como `chat_open_refusal` do P31 (e)).
    // `db.key`/`mls.sqlite` criados aqui ficam (limite declarado na docstring).
    let mut created_guard = crate::keys::CreatedKeyGuard::new([primary_created]);
    let (device, device_created) =
        crate::keys::load_or_create_device_created(&dir.join("device.key"), passphrase, params)
            .map_err(|e| e.to_string())?;
    created_guard.add(device_created);
    // Com senha, o banco pendente já nasce cifrado (P13 fatia 3, ADR 0045).
    let db_key =
        crate::keys::open_db_key(dir, passphrase, false, params).map_err(|e| e.to_string())?;
    let pending = match PendingDevice::open(&dir.join("mls.sqlite"), db_key.as_ref()) {
        Ok(pending) => pending,
        Err(error) => {
            if !pending_open_refusal(&error) {
                created_guard.keep();
            }
            return Err(error.to_string());
        }
    };
    let request = match pending.request_at(&device, now) {
        Ok(request) => request,
        Err(error) => {
            if !request_at_refusal(&error) {
                created_guard.keep();
            }
            return Err(error.to_string());
        }
    };
    crate::keys::run_test_hook();
    created_guard.keep();
    Ok(RequestShown {
        identity: identity.to_base58(),
        link: request_to_link(&request),
        sas: request.sas_code(identity),
    })
}

/// Primário: confere o pedido e só certifica se `typed_sas` for o código do pedido. Devolve o link do
/// certificado.
pub fn answer(
    primary: &AuthorityIdentity,
    request_link: &str,
    typed_sas: &str,
    now: u64,
) -> Result<String, String> {
    let request = request_from_link(request_link)?;
    request.verify().map_err(|e| e.to_string())?;
    let certificate = primary
        .answer_pair_request(&request, typed_sas.trim(), now)
        .map_err(|e| match e {
            // O pedido já foi verificado acima: sobra o código digitado.
            IdentityError::InvalidPairRequest => {
                "o código de comparação não confere com o do pedido".to_string()
            }
            other => other.to_string(),
        })?;
    Ok(certificate_to_link(&certificate))
}

/// Como [`answer`], e depois registra o certificado emitido em `<data_dir>/issued/` (P30 fatia 5), para
/// que `/devices` e `/revoke` o achem. Se o registro falhar, o erro é devolvido e o link **não** é
/// entregue: um device que o primário não consegue revogar mais tarde não deve ser emitido.
pub fn answer_and_record(
    data_dir: &Path,
    primary: &AuthorityIdentity,
    request_link: &str,
    typed_sas: &str,
    now: u64,
) -> Result<String, String> {
    let link = answer(primary, request_link, typed_sas, now)?;
    crate::devices::record(data_dir, &certificate_from_link(&link)?)?;
    Ok(link)
}

/// Device novo: instala o certificado, conferindo a identidade de `primary.id` (nunca a do certificado).
pub fn accept(
    dir: &Path,
    certificate_link: &str,
    passphrase: Option<&[u8]>,
    now: u64,
) -> Result<IdentityId, String> {
    let _lock = match crate::keys::lock_dir(dir) {
        Ok(lock) => lock,
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Err(format!(
                "falta {PRIMARY_ID_FILE} neste --data-dir: rode `kin pair request` antes"
            ));
        }
        Err(e) => return Err(e.to_string()),
    };
    // Tudo o que não precisa do banco é conferido antes de abri-lo (abrir cria o arquivo se faltar).
    let expected = read_primary_id(dir)?.ok_or(format!(
        "falta {PRIMARY_ID_FILE} neste --data-dir: rode `kin pair request` antes"
    ))?;
    let certificate = certificate_from_link(certificate_link)?;
    let device =
        DeviceKey::load_with(&dir.join("device.key"), passphrase).map_err(|e| e.to_string())?;
    // P31 (aa): sem `mls.sqlite` não há pedido pendente; recusa antes de `open_db_key` (que criaria
    // `db.key`) e de `PendingDevice::open` (que criaria o banco com signer), com o mesmo texto do
    // `NotPending` que `install_certificate_at` daria depois. `metadata` segue link: link pendurado
    // também conta como ausente; erro de leitura que não é `NotFound` (ELOOP) vira erro com o caminho.
    let pending_db = dir.join("mls.sqlite");
    match std::fs::symlink_metadata(&pending_db) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(kin_crypto::Error::NotPending.to_string());
        }
        Err(e) => return Err(format!("ler {}: {e}", pending_db.display())),
    }
    let db_key = crate::keys::open_db_key(dir, passphrase, false, KdfParams::DEFAULT)
        .map_err(|e| e.to_string())?;
    let pending =
        PendingDevice::open(&dir.join("mls.sqlite"), db_key.as_ref()).map_err(|e| e.to_string())?;
    // `expected` vem do `primary.id`, nunca do certificado (ADR 0016, item 4).
    pending
        .install_certificate_at(&device, &certificate, &expected, now)
        .map_err(|e| e.to_string())?;
    crate::keys::run_test_hook();
    Ok(expected)
}

fn now_secs() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| e.to_string())
}

/// Senha do arquivo da flag, senão de `KIN_PASSPHRASE_FILE`, senão do terminal.
fn secret(
    flag: Option<PathBuf>,
    label: &str,
    confirm: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let file = flag.or_else(|| {
        std::env::var("KIN_PASSPHRASE_FILE")
            .ok()
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    crate::cold::passphrase(file, label, confirm)
}

/// Executa o subcomando (senhas e terminal ficam aqui; a lógica está nas funções acima).
pub fn run(command: PairCommand) -> Result<(), String> {
    let read_link = |source: &str| crate::read_pair_link(source).map_err(|e| e.to_string());
    match command {
        PairCommand::Request {
            data_dir,
            identity,
            passphrase_file,
        } => {
            let identity = IdentityId::from_base58(&identity).map_err(|e| e.to_string())?;
            let confirm = !data_dir.join("device.key").exists();
            let pass = secret(passphrase_file, "senha do device", confirm)?;
            let shown = request(
                &data_dir,
                &identity,
                Some(pass.as_slice()),
                KdfParams::DEFAULT,
                now_secs()?,
            )?;
            println!(
                "Pedido de pareamento (válido por 15 minutos):\n{}",
                shown.link
            );
            println!(
                "\nIdentidade do primário gravada: {}\n(confira com a que o primário mostra: um erro de digitação gera outra identidade válida)",
                shown.identity
            );
            println!(
                "\nCódigo de comparação: {}\nNo primário, rode `kin pair answer` com este link num arquivo e digite o código acima.",
                shown.sas
            );
        }
        PairCommand::Answer {
            data_dir,
            request,
            passphrase_file,
        } => {
            let link = read_link(&request.to_string_lossy())?;
            let pass = secret(passphrase_file, "senha da autoridade", false)?;
            let primary = crate::keys::load_primary_identity(&data_dir, Some(pass.as_slice()))
                .map_err(|e| e.to_string())?;
            println!(
                "Primário da identidade {}.\nDigite o código de comparação que o device novo mostra (compare com a tela dele):",
                kin_identity::IdentityProvider::id(&primary).to_base58()
            );
            let typed = read_bounded_line(std::io::stdin().lock(), 128)?;
            let certificate = answer_and_record(&data_dir, &primary, &link, &typed, now_secs()?)?;
            println!("Certificado (leve ao device novo e rode `kin pair accept`):\n{certificate}");
        }
        PairCommand::Accept {
            data_dir,
            certificate,
            passphrase_file,
        } => {
            let link = read_link(&certificate)?;
            let pass = secret(passphrase_file, "senha do device", false)?;
            let identity = accept(&data_dir, &link, Some(pass.as_slice()), now_secs()?)?;
            println!(
                "Certificado instalado: este device agora pertence à identidade {}.\nAgora é só rodar `kin --data-dir` neste mesmo diretório.",
                identity.to_base58()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold;
    use kin_crypto::CryptoDevice;
    use kin_identity::{AuthorityCertificate, AuthorityKey, DeviceKey, IdentityProvider};

    const PASS: &[u8] = b"senha do device";
    const MASTER_PASS: &[u8] = b"senha da mestra fria";
    const AUTH_PASS: &[u8] = b"senha da autoridade";
    const NOW: u64 = 1_700_000_000;
    /// Prazo do pedido: 900 s (ADR 0019).
    const TTL: u64 = kin_crypto::PAIR_REQUEST_TTL_SECS;
    /// Texto T1 do diretório ocupado (P31 (f)), copiado para prender mudança acidental.
    const BUSY_TEXT: &str =
        "outro comando do kin está usando este --data-dir; espere ele terminar e tente de novo";

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Um primário de verdade (mestra fria + autoridade), pelo mesmo `cold::init` da CLI.
    fn primary_in(dir: &Path) -> (AuthorityIdentity, IdentityId) {
        let outcome = cold::init(
            &dir.join("offline/cold-master.key"),
            &dir.join("primary"),
            MASTER_PASS,
            AUTH_PASS,
            KdfParams::MIN,
            NOW,
        )
        .unwrap();
        let key =
            AuthorityKey::load_with(&dir.join("primary/authority.key"), Some(AUTH_PASS)).unwrap();
        let cert = AuthorityCertificate::from_bytes(
            &std::fs::read(dir.join("primary/authority.cert")).unwrap(),
        )
        .unwrap();
        (AuthorityIdentity::new(key, cert).unwrap(), outcome.identity)
    }

    fn ask(dir: &Path, identity: &IdentityId, now: u64) -> Result<RequestShown, String> {
        request(dir, identity, Some(PASS), KdfParams::MIN, now)
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("listar o diretório de teste")
            .map(|e| {
                e.expect("entrada do diretório de teste")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// O intruso certifica o pedido interceptado digitando o SAS calculado com a **identidade dele**
    /// (com o SAS da identidade verdadeira o próprio `answer` recusa: o SAS cobre a identidade).
    fn forge(intruder: &AuthorityIdentity, shown: &RequestShown) -> String {
        let req = request_from_link(&shown.link).unwrap();
        answer(intruder, &shown.link, &req.sas_code(&intruder.id()), NOW).unwrap()
    }

    #[test]
    fn answer_with_the_sas_of_another_identity_is_refused() {
        // O SAS cobre a identidade: o código mostrado no device novo (da identidade esperada) não
        // serve a um primário de outra identidade.
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let other_dir = tempfile::tempdir().unwrap();
        let (intruder, _) = primary_in(other_dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        assert!(answer(&intruder, &shown.link, &shown.sas, NOW).is_err());
    }

    // ---- parse ----

    #[test]
    fn parse_request_answer_and_accept() {
        let request = parse(args(&[
            "request",
            "--data-dir",
            "d",
            "--identity",
            "12D3KooWabc",
            "--passphrase-file",
            "p",
        ]))
        .unwrap();
        assert_eq!(
            request,
            PairCommand::Request {
                data_dir: "d".into(),
                identity: "12D3KooWabc".into(),
                passphrase_file: Some("p".into()),
            }
        );
        let answer = parse(args(&["answer", "--data-dir", "d", "--request", "r.txt"])).unwrap();
        assert_eq!(
            answer,
            PairCommand::Answer {
                data_dir: "d".into(),
                request: "r.txt".into(),
                passphrase_file: None,
            }
        );
        let accept = parse(args(&["accept", "--data-dir", "d", "--certificate", "-"])).unwrap();
        assert_eq!(
            accept,
            PairCommand::Accept {
                data_dir: "d".into(),
                certificate: "-".into(),
                passphrase_file: None,
            }
        );
    }

    #[test]
    fn parse_refuses_missing_required_flags_and_unknown_input() {
        for bad in [
            vec![],
            vec!["bogus"],
            vec!["request", "--data-dir", "d"],
            vec!["request", "--identity", "x"],
            vec!["answer", "--data-dir", "d"],
            vec!["accept", "--data-dir", "d"],
            vec!["accept", "--data-dir", "d", "--certificate"],
            vec![
                "accept",
                "--data-dir",
                "d",
                "--certificate",
                "c",
                "--surprise",
            ],
            // cada subcomando só aceita as suas flags
            vec![
                "answer",
                "--data-dir",
                "d",
                "--request",
                "r",
                "--identity",
                "x",
            ],
            vec![
                "request",
                "--data-dir",
                "d",
                "--identity",
                "x",
                "--certificate",
                "c",
            ],
        ] {
            assert!(parse(args(&bad)).is_err(), "aceitou {bad:?}");
        }
    }

    #[test]
    fn answer_refuses_stdin_for_the_request_because_the_sas_prompt_needs_it() {
        assert!(parse(args(&["answer", "--data-dir", "d", "--request", "-"])).is_err());
    }

    #[test]
    fn a_parse_error_never_echoes_a_value_after_an_equals_sign() {
        let err = parse(args(&["accept", "--passphrase=segredo123"])).unwrap_err();
        assert!(!err.contains("segredo123"), "ecoou o valor: {err}");
    }

    // ---- links ----

    #[test]
    fn request_and_certificate_links_round_trip_with_their_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        assert!(shown.link.starts_with(REQUEST_PREFIX));
        let req = request_from_link(&shown.link).unwrap();
        assert_eq!(request_to_link(&req), shown.link);

        let cert_link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        assert!(cert_link.starts_with(CERTIFICATE_PREFIX));
        let cert = certificate_from_link(&cert_link).unwrap();
        assert_eq!(certificate_to_link(&cert), cert_link);
    }

    #[test]
    fn links_with_the_wrong_prefix_garbage_or_trailing_bytes_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let body = shown.link.strip_prefix(REQUEST_PREFIX).unwrap();
        let bad_links = [
            String::new(),
            "kin://pair-request/".to_string(),
            "kin://pair-request/!!!não é base64!!!".to_string(),
            "kin://pair-request/AAAA".to_string(),
            format!("kin://pair-cert/{body}"),
            format!("kin://invite/{body}"),
            format!("{}{}", shown.link, "A"),
            format!("kin://pair-request/{}", "A".repeat(100_000)),
        ];
        for bad in &bad_links {
            assert!(request_from_link(bad).is_err(), "aceitou {bad:.40}");
        }
        assert!(certificate_from_link(&shown.link).is_err());
        assert!(certificate_from_link("kin://pair-cert/AAAA").is_err());
    }

    #[test]
    fn a_link_read_tolerates_surrounding_whitespace_and_newline() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let padded = format!("  {}\n", shown.link);
        assert!(request_from_link(&padded).is_ok());
    }

    // ---- achados da auditoria (I1, S2) ----

    #[test]
    fn request_shows_the_identity_it_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        assert_eq!(shown.identity, identity.to_base58());
    }

    #[test]
    fn an_empty_primary_id_is_refused_with_a_message_that_says_to_rewrite_it_not_delete_it() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join(PRIMARY_ID_FILE), "").unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        // Apagar `primary.id` num diretório já pareado leva a um beco (e o `kin` normal o trataria como
        // novo): a mensagem manda regravar com a identidade conferida, ou usar um diretório novo.
        assert!(
            err.contains(PRIMARY_ID_FILE)
                && err.contains("regrave")
                && err.contains("diretório novo"),
            "mensagem sem ação: {err}"
        );
        assert!(!err.contains("apague"), "manda apagar a âncora: {err}");
    }

    #[test]
    fn write_new_atomic_creates_a_private_complete_file_and_leaves_no_temp() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("primary.id");
        write_new_atomic(&path, b"12D3KooWexemplo").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"12D3KooWexemplo");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("primary.id")]);
    }

    #[test]
    fn write_new_atomic_never_replaces_and_cleans_up_its_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("primary.id");
        std::fs::write(&path, b"original").unwrap();
        let err = write_new_atomic(&path, b"outro").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "sobrou temp"
        );
    }

    #[test]
    fn read_bounded_line_reads_one_line_and_refuses_more_than_the_limit() {
        use std::io::Cursor;
        assert_eq!(
            read_bounded_line(Cursor::new("123456\nresto"), 128).unwrap(),
            "123456"
        );
        assert_eq!(
            read_bounded_line(Cursor::new("123456\r\n"), 128).unwrap(),
            "123456"
        );
        assert_eq!(read_bounded_line(Cursor::new(""), 128).unwrap(), "", "EOF");
        assert!(read_bounded_line(Cursor::new("x".repeat(200)), 128).is_err());
        assert!(read_bounded_line(Cursor::new(format!("{}\n", "x".repeat(200))), 128).is_err());
    }

    #[test]
    fn accept_returns_the_identity_from_primary_id() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        assert_eq!(accept(&new, &link, Some(PASS), NOW).unwrap(), identity);
    }

    /// Sem prova de vermelho do `/dev/zero`: antes da correção (`fs::read`) este teste não terminaria.
    #[test]
    fn primary_id_that_is_not_a_small_regular_file_is_refused_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        // link para /dev/zero
        let zero = dir.path().join("zero");
        std::fs::create_dir_all(&zero).unwrap();
        std::os::unix::fs::symlink("/dev/zero", zero.join(PRIMARY_ID_FILE)).unwrap();
        assert!(ask(&zero, &identity, NOW).is_err());
        // arquivo regular enorme
        let big = dir.path().join("big");
        std::fs::create_dir_all(&big).unwrap();
        std::fs::write(big.join(PRIMARY_ID_FILE), vec![b'1'; 1 << 20]).unwrap();
        assert!(ask(&big, &identity, NOW).is_err());
        // diretório no lugar do arquivo
        let as_dir = dir.path().join("as_dir");
        std::fs::create_dir_all(as_dir.join(PRIMARY_ID_FILE)).unwrap();
        assert!(ask(&as_dir, &identity, NOW).is_err());
    }

    /// P31 (ae): `primary.id` como FIFO não pode travar `read_primary_id` (o `File::open` esperava um
    /// escritor antes de conferir o tipo). Roda numa thread com prazo para o vermelho falhar por
    /// asserção em vez de pendurar a suíte.
    #[cfg(unix)]
    #[test]
    fn a_fifo_primary_id_is_refused_without_hanging_read_primary_id() {
        use std::sync::mpsc;
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(PRIMARY_ID_FILE);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo devia rodar");
        assert!(status.success(), "premissa: o FIFO foi criado");
        let path = dir.path().to_path_buf();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let _ = tx.send(read_primary_id(&path));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("read_primary_id travou num primary.id que é FIFO");
        let err = result.expect_err("FIFO não é arquivo regular");
        assert_eq!(err, format!("{} não é um arquivo regular", fifo.display()));
        reader.join().expect("a thread de read_primary_id caiu");
    }

    /// P31 (ae): erro de `metadata` que não é `NotFound` (link em ciclo, `ELOOP`) é erro de leitura
    /// (`ler ...`), não `Ok(None)` (ausente).
    #[cfg(unix)]
    #[test]
    fn a_primary_id_symlink_loop_is_a_read_error_not_missing() {
        let dir = tempfile::tempdir().unwrap();
        let primary = dir.path().join(PRIMARY_ID_FILE);
        let other = dir.path().join("outro");
        std::os::unix::fs::symlink(&other, &primary).unwrap();
        std::os::unix::fs::symlink(&primary, &other).unwrap();
        let err = read_primary_id(dir.path()).unwrap_err();
        assert!(
            err.contains("ler ") && err.contains(PRIMARY_ID_FILE),
            "{err}"
        );
    }

    #[test]
    fn a_link_with_an_inner_line_break_is_refused_with_a_message_that_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let (head, tail) = shown.link.split_at(shown.link.len() / 2);
        let err = request_from_link(&format!("{head}\n{tail}")).unwrap_err();
        assert!(err.contains("numa linha só"), "{err}");
    }

    // ---- request (device novo) ----

    #[test]
    fn request_writes_primary_id_device_key_and_a_pending_database() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();

        assert_eq!(
            std::fs::read_to_string(new.join(PRIMARY_ID_FILE))
                .unwrap()
                .trim(),
            identity.to_base58()
        );
        assert!(new.join("device.key").exists());
        assert!(new.join("mls.sqlite").exists());
        // o código mostrado é o do pedido, calculado com a identidade recebida fora de banda
        let req = request_from_link(&shown.link).unwrap();
        req.verify().unwrap();
        assert_eq!(shown.sas, req.sas_code(&identity));
        assert_eq!(shown.sas.len(), 27, "24 dígitos em 4 grupos de 6 com hífen");
    }

    #[test]
    fn request_files_are_private_and_the_device_key_is_sealed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        ask(&new, &identity, NOW).unwrap();
        let mode = |name: &str| {
            std::fs::metadata(new.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(PRIMARY_ID_FILE), 0o600);
        assert_eq!(mode("device.key"), 0o600);
        assert!(kin_identity::is_sealed(
            &std::fs::read(new.join("device.key")).unwrap()
        ));
    }

    #[test]
    fn repeating_request_shows_the_same_link_and_code_until_it_expires() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let first = ask(&new, &identity, NOW).unwrap();
        assert_eq!(
            ask(&new, &identity, NOW + TTL).unwrap(),
            first,
            "900 s ainda vale"
        );
        let renewed = ask(&new, &identity, NOW + TTL + 1).unwrap();
        assert_ne!(renewed.link, first.link, "901 s: pedido novo");
        assert_ne!(renewed.sas, first.sas);
    }

    #[test]
    fn request_refuses_a_different_identity_than_the_one_already_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        ask(&new, &identity, NOW).unwrap();
        let other = kin_identity::StandaloneIdentity::generate().id();
        assert!(ask(&new, &other, NOW).is_err());
        assert_eq!(
            std::fs::read_to_string(new.join(PRIMARY_ID_FILE))
                .unwrap()
                .trim(),
            identity.to_base58(),
            "primary.id foi sobrescrito"
        );
    }

    #[test]
    fn request_refuses_primary_master_and_already_paired_directories() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        // diretório do primário (authority.key)
        assert!(ask(&dir.path().join("primary"), &identity, NOW).is_err());
        assert!(!dir.path().join("primary/device.key").exists());
        // diretório com a mestra (identity.key)
        let master_dir = dir.path().join("master");
        std::fs::create_dir_all(&master_dir).unwrap();
        kin_identity::StandaloneIdentity::generate()
            .save(&master_dir.join("identity.key"))
            .unwrap();
        assert!(ask(&master_dir, &identity, NOW).is_err());
        // diretório já pareado
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        accept(&new, &link, Some(PASS), NOW).unwrap();
        assert!(ask(&new, &identity, NOW).is_err());
    }

    // ---- P45: arquivos criados em `request` não ficam na recusa posterior ----

    /// `open_db_key` recusa depois de `primary.id` e `device.key` criados: os dois somem (P45).
    #[test]
    fn a_refused_request_removes_the_primary_id_and_device_key_it_created() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        std::fs::create_dir_all(&new).unwrap();
        // `db.key` de outra senha: `open_db_key` recusa ao carregá-lo, depois das duas gravações.
        kin_identity::DbKey::generate()
            .save_sealed(
                &new.join("db.key"),
                b"senha de outra execucao",
                KdfParams::MIN,
            )
            .unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert_eq!(err, "senha errada ou arquivo de chave corrompido");
        assert!(
            !new.join("device.key").exists(),
            "deixou o device.key criado nesta chamada depois da recusa"
        );
        assert!(
            !new.join(PRIMARY_ID_FILE).exists(),
            "deixou o primary.id criado nesta chamada depois da recusa"
        );
        assert!(new.join("db.key").exists(), "apagou o db.key preexistente");
    }

    /// Falha ao carregar o `device.key` (aqui, um diretório no lugar do arquivo): o `primary.id` criado
    /// antes some e o caminho alheio fica (P45).
    #[test]
    fn a_request_that_fails_to_load_the_device_key_removes_the_primary_id_it_created() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        std::fs::create_dir_all(new.join("device.key")).unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert!(err.contains("erro de E/S"), "erro inesperado: {err}");
        assert!(
            !new.join(PRIMARY_ID_FILE).exists(),
            "deixou o primary.id criado antes da falha ao carregar o device.key"
        );
        assert!(
            new.join("device.key").is_dir(),
            "mexeu no caminho que não era um arquivo criado por esta chamada"
        );
    }

    /// Recusa de estado no `PendingDevice::open` (`AlreadyPaired`): o `device.key` novo some e o
    /// `primary.id` que já existia fica (P45).
    #[test]
    fn a_refused_request_removes_the_new_device_key_and_keeps_the_existing_primary_id() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        accept(&new, &link, Some(PASS), NOW).unwrap();
        std::fs::remove_file(new.join("device.key")).unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert!(err.contains("já tem certificado"), "erro inesperado: {err}");
        assert!(
            !new.join("device.key").exists(),
            "deixou o device.key novo criado nesta chamada depois da recusa"
        );
        assert_eq!(
            std::fs::read_to_string(new.join(PRIMARY_ID_FILE)).unwrap(),
            identity.to_base58(),
            "apagou ou trocou o primary.id que já existia"
        );
    }

    /// Recusa do `request_at` (`DeviceMismatch` com pedido guardado de outro `device.key`): o
    /// `device.key` novo some; `primary.id` e `mls.sqlite` preexistentes ficam (P45).
    #[test]
    fn a_request_refused_by_a_stored_request_of_another_device_key_removes_the_new_device_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        ask(&new, &identity, NOW).unwrap();
        std::fs::remove_file(new.join("device.key")).unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert!(
            err.contains("outra chave de rede do device"),
            "erro inesperado: {err}"
        );
        assert!(
            !new.join("device.key").exists(),
            "deixou o device.key novo criado nesta chamada depois da recusa"
        );
        assert_eq!(
            std::fs::read_to_string(new.join(PRIMARY_ID_FILE)).unwrap(),
            identity.to_base58(),
            "apagou ou trocou o primary.id preexistente"
        );
        assert!(
            new.join("mls.sqlite").exists(),
            "apagou o mls.sqlite preexistente"
        );
    }

    /// Controle: `device.key` e `primary.id` preexistentes não são apagados pela recusa; só o
    /// `primary.id` que esta chamada criou some (P45).
    #[test]
    fn a_refused_request_keeps_the_device_key_and_primary_id_that_already_existed() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        // (a) ambos preexistentes
        let new = dir.path().join("new");
        std::fs::create_dir_all(&new).unwrap();
        DeviceKey::generate()
            .save_sealed(&new.join("device.key"), PASS, KdfParams::MIN)
            .unwrap();
        let device_bytes = std::fs::read(new.join("device.key")).unwrap();
        write_new_atomic(&new.join(PRIMARY_ID_FILE), identity.to_base58().as_bytes()).unwrap();
        kin_identity::DbKey::generate()
            .save_sealed(
                &new.join("db.key"),
                b"senha de outra execucao",
                KdfParams::MIN,
            )
            .unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert_eq!(err, "senha errada ou arquivo de chave corrompido");
        assert_eq!(
            std::fs::read(new.join("device.key")).unwrap(),
            device_bytes,
            "apagou ou trocou um device.key preexistente"
        );
        assert_eq!(
            std::fs::read_to_string(new.join(PRIMARY_ID_FILE)).unwrap(),
            identity.to_base58(),
            "apagou ou trocou um primary.id preexistente"
        );
        // (b) só o device.key preexistia: o primary.id criado nesta chamada some, o device.key fica.
        let only_device = dir.path().join("only_device");
        std::fs::create_dir_all(&only_device).unwrap();
        DeviceKey::generate()
            .save_sealed(&only_device.join("device.key"), PASS, KdfParams::MIN)
            .unwrap();
        let only_device_bytes = std::fs::read(only_device.join("device.key")).unwrap();
        kin_identity::DbKey::generate()
            .save_sealed(
                &only_device.join("db.key"),
                b"senha de outra execucao",
                KdfParams::MIN,
            )
            .unwrap();
        let err = ask(&only_device, &identity, NOW).unwrap_err();
        assert_eq!(err, "senha errada ou arquivo de chave corrompido");
        assert_eq!(
            std::fs::read(only_device.join("device.key")).unwrap(),
            only_device_bytes,
            "apagou ou trocou o device.key preexistente"
        );
        assert!(
            !only_device.join(PRIMARY_ID_FILE).exists(),
            "deixou o primary.id que esta chamada criou"
        );
    }

    /// Erro de banco/armazenamento no `PendingDevice::open` (aqui `DbWrongKey` num `mls.sqlite` que não é
    /// um banco) mantém as chaves criadas, como o critério conservador do P31 (e); só recusa de estado
    /// apaga (P45).
    #[test]
    fn a_db_error_opening_the_pending_db_keeps_the_created_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        std::fs::create_dir_all(&new).unwrap();
        kin_identity::DbKey::generate()
            .save_sealed(&new.join("db.key"), PASS, KdfParams::MIN)
            .unwrap();
        std::fs::write(new.join("mls.sqlite"), b"isto nao e um banco sqlite").unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert_eq!(err, "a chave não abre o banco");
        assert!(
            new.join("device.key").exists(),
            "apagou o device.key mesmo num erro de banco (pode haver estado que o referencie)"
        );
        assert!(
            new.join(PRIMARY_ID_FILE).exists(),
            "apagou o primary.id num erro de banco"
        );
    }

    /// Erro de armazenamento ao ler o pedido guardado em `request_at` mantém o `device.key` criado: um
    /// `Storage` pode ser commit ambíguo do pedido, que referencia a chave (P45, critério conservador do
    /// P31 (e)). Um valor `TEXT` em `pair_request` faz `meta()` devolver erro de armazenamento (P31 (t)).
    #[test]
    fn a_storage_error_reading_the_stored_request_keeps_the_created_device_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        ask(&new, &identity, NOW).unwrap();
        let db_key = kin_identity::DbKey::load_with(&new.join("db.key"), PASS).unwrap();
        {
            let conn = kin_crypto::open_db(&new.join("mls.sqlite"), Some(&db_key)).unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO kin_meta (key, value) VALUES ('pair_request', 'texto')",
                [],
            )
            .unwrap();
        }
        std::fs::remove_file(new.join("device.key")).unwrap();
        let err = ask(&new, &identity, NOW).unwrap_err();
        assert!(err.starts_with("armazenamento:"), "erro inesperado: {err}");
        assert!(
            new.join("device.key").exists(),
            "apagou o device.key criado depois de um erro de armazenamento no request_at"
        );
        assert!(
            new.join(PRIMARY_ID_FILE).exists(),
            "apagou o primary.id preexistente"
        );
    }

    /// Classificação dos erros que limpam ou mantêm as chaves criadas (P45): o mapeamento puro é o
    /// contrato; os caminhos reais de `AlreadyPaired`/`DbWrongKey`/`DeviceMismatch`/`Storage` são provados
    /// nos testes de `request`.
    #[test]
    fn the_cleanup_policy_keeps_the_keys_on_storage_and_db_errors() {
        use kin_crypto::Error as CryptoError;
        for error in [
            CryptoError::Storage("disco cheio".into()),
            CryptoError::DbWrongKey,
            CryptoError::Clock,
        ] {
            assert!(!pending_open_refusal(&error), "{error:?}");
            assert!(!request_at_refusal(&error), "{error:?}");
        }
        for error in [
            CryptoError::AlreadyPaired,
            CryptoError::IncompleteDeviceState,
            CryptoError::SignerKeyMismatch,
        ] {
            assert!(pending_open_refusal(&error), "{error:?}");
        }
        for error in [
            CryptoError::DeviceMismatch,
            CryptoError::Identity(kin_identity::Error::InvalidPairRequest),
        ] {
            assert!(request_at_refusal(&error), "{error:?}");
        }
    }

    // ---- answer (primário) ----

    #[test]
    fn answer_certifies_only_with_the_right_code() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();

        let wrong = "000000-000000-000000-000000";
        for typed in [
            "",
            wrong,
            &shown.sas.replace('-', ""),
            &format!("{}0", shown.sas),
        ] {
            assert!(
                answer(&primary, &shown.link, typed, NOW).is_err(),
                "emitiu com o código {typed:?}"
            );
        }
        // espaço e quebra de linha em volta do que foi digitado não contam
        assert!(answer(&primary, &shown.link, &format!(" {}\n", shown.sas), NOW).is_ok());
    }

    #[test]
    fn answer_refuses_a_request_whose_proofs_do_not_verify() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let mut bytes = request_from_link(&shown.link).unwrap().to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1; // estraga a prova Nostr
        let tampered = request_to_link(&PairRequest::from_bytes(&bytes).unwrap());
        assert!(answer(&primary, &tampered, &shown.sas, NOW).is_err());
        assert!(answer(&primary, "kin://pair-request/AAAA", &shown.sas, NOW).is_err());
    }

    #[test]
    fn answer_issues_a_v4_certificate_of_the_primary_identity_for_the_request_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        let cert = certificate_from_link(&link).unwrap();
        cert.verify().unwrap();
        assert_eq!(cert.identity(), &identity);
        assert_eq!(cert.identity(), &primary.id());
        let req = request_from_link(&shown.link).unwrap();
        assert_eq!(cert.signing_key, req.signing_key);
        assert_eq!(cert.network_key, req.network_key);
        assert_eq!(cert.nostr_key, req.nostr_key);
        assert!(matches!(cert.issuer, kin_identity::Issuer::Authority(_)));
    }

    #[test]
    fn answer_and_record_registers_the_issued_certificate_for_devices_and_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();

        let link = answer_and_record(
            &dir.path().join("primary"),
            &primary,
            &shown.link,
            &shown.sas,
            NOW,
        )
        .unwrap();

        let issued = crate::devices::list(&dir.path().join("primary"), &identity);
        assert_eq!(issued, vec![certificate_from_link(&link).unwrap()]);
    }

    #[test]
    fn answer_and_record_registers_nothing_when_the_code_is_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();

        let result = answer_and_record(
            &dir.path().join("primary"),
            &primary,
            &shown.link,
            "000000-000000-000000-000000",
            NOW,
        );

        assert!(result.is_err());
        assert!(crate::devices::list(&dir.path().join("primary"), &identity).is_empty());
    }

    #[test]
    fn answer_and_record_does_not_deliver_the_link_when_the_registry_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        // `issued` é um arquivo: não dá para registrar.
        std::fs::write(
            dir.path().join("primary").join(crate::devices::ISSUED_DIR),
            b"x",
        )
        .unwrap();

        let result = answer_and_record(
            &dir.path().join("primary"),
            &primary,
            &shown.link,
            &shown.sas,
            NOW,
        );

        assert!(result.is_err(), "entregou o link sem registrar");
    }

    // ---- accept (device novo) ----

    #[test]
    fn the_full_flow_ends_with_a_device_that_reopens_as_paired() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW + 60).unwrap();
        accept(&new, &link, Some(PASS), NOW + 120).unwrap();

        let device = DeviceKey::load_with(&new.join("device.key"), Some(PASS)).unwrap();
        // Com senha o banco nasce cifrado: a chave vem do `db.key` selado pela mesma senha.
        let db_key = kin_identity::DbKey::load_with(&new.join("db.key"), PASS).unwrap();
        let paired = CryptoDevice::open_paired(
            &identity,
            &device.public_key(),
            &device.nostr_public_key(),
            &new.join("mls.sqlite"),
            Some(&db_key),
        )
        .unwrap();
        assert_eq!(paired.certificate().identity(), &identity);
    }

    #[test]
    fn accept_uses_primary_id_never_the_identity_of_the_returned_certificate() {
        // Um intruso devolve um certificado válido, das chaves certas, mas de OUTRA identidade.
        let dir = tempfile::tempdir().unwrap();
        let (_, identity) = primary_in(dir.path());
        let other_dir = tempfile::tempdir().unwrap();
        let (intruder, _) = primary_in(other_dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let forged = forge(&intruder, &shown);
        assert!(accept(&new, &forged, Some(PASS), NOW).is_err());
    }

    #[test]
    fn a_refused_accept_leaves_the_device_pending_and_the_right_certificate_still_installs() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let other_dir = tempfile::tempdir().unwrap();
        let (intruder, _) = primary_in(other_dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let forged = forge(&intruder, &shown);
        let real = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        assert!(accept(&new, &forged, Some(PASS), NOW).is_err());
        assert!(accept(&new, "kin://pair-cert/AAAA", Some(PASS), NOW).is_err());
        accept(&new, &real, Some(PASS), NOW).unwrap();
    }

    #[test]
    fn accept_refuses_a_certificate_for_another_devices_request() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let a = ask(&dir.path().join("a"), &identity, NOW).unwrap();
        let b_dir = dir.path().join("b");
        ask(&b_dir, &identity, NOW).unwrap();
        let for_a = answer(&primary, &a.link, &a.sas, NOW).unwrap();
        assert!(accept(&b_dir, &for_a, Some(PASS), NOW).is_err());
    }

    #[test]
    fn accept_refuses_after_the_request_expired_and_the_old_certificate_needs_a_new_request() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        assert!(
            accept(&new, &link, Some(PASS), NOW + TTL + 1).is_err(),
            "901 s"
        );
        // 900 s ainda vale (limite inclusivo, como no ADR 0019)
        accept(&new, &link, Some(PASS), NOW + TTL).unwrap();
    }

    #[test]
    fn accept_without_primary_id_or_a_request_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let shown = ask(&dir.path().join("new"), &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        // diretório vazio
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(accept(&empty, &link, Some(PASS), NOW).is_err());
        // sem primary.id
        let new = dir.path().join("new");
        std::fs::remove_file(new.join(PRIMARY_ID_FILE)).unwrap();
        assert!(accept(&new, &link, Some(PASS), NOW).is_err());
    }

    /// P31 (aa): `accept` sem o arquivo `mls.sqlite` recusa com o texto de `NotPending` e não cria
    /// `mls.sqlite` (com signer) nem `db.key` (antes abria o banco e gravava a chave dos bancos, e só
    /// então recusava em `install_certificate_at`). Com credencial de senha incompatível com o
    /// `device.key`, esse erro vence.
    #[test]
    fn accept_without_a_pending_database_refuses_without_creating_it_or_db_key() {
        let mut errados = Vec::new();
        for passphrase in [Some(PASS), None] {
            let dir = tempfile::tempdir().unwrap();
            let (primary, identity) = primary_in(dir.path());
            let new = dir.path().join("new");
            let shown = request(&new, &identity, passphrase, KdfParams::MIN, NOW).unwrap();
            let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
            // Sem o banco pendente: ficam só `primary.id` e `device.key`.
            std::fs::remove_file(new.join("mls.sqlite")).unwrap();
            let _ = std::fs::remove_file(new.join(crate::keys::DB_KEY_FILE));
            let before = dir_names(&new);
            assert_eq!(
                before,
                vec!["device.key".to_string(), "primary.id".to_string()],
                "premissa"
            );
            assert!(!new.join("mls.sqlite").exists() && !new.join("db.key").exists());

            let err = accept(&new, &link, Some(b"senha errada"), NOW).unwrap_err();
            if err == "não há pedido de pareamento pendente neste banco"
                || !err.contains("senha")
                || dir_names(&new) != before
            {
                errados.push(format!(
                    "passphrase={passphrase:?}: senha errada deu {err:?}, nomes {:?}",
                    dir_names(&new)
                ));
            }

            let err = accept(&new, &link, passphrase, NOW).unwrap_err();
            if err != "não há pedido de pareamento pendente neste banco"
                || dir_names(&new) != before
            {
                errados.push(format!(
                    "passphrase={passphrase:?}: deu {err:?}, nomes {:?}",
                    dir_names(&new)
                ));
            }
        }
        assert!(errados.is_empty(), "{errados:#?}");
    }

    /// P31 (aa): `mls.sqlite` como link pendurado conta como ausente (`metadata` segue link): recusa
    /// com `NotPending`, sem `db.key` e sem criar o alvo do link.
    #[cfg(unix)]
    #[test]
    fn accept_with_a_dangling_mls_sqlite_symlink_refuses_without_creating_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        std::fs::remove_file(new.join("mls.sqlite")).unwrap();
        let _ = std::fs::remove_file(new.join(crate::keys::DB_KEY_FILE));
        let target = new.join("alvo-ausente.sqlite");
        std::os::unix::fs::symlink(&target, new.join("mls.sqlite")).unwrap();
        let before = dir_names(&new);
        assert_eq!(
            before,
            vec![
                "device.key".to_string(),
                "mls.sqlite".to_string(),
                "primary.id".to_string()
            ],
            "premissa"
        );

        let err = accept(&new, &link, Some(PASS), NOW).unwrap_err();

        assert_eq!(err, "não há pedido de pareamento pendente neste banco");
        assert_eq!(dir_names(&new), before);
        assert!(!target.exists(), "criou o alvo do link pendurado");
        assert!(!new.join("db.key").exists());
    }

    /// P31 (aa): erro de `metadata` que não é `NotFound` (link em ciclo, `ELOOP`) vira erro de leitura
    /// com o caminho, não `NotPending`; não cria `db.key`.
    #[cfg(unix)]
    #[test]
    fn accept_with_an_mls_sqlite_symlink_loop_is_a_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        std::fs::remove_file(new.join("mls.sqlite")).unwrap();
        let _ = std::fs::remove_file(new.join(crate::keys::DB_KEY_FILE));
        let path = new.join("mls.sqlite");
        let other = new.join("outro");
        std::os::unix::fs::symlink(&other, &path).unwrap();
        std::os::unix::fs::symlink(&path, &other).unwrap();
        let before = dir_names(&new);

        let err = accept(&new, &link, Some(PASS), NOW).unwrap_err();

        assert!(err.contains("ler ") && err.contains("mls.sqlite"), "{err}");
        assert_ne!(err, "não há pedido de pareamento pendente neste banco");
        assert_eq!(dir_names(&new), before);
        assert!(!new.join("db.key").exists());
    }

    #[test]
    fn accept_with_a_tampered_primary_id_refuses_the_real_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        let other = kin_identity::StandaloneIdentity::generate().id();
        std::fs::write(new.join(PRIMARY_ID_FILE), other.to_base58()).unwrap();
        assert!(accept(&new, &link, Some(PASS), NOW).is_err());
    }

    #[test]
    fn accept_with_a_wrong_device_passphrase_fails_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(dir.path());
        let new = dir.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        assert!(accept(&new, &link, Some(b"senha errada"), NOW).is_err());
        accept(&new, &link, Some(PASS), NOW).unwrap();
    }

    // ---- P31 (f): trava de diretório entre processos ----

    #[test]
    fn a_request_refuses_while_another_command_holds_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let identity = kin_identity::StandaloneIdentity::generate().id();
        let held = crate::keys::lock_dir(dir.path()).unwrap();

        let result = request(dir.path(), &identity, Some(PASS), KdfParams::MIN, NOW);

        assert!(
            result.is_err(),
            "pair request rodou enquanto outro processo tinha a trava"
        );
        assert_eq!(result.unwrap_err(), BUSY_TEXT);
        for name in [PRIMARY_ID_FILE, "device.key", crate::keys::DB_KEY_FILE] {
            assert!(
                !dir.path().join(name).exists(),
                "{name} foi criado sob a trava"
            );
        }
        drop(held);
        request(dir.path(), &identity, Some(PASS), KdfParams::MIN, NOW).unwrap();
    }

    #[test]
    fn an_accept_refuses_while_another_command_holds_the_lock() {
        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(root.path());
        let new = root.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        let held = crate::keys::lock_dir(&new).unwrap();

        let result = accept(&new, &link, Some(PASS), NOW);

        assert!(
            result.is_err(),
            "pair accept rodou enquanto outro processo tinha a trava"
        );
        assert_eq!(result.unwrap_err(), BUSY_TEXT);
        drop(held);
        accept(&new, &link, Some(PASS), NOW).unwrap();
    }

    /// A guarda que recusa diretório de primário/mestra vem DEPOIS da trava: com o diretório travado, o
    /// erro é o de ocupado, não o de "tem identity.key".
    #[test]
    fn a_request_checks_the_lock_before_refusing_a_primary_or_master_directory() {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("master");
        std::fs::create_dir_all(&master).unwrap();
        kin_identity::StandaloneIdentity::generate()
            .save(&master.join("identity.key"))
            .unwrap();
        let identity = kin_identity::StandaloneIdentity::generate().id();
        let held = crate::keys::lock_dir(&master).unwrap();

        let result = request(&master, &identity, Some(PASS), KdfParams::MIN, NOW);

        assert!(
            result.is_err(),
            "pair request passou com o diretório travado"
        );
        assert_eq!(result.unwrap_err(), BUSY_TEXT);
        drop(held);
        assert!(
            request(&master, &identity, Some(PASS), KdfParams::MIN, NOW).is_err(),
            "diretório de mestra devia ser recusado"
        );
        assert!(!master.join("device.key").exists());
    }

    #[test]
    fn a_request_keeps_the_lock_through_the_request() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let identity = kin_identity::StandaloneIdentity::generate().id();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            crate::keys::set_test_hook(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            request(&path, &identity, Some(PASS), KdfParams::MIN, NOW)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = entered_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            panic!("pair request não chegou ao ponto de pausa: {e}");
        }

        let busy = crate::keys::lock_dir(dir.path());
        let _ = release_tx.send(());
        let result = handle.join().expect("a thread de pair request caiu");

        assert!(
            busy.is_err(),
            "pair request soltou a trava antes da 1ª escrita"
        );
        assert_eq!(
            busy.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        result.expect("pair request devia terminar");
    }

    #[test]
    fn an_accept_keeps_the_lock_through_the_installation() {
        use std::sync::mpsc;
        use std::time::Duration;

        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = primary_in(root.path());
        let new = root.path().join("new");
        let shown = ask(&new, &identity, NOW).unwrap();
        let link = answer(&primary, &shown.link, &shown.sas, NOW).unwrap();
        let new_thread = new.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            crate::keys::set_test_hook(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            accept(&new_thread, &link, Some(PASS), NOW)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = entered_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            panic!("pair accept não chegou ao ponto de pausa: {e}");
        }

        let busy = crate::keys::lock_dir(&new);
        let _ = release_tx.send(());
        let result = handle.join().expect("a thread de pair accept caiu");

        assert!(
            busy.is_err(),
            "pair accept soltou a trava antes de instalar o certificado"
        );
        assert_eq!(
            busy.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        result.expect("pair accept devia terminar");
    }

    #[test]
    fn an_accept_refuses_a_regular_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arquivo");
        std::fs::write(&file, b"x").unwrap();
        let err = accept(&file, "lixo", Some(PASS), NOW).unwrap_err();
        assert!(!err.contains(PRIMARY_ID_FILE), "{err}");
    }

    #[test]
    fn accept_with_a_missing_directory_gives_the_domain_message() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("sumiu");
        let err = accept(&missing, "lixo", Some(PASS), NOW).unwrap_err();
        assert_eq!(
            err,
            format!("falta {PRIMARY_ID_FILE} neste --data-dir: rode `kin pair request` antes")
        );
    }
}
