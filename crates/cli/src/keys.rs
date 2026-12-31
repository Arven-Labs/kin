//! Custódia das chaves no disco (P13, P30 fatia 1a, ADR 0012): decide se `identity.key` e `device.key`
//! ficam cifrados, de onde vem a senha e como migrar um diretório antigo em claro.

use std::path::{Path, PathBuf};

use kin_identity::{
    AuthorityCertificate, AuthorityIdentity, AuthorityKey, DeviceKey, IdentityId, IdentityProvider,
    Issuer, KdfParams, StandaloneIdentity,
};
use zeroize::Zeroizing;

use crate::cold::{AUTHORITY_CERT_FILE, AUTHORITY_KEY_FILE};

/// A identidade que este `--data-dir` carrega (P30 2b, ADR 0015): a mestra (modo de sempre) ou o
/// **primário**, que tem só a chave de autoridade e o certificado dela, sem a mestra.
///
/// As duas variantes em `Box`: as duas são grandes e de tamanhos diferentes (clippy `large_enum_variant`).
pub enum LocalIdentity {
    Master(Box<StandaloneIdentity>),
    Primary(Box<AuthorityIdentity>),
    /// Device **pareado** (P30 2d-ii-b, ADR 0021): só a identidade do primário (de `primary.id`), sem
    /// mestra nem autoridade; o certificado v4 já está no `mls.sqlite`.
    Paired(IdentityId),
}

/// Aviso de migração para quem roda no modo `Master` (mestra no próprio device, v3): essa identidade
/// pode ter sido copiada por `/pair` e não ganha mais devices nem revoga (P30 fatia 6, ADR 0035).
/// `None` para o primário e para o device pareado.
pub fn notice_for(identity: &LocalIdentity) -> Option<&'static str> {
    match identity {
        LocalIdentity::Master(_) => Some(MASTER_NOTICE),
        LocalIdentity::Primary(_) | LocalIdentity::Paired(_) => None,
    }
}

const MASTER_NOTICE: &str = "aviso: a chave mestra desta identidade (v3) está neste device, e copiá-la para outro device (o `/pair` \
antigo, ou copiar o identity.key à mão) a expõe do mesmo jeito: essa mestra nunca revoga um device. Se você já copiou, \
trate-a como exposta. Para ter vários devices com revogação é preciso uma identidade NOVA (outro ID): \
1) `kin cold init --master-out ARQUIVO --authority-dir DIR` (mestra fria offline e chave de autoridade; o primário usa \
um --data-dir novo); 2) pareie os outros devices com `kin pair request`, `kin pair answer` e `kin pair accept`; \
3) troque convites com cada contato e confira o ID novo fora de banda (`/accept`, depois `/trust`); 4) em cada contato, \
`/untrust` da identidade antiga; 5) apague o identity.key antigo e os backups dele. Quem não reconfirmar continua \
confiando na chave antiga.";

impl LocalIdentity {
    pub fn id(&self) -> IdentityId {
        match self {
            Self::Master(master) => master.id(),
            Self::Primary(primary) => primary.id(),
            Self::Paired(id) => id.clone(),
        }
    }

    /// O que o `Chat` usa para certificar o device (v3 pela mestra, v4 pela autoridade). **`None` no
    /// pareado**: ele não certifica nada, o certificado já está no banco (`Chat::open_paired`).
    pub fn provider(&self) -> Option<&dyn IdentityProvider> {
        match self {
            Self::Master(master) => Some(master.as_ref()),
            Self::Primary(primary) => Some(primary.as_ref()),
            Self::Paired(_) => None,
        }
    }
}

/// Auditoria da 2b, achado 1: o primário só roda se o certificado **em uso** (o guardado no
/// `mls.sqlite`, se já existia) é da autoridade atual. Um v3 da mestra (migração no mesmo diretório)
/// ou um v4 de uma autoridade anterior (rotate) deixariam o primário fora da cadeia atual.
pub fn ensure_current_issuer(
    identity: &LocalIdentity,
    in_use: &kin_identity::DeviceCertificate,
) -> Result<(), String> {
    let primary = match identity {
        LocalIdentity::Master(_) => return Ok(()),
        // Pareado (ADR 0021): o certificado tem de ser v4, de uma autoridade. Um v3 (de um banco criado
        // pela mestra) deixaria o device fora do regime novo. `Chat::open_paired` já recusa (P30 3e-i) e
        // roda antes desta função em `main`; esta checagem é defesa em profundidade.
        LocalIdentity::Paired(_) => {
            return match &in_use.issuer {
                Issuer::Authority(_) => Ok(()),
                Issuer::Master(_) => Err(
                    "o mls.sqlite deste device pareado guarda um certificado assinado pela mestra (v3), não por uma autoridade: use um --data-dir novo e pareie de novo com `kin pair`"
                        .into(),
                ),
            };
        }
        LocalIdentity::Primary(primary) => primary,
    };
    match &in_use.issuer {
        Issuer::Authority(authority) if **authority == *primary.certificate() => Ok(()),
        Issuer::Master(_) => Err(
            "o mls.sqlite deste primário guarda um certificado de device assinado pela mestra (de quando ela estava aqui): use um --data-dir novo para o primário"
                .into(),
        ),
        Issuer::Authority(_) => Err(
            "o mls.sqlite deste primário guarda um certificado de device de outra autoridade (anterior a esta): use um --data-dir novo para o primário"
                .into(),
        ),
    }
}

/// Se `path` existe **como entrada do diretório**, mesmo um link quebrado (auditoria da 2b, achado 5):
/// um volume não montado não pode fazer o primário parecer um diretório novo. Erro de E/S propaga.
fn present(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Trava exclusiva entre processos sobre o `--data-dir` (P31 (f)): impede que dois comandos que leem e
/// gravam arquivos de chave (o `--protect`, o `kin passwd`, a criação de chaves do `kin` e do `pair`)
/// se entrelacem. Trava o **descritor do diretório** (`flock`), sem criar arquivo dentro dele; o lock cai
/// quando o descritor fecha (`Drop`) ou o processo morre. É advisory: só vale para quem chama [`lock_dir`].
#[must_use = "a trava é solta quando o DirLock é descartado; guarde-o até o fim da seção crítica"]
pub(crate) struct DirLock {
    _file: std::fs::File,
}

/// O `--data-dir` está sendo usado por outro comando do kin agora (P31 (f)). `Debug` é o texto (o `main`
/// devolve `Result` e o `Termination` imprime com `Debug`).
pub(crate) struct DataDirBusy;

impl std::fmt::Display for DataDirBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "outro comando do kin está usando este --data-dir; espere ele terminar e tente de novo",
        )
    }
}

impl std::fmt::Debug for DataDirBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for DataDirBusy {}

/// Tenta pegar a trava exclusiva de `dir` **sem esperar**: se outro comando a tem, devolve [`DataDirBusy`].
/// No Unix, `File::try_lock` é `flock(LOCK_EX | LOCK_NB)` no descritor aberto de `dir` (o CLI é Unix).
pub(crate) fn lock_dir(dir: &Path) -> Result<DirLock, Box<dyn std::error::Error>> {
    // `read_dir` valida que `dir` é diretório (o `opendir` do Unix usa `O_DIRECTORY`: arquivo regular ou
    // FIFO falham com o erro do SO sem bloquear) sem inventar texto novo; o caminho em si segue o mesmo.
    let _ = std::fs::read_dir(dir)?;
    let file = std::fs::File::open(dir)?;
    match file.try_lock() {
        Ok(()) => Ok(DirLock { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(Box::new(DataDirBusy)),
        Err(std::fs::TryLockError::Error(e)) => Err(Box::new(e)),
    }
}

/// O que o usuário pediu na linha de comando (e `KIN_PASSPHRASE_FILE`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyOptions {
    pub passphrase_file: Option<PathBuf>,
    pub no_passphrase: bool,
    pub protect: bool,
    /// `--keyring`: a senha vem do keyring do SO (P13, ADR 0047).
    pub keyring: bool,
}

/// Estado dos arquivos de chave que **existem** no diretório.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesState {
    /// Nenhum dos dois existe: primeira execução.
    New,
    Sealed,
    Plain,
    /// Um cifrado e outro em claro.
    Mixed,
    /// P31 (ab): há `primary.id` (device pareado) mas falta `device.key`; não é diretório novo.
    PairedWithoutDeviceKey,
    /// P31 (ac): há `primary.id` junto de uma chave que um pareado não guarda (`identity.key`,
    /// `authority.key` ou `authority.cert`).
    PairedWithForbiddenKey(&'static str),
}

/// P31 (ab): `primary.id` presente e `device.key` ausente; a mesma mensagem de `paired_device` e `decide`.
const PAIRED_WITHOUT_DEVICE_KEY: &str = "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)";

/// P31 (ae): `primary.id` apareceu para `present` (symlink_metadata) mas `read_primary_id` devolveu
/// `None` (link pendurado); mesma mensagem em `files_state` e `paired_device`.
const PRIMARY_ID_MISSING: &str = "primary.id sumiu enquanto o diretório era aberto";

/// Chaves que um device pareado não guarda (P31 (ac)), na mesma ordem de checagem de `files_state` e
/// `paired_device`.
const PAIRED_FORBIDDEN_KEYS: [&str; 3] = ["identity.key", AUTHORITY_KEY_FILE, AUTHORITY_CERT_FILE];

/// Mensagem única de `files_state`/`decide` e `paired_device` para chave proibida junto de `primary.id`.
fn paired_with_forbidden_key(name: &str) -> String {
    format!(
        "este --data-dir tem {name} e primary.id: um device pareado não guarda a mestra nem a autoridade; leve {name} para fora"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    /// Prompt sem eco no terminal; `confirm` pede a senha duas vezes (criação e migração).
    Prompt {
        confirm: bool,
    },
    /// Keyring do SO (`--keyring`, P13, ADR 0047): a senha foi gravada por `kin keyring save`.
    Keyring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainReason {
    /// `--no-passphrase`: escolha explícita.
    Explicit,
    /// Diretório antigo em claro e nenhuma senha informada: segue abrindo, com aviso.
    Legacy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    Plain(PlainReason),
    Sealed { source: Source, protect: bool },
}

/// Decisão pura: dado o pedido, o estado dos arquivos e se há terminal, o que fazer (ou por que recusar).
pub fn decide(opts: &KeyOptions, state: FilesState, tty: bool) -> Result<Access, String> {
    // P31 (ab)/(ac): o modo pareado (`primary.id`) recusa antes de qualquer decisão de senha/`--protect`:
    // sem `device.key` não é diretório novo; chave de mestra/autoridade junto do `primary.id` não vira
    // orientação sobre `--protect`.
    match state {
        FilesState::PairedWithoutDeviceKey => return Err(PAIRED_WITHOUT_DEVICE_KEY.into()),
        FilesState::PairedWithForbiddenKey(name) => return Err(paired_with_forbidden_key(name)),
        _ => {}
    }
    // `--keyring` (P13, ADR 0047) só lê a senha de chaves já cifradas; não cria nem migra nada.
    if opts.keyring {
        if opts.no_passphrase || opts.passphrase_file.is_some() || opts.protect {
            return Err(
                "--keyring não combina com --no-passphrase, --passphrase-file nem --protect (para cifrar, rode --protect com a senha e depois `kin keyring save`)"
                    .into(),
            );
        }
        return match state {
            FilesState::Sealed => Ok(Access::Sealed {
                source: Source::Keyring,
                protect: false,
            }),
            FilesState::New => Err(
                "--keyring: não há chaves neste --data-dir; crie-as com senha (prompt ou --passphrase-file) e depois rode `kin keyring save`"
                    .into(),
            ),
            FilesState::Plain | FilesState::Mixed => Err(
                "--keyring: há chave em claro neste --data-dir; rode uma vez com --protect (senha por prompt ou arquivo) e depois `kin keyring save`"
                    .into(),
            ),
            FilesState::PairedWithoutDeviceKey | FilesState::PairedWithForbiddenKey(_) => {
                unreachable!("estados pareados inválidos são recusados no início de decide")
            }
        };
    }
    if opts.no_passphrase {
        if opts.passphrase_file.is_some() {
            return Err("--no-passphrase e --passphrase-file são excludentes".into());
        }
        if opts.protect {
            return Err("--protect exige senha: não combina com --no-passphrase".into());
        }
        return match state {
            FilesState::Sealed | FilesState::Mixed => {
                Err("as chaves estão cifradas: informe a senha (sem --no-passphrase)".into())
            }
            FilesState::New | FilesState::Plain => Ok(Access::Plain(PlainReason::Explicit)),
            FilesState::PairedWithoutDeviceKey | FilesState::PairedWithForbiddenKey(_) => {
                unreachable!("estados pareados inválidos são recusados no início de decide")
            }
        };
    }
    match (state, opts.protect) {
        // Chaves já seladas aceitam `--protect`: é o caminho de cifrar os bancos (`open_db_key`).
        (FilesState::New, true) => {
            return Err("--protect: não há chave em claro para cifrar neste --data-dir".into());
        }
        (FilesState::Plain, false) if opts.passphrase_file.is_none() => {
            return Ok(Access::Plain(PlainReason::Legacy));
        }
        (FilesState::Plain | FilesState::Mixed, false) => {
            return Err(
                "há chave em claro neste --data-dir: rode uma vez com --protect para cifrá-la"
                    .into(),
            );
        }
        _ => {}
    }
    let source = match (&opts.passphrase_file, tty) {
        (Some(path), _) => Source::File(path.clone()),
        (None, true) => Source::Prompt {
            // Chaves já seladas: a senha existe, não há o que confirmar.
            confirm: state == FilesState::New || (opts.protect && state != FilesState::Sealed),
        },
        (None, false) => {
            return Err(
                "sem terminal e sem senha: use --passphrase-file ARQUIVO (ou KIN_PASSPHRASE_FILE), ou --no-passphrase para chaves em claro"
                    .into(),
            );
        }
    };
    Ok(Access::Sealed {
        source,
        protect: opts.protect,
    })
}

/// Estado dos arquivos de chave em `dir` (só os que existem). Com `primary.id` (device pareado), o
/// pareado decide o modo: chave de mestra/autoridade é estado inválido e, entre as chaves, só
/// `device.key` pode existir. Com `device.key` presente, um `primary.id` inválido falha aqui, antes
/// de `decide` pedir senha ou ler arquivo de senha (P31 (ae)).
pub fn files_state(dir: &Path) -> Result<FilesState, Box<dyn std::error::Error>> {
    // P31 (ab)/(ac): `primary.id` decide o modo pareado antes das chaves; sem `device.key` o diretório
    // não é novo (não pede senha nem tenta criar chave) e chave proibida é recusada antes de qualquer
    // orientação sobre `--protect`.
    if present(&dir.join(crate::pair::PRIMARY_ID_FILE))? {
        for name in PAIRED_FORBIDDEN_KEYS {
            if present(&dir.join(name))? {
                return Ok(FilesState::PairedWithForbiddenKey(name));
            }
        }
        let device = dir.join("device.key");
        if !present(&device)? {
            return Ok(FilesState::PairedWithoutDeviceKey);
        }
        // P31 (ae): daqui o `decide` pode pedir senha/ler arquivo de senha; confere `primary.id` antes.
        // Um link pendurado passa por `present` (symlink_metadata) e `read_primary_id` devolve `None`:
        // mesmo erro do `paired_device`, mas antes do segredo.
        if crate::pair::read_primary_id(dir)?.is_none() {
            return Err(PRIMARY_ID_MISSING.into());
        }
        return Ok(if kin_identity::key_file_is_sealed(&device)? {
            FilesState::Sealed
        } else {
            FilesState::Plain
        });
    }
    let mut sealed = Vec::new();
    // O `authority.key` do primário (P30 2b) conta como os outros: cifrado = pedir a senha uma vez.
    for name in ["identity.key", AUTHORITY_KEY_FILE, "device.key"] {
        let path = dir.join(name);
        // `present`, não `exists`: um link quebrado falha aqui em vez de contar como ausente.
        if present(&path)? {
            sealed.push(kin_identity::key_file_is_sealed(&path)?);
        }
    }
    if sealed.is_empty() {
        return Ok(FilesState::New);
    }
    Ok(if sealed.iter().all(|s| *s) {
        FilesState::Sealed
    } else if sealed.iter().any(|s| *s) {
        FilesState::Mixed
    } else {
        FilesState::Plain
    })
}

/// Lê a senha de um arquivo: uma linha, até 4 KiB, UTF-8, sem a quebra de linha final, normalizada em
/// NFKC. No Unix recusa arquivo legível por grupo ou outros. Os erros nunca citam o conteúdo.
pub fn read_passphrase_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Read as _;
    const LIMIT: u64 = 4096;
    let shown = path.display();
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("arquivo de senha {shown}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file
            .metadata()
            .map_err(|e| format!("arquivo de senha {shown}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "arquivo de senha {shown} legível por outros usuários (modo {:o}): use chmod 600",
                mode & 0o777
            ));
        }
    }
    let mut raw = Zeroizing::new(Vec::new());
    (&mut file)
        .take(LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("arquivo de senha {shown}: {e}"))?;
    if raw.len() as u64 > LIMIT {
        return Err(format!("arquivo de senha {shown} maior que {LIMIT} bytes"));
    }
    let body: &[u8] = if let Some(rest) = raw.strip_suffix(b"\r\n") {
        rest
    } else if let Some(rest) = raw.strip_suffix(b"\n") {
        rest
    } else {
        &raw
    };
    let text =
        std::str::from_utf8(body).map_err(|_| format!("arquivo de senha {shown} não é UTF-8"))?;
    if text.is_empty() {
        return Err(format!("arquivo de senha {shown} está vazio"));
    }
    Ok(kin_identity::normalize_passphrase(text))
}

/// Carrega (ou cria) `identity.key` e `device.key` em `dir`.
///
/// - `passphrase`: `Some` cifra e abre com senha; `None` trabalha em claro (legado ou `--no-passphrase`).
/// - `protect`: antes de abrir, cifra no lugar os arquivos que ainda estão em claro.
///
/// No modo mestra, recusa um `--data-dir` com `device.key` sem `identity.key` (P31 f8): não cria uma
/// identidade nova em cima de um device que sobrou. A recusa vem antes do `--protect`, sem tocar em arquivo.
/// Primário e pareado despacham antes, no começo desta função, e não passam por esta checagem.
#[cfg(test)]
pub fn load(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<(LocalIdentity, DeviceKey), Box<dyn std::error::Error>> {
    let (identity, device, _) = load_tracking_device_key(dir, passphrase, protect, params)?;
    Ok((identity, device))
}

/// Como `load`, mas devolve os arquivos de chave que esta chamada criou (P31 (e)) para o chamador
/// poder apagá-los numa recusa antes de a abertura terminar.
pub(crate) fn load_tracking_device_key(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<(LocalIdentity, DeviceKey, CreatedKeys), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    // `primary.id` só existe num device pareado (`kin pair request`): decide o modo antes de qualquer outra coisa.
    if present(&dir.join(crate::pair::PRIMARY_ID_FILE))? {
        let (identity, device) = load_paired(dir, passphrase, protect, params)?;
        return Ok((identity, device, CreatedKeys::default()));
    }
    if present(&dir.join(AUTHORITY_KEY_FILE))? || present(&dir.join(AUTHORITY_CERT_FILE))? {
        return load_primary(dir, passphrase, protect, params);
    }
    let identity_path = dir.join("identity.key");
    let device_path = dir.join("device.key");
    check_master_dir(dir, &identity_path)?;
    // P31 (f8): `device.key` sem `identity.key` não é diretório novo. Só o chat recusa: o relay
    // (`load_device_only`) abre um diretório só com o `device.key` legitimamente (P31 g).
    if !present(&identity_path)? && present(&device_path)? {
        return Err(Box::new(IdentityCreationRefused(
            "este --data-dir tem device.key sem identity.key: nada foi alterado nesta execução; restaure identity.key do backup ou use um --data-dir novo (se este diretório é de um --serve-relay, o chat precisa de um --data-dir novo)"
                .to_string(),
        )));
    }
    protect_master_dir(
        &identity_path,
        &device_path,
        passphrase,
        protect,
        Verifier::Everything,
        params,
    )?;
    // A mestra primeiro: se a criação falhar, não sobra um diretório só com o `device.key`, que a recusa
    // acima travaria na próxima abertura.
    let (identity, master_created) =
        load_or_create_master_created(&identity_path, passphrase, params)?;
    let mut master_cleanup = CreatedKeyGuard::new([master_created.clone()]);
    let (device, device_created) = load_or_create_device_created(&device_path, passphrase, params)?;
    master_cleanup.keep();
    Ok((
        LocalIdentity::Master(Box::new(identity)),
        device,
        CreatedKeys {
            master: master_created,
            device: device_created,
        },
    ))
}

/// Estado MLS sem nenhuma identidade (nem `identity.key`, nem `primary.id`, nem autoridade) não é um
/// diretório novo: um device pareado a quem apagaram o `primary.id` não pode ganhar uma mestra nova
/// (auditoria da 2d-ii-b, I1).
fn check_master_dir(dir: &Path, identity_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if !present(identity_path)? && present(&dir.join("mls.sqlite"))? {
        return Err(Box::new(IdentityCreationRefused(
            "este --data-dir tem estado (mls.sqlite) mas nenhuma identidade: restaure identity.key ou primary.id (device pareado), ou use um diretório novo"
                .to_string(),
        )));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// Instala um ponto de pausa de uma vez na thread atual para os testes do P31 (f) provarem que a trava
/// continua segurada até o ponto em que `run_test_hook` é chamado.
#[cfg(test)]
pub(crate) fn set_test_hook(hook: impl FnOnce() + 'static) {
    TEST_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Ponto de pausa dos testes do P31 (f) (uma vez por thread); em produção é vazio.
#[cfg(test)]
pub(crate) fn run_test_hook() {
    let hook = TEST_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
pub(crate) fn run_test_hook() {}

/// `--protect` no modo mestra: cifra no lugar o que ainda está em claro (só lê o arquivo em claro).
fn protect_master_dir(
    identity_path: &Path,
    device_path: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    verifier: Verifier,
    params: KdfParams,
) -> Result<(), Box<dyn std::error::Error>> {
    if protect {
        let pass = passphrase.ok_or("--protect exige uma senha")?;
        check_passphrase_before_sealing(identity_path, device_path, pass, verifier, |path, p| {
            StandaloneIdentity::load_with(path, p).map(|_| ())
        })?;
        run_test_hook();
        // O `device.key` primeiro: uma interrupção entre os dois deixa "mestra em claro e device selado", que o
        // relay sabe terminar (o `device.key` confere a senha). Na ordem inversa sobraria "mestra selada e
        // device em claro", que o relay recusa.
        if device_path.exists() && !kin_identity::key_file_is_sealed(device_path)? {
            DeviceKey::protect(device_path, pass, params)?;
        }
        if identity_path.exists() && !kin_identity::key_file_is_sealed(identity_path)? {
            seal_second(device_path, "identity.key", || {
                StandaloneIdentity::protect(identity_path, pass, params)
            })?;
        }
    }
    Ok(())
}

/// Quem pode abrir um arquivo já selado para conferir a senha antes do `--protect` (P31 (f), (g1)).
#[derive(Clone, Copy)]
enum Verifier {
    /// O chat abre tudo o que o diretório tem, então confere contra qualquer arquivo selado.
    Everything,
    /// O relay não decifra a mestra nem a autoridade (P31 (g)): só o `device.key` confere a senha.
    DeviceKeyOnly,
}

/// Antes de selar um arquivo em claro, confere a senha digitada contra um irmão que já está selado. Sem isto,
/// um diretório misto (um `--protect` interrompido) com a senha errada sela o arquivo em claro com ela e só
/// depois falha ao abrir o outro, deixando duas senhas no diretório. Também valida o conteúdo de cada arquivo
/// em claro que vai ser selado (como `change_passphrase`: confere todos antes de gravar o primeiro), para um
/// arquivo inválido não deixar o outro selado com a senha de um comando que falhou. Nada é escrito aqui.
///
/// Só o `device.key` selado confere a senha para o relay; se o único selado é `key_path` (mestra ou
/// autoridade), o relay recusa em vez de abri-lo.
///
/// `read_key` lê a mestra ou a autoridade (em claro com `None`, selada com a senha); só lê. No primário também
/// confere o par com o `authority.cert` (P31 (f)), senão o arquivo seria selado antes de o par ser recusado.
fn check_passphrase_before_sealing(
    key_path: &Path,
    device_path: &Path,
    pass: &[u8],
    verifier: Verifier,
    read_key: impl Fn(&Path, Option<&[u8]>) -> Result<(), kin_identity::Error>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sealed = |path: &Path| -> Result<Option<bool>, Box<dyn std::error::Error>> {
        if !present(path)? {
            return Ok(None);
        }
        Ok(Some(kin_identity::key_file_is_sealed(path)?))
    };
    let (key, device) = (sealed(key_path)?, sealed(device_path)?);
    // Nada em claro: nada a selar, e o `load` seguinte já abre os arquivos. Evita uma derivação Argon2 a mais
    // no `--protect` que só migra os bancos.
    if key != Some(false) && device != Some(false) {
        return Ok(());
    }
    let key_name = key_path.file_name().unwrap_or_default().to_string_lossy();
    let failed = |file: &str, sealed: bool| {
        let file = file.to_string();
        move |source| -> Box<dyn std::error::Error> {
            Box::new(ProtectCheckFailed {
                file,
                sealed,
                source,
            })
        }
    };
    if key == Some(false) {
        read_key(key_path, None).map_err(failed(&key_name, false))?;
    }
    if device == Some(false) {
        DeviceKey::load_with(device_path, None)
            .map(|_| ())
            .map_err(failed("device.key", false))?;
    }
    if device == Some(true) {
        DeviceKey::load_with(device_path, Some(pass))
            .map(|_| ())
            .map_err(failed("device.key", true))?;
    } else if key == Some(true) {
        match verifier {
            Verifier::Everything => {
                read_key(key_path, Some(pass)).map_err(failed(&key_name, true))?
            }
            Verifier::DeviceKeyOnly => {
                return Err(Box::new(RelayProtectRefused(format!(
                    "este --data-dir tem {key_name} selado e device.key em claro: o relay não abre {key_name} e não pode conferir a senha antes de selar o device.key; rode o kin (sem --serve-relay) uma vez com --protect"
                ))));
            }
        }
    }
    Ok(())
}

/// Abre só o `device.key` para o `--serve-relay` (P31 (g)): o relay não usa a mestra nem a autoridade, então
/// não as abre, não as cria e não as decifra (o `--protect` ainda lê e sela as que estão em claro, conferindo a
/// senha só contra o `device.key`: com a mestra ou a autoridade seladas e o `device.key` em claro ele recusa,
/// P31 (g1)). Com `--protect`, um `authority.key` em claro também é conferido contra o `authority.cert` (P31 (f)).
/// Mesmo despacho por modo de `load` e as mesmas recusas.
///
/// Como a senha é conferida **abrindo** um arquivo, sem a mestra ou a autoridade o `device.key` é o único
/// verificador. Com senha, se ele não existe e há `identity.key` ou `authority.key`, o relay recusa criá-lo:
/// com a senha errada deixaria o diretório com duas senhas. Num diretório novo cria só o `device.key`.
pub fn load_device_only(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<DeviceKey, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let device_path = dir.join("device.key");
    if present(&dir.join(crate::pair::PRIMARY_ID_FILE))? {
        return paired_device(dir, passphrase, protect, params).map(|(_, device)| device);
    }
    if present(&dir.join(AUTHORITY_KEY_FILE))? || present(&dir.join(AUTHORITY_CERT_FILE))? {
        let (key_path, certificate_bytes, device_path) = primary_files(dir)?;
        refuse_device_creation_without_verifier(&device_path, AUTHORITY_KEY_FILE, passphrase)?;
        protect_primary_dir(
            &key_path,
            &certificate_bytes,
            &device_path,
            passphrase,
            protect,
            Verifier::DeviceKeyOnly,
            params,
        )?;
        return load_or_create_device(&device_path, passphrase, params);
    }
    let identity_path = dir.join("identity.key");
    check_master_dir(dir, &identity_path)?;
    if present(&identity_path)? {
        refuse_device_creation_without_verifier(&device_path, "identity.key", passphrase)?;
    }
    protect_master_dir(
        &identity_path,
        &device_path,
        passphrase,
        protect,
        Verifier::DeviceKeyOnly,
        params,
    )?;
    load_or_create_device(&device_path, passphrase, params)
}

/// Um arquivo de chave (ou `primary.id`, P45) criado por esta execução, com a identidade que ele tinha
/// no momento da criação (`dev`/`ino`; o CLI é Unix, como `std::os::unix` de `write_private`): o guard
/// só apaga se o caminho ainda apontar para esse mesmo arquivo. Ainda sobra a janela entre conferir e
/// apagar, o mesmo inode em uso por outro processo não é distinguido, e `capture` roda depois da
/// gravação (uma troca concorrente nesse intervalo não é distinguida).
#[derive(Clone)]
pub(crate) struct CreatedFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl CreatedFile {
    /// Só para arquivo que esta chamada **acabou de criar** por operação exclusiva (o chamador garante;
    /// P45): capturar um arquivo preexistente faria o guard apagá-lo. `None` se o caminho não existe, não
    /// é arquivo regular ou o metadado não pode ser lido.
    pub(crate) fn capture(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(Self {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    fn still_ours(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return false;
        };
        meta.is_file() && meta.dev() == self.dev && meta.ino() == self.ino
    }
}

/// Arquivos de chave que esta execução criou em modo mestra/primário (P31 (e)); sem `Drop`, para
/// atravessar `open_keys` até `open_chat` (que arma um [`CreatedKeyGuard`]).
#[derive(Clone, Default)]
pub(crate) struct CreatedKeys {
    master: Option<CreatedFile>,
    device: Option<CreatedFile>,
}

impl CreatedKeys {
    pub(crate) fn guard(&self) -> CreatedKeyGuard {
        CreatedKeyGuard::new([self.device.clone(), self.master.clone()])
    }

    #[cfg(test)]
    pub(crate) fn device_created(&self) -> bool {
        self.device.is_some()
    }
}

/// Apaga os arquivos criados por esta execução se a abertura ou o pedido de pareamento for recusado
/// antes de `keep` (P31 (e), P45). Um arquivo que já existia, ou cujo caminho foi substituído depois da
/// criação, não é apagado. Se a remoção falhar, avisa no stderr e o erro do chamador segue sendo o dele.
pub(crate) struct CreatedKeyGuard {
    files: Vec<CreatedFile>,
}

impl CreatedKeyGuard {
    pub(crate) fn new(files: impl IntoIterator<Item = Option<CreatedFile>>) -> Self {
        Self {
            files: files.into_iter().flatten().collect(),
        }
    }

    /// Acrescenta um arquivo criado depois de o guard já estar armado (ex.: `device.key` criado depois
    /// de o `primary.id` já ter entrado em `new`, P45). `None` (já existia) não muda nada.
    pub(crate) fn add(&mut self, file: Option<CreatedFile>) {
        self.files.extend(file);
    }

    pub(crate) fn keep(&mut self) {
        self.files.clear();
    }
}

impl Drop for CreatedKeyGuard {
    fn drop(&mut self) {
        for file in &self.files {
            if !file.still_ours() {
                continue;
            }
            if let Err(e) = std::fs::remove_file(&file.path) {
                eprintln!(
                    "aviso: não foi possível apagar {} criado nesta execução: {e}",
                    file.path.display()
                );
            }
        }
    }
}

/// O relay recusou criar o `device.key`. Tipo próprio para a `main` não pôr a dica do keyring (que é de
/// senha velha) numa recusa que não tem a ver com a senha do keyring.
#[derive(Debug)]
pub struct DeviceCreationRefused(String);

impl std::fmt::Display for DeviceCreationRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeviceCreationRefused {}

/// Recusa abrir um `--data-dir` sem `identity.key` (P31 f8): o chat recusa `device.key` sem mestra, e
/// `check_master_dir` (chat e relay) recusa estado (`mls.sqlite`) sem identidade. Tipo próprio para a
/// `main` não pôr a dica do keyring (que é de senha velha) numa recusa que não é de senha. `Debug` é o
/// texto (ver `ProtectCheckFailed`).
pub struct IdentityCreationRefused(String);

impl std::fmt::Display for IdentityCreationRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for IdentityCreationRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for IdentityCreationRefused {}

/// O relay com `--protect` recusou selar o `device.key` sem poder conferir a senha (P31 g1, f5). Tipo próprio
/// para os testes (e quem decide pelo tipo) não dependerem do texto. `Debug` é o texto (ver `ProtectCheckFailed`).
pub struct RelayProtectRefused(String);

impl std::fmt::Debug for RelayProtectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for RelayProtectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RelayProtectRefused {}

/// A conferência de antes do `--protect` falhou ao abrir `file` (P31 f3). Roda antes de qualquer escrita:
/// "nada foi alterado" vale em todos os casos (num diretório misto de uma rodada anterior, um arquivo já pode
/// estar selado; por isso o texto diz "nesta execução"). Embrulha o erro de origem (acessível por `source`:
/// quem decide pelo tipo percorre a cadeia, como `assert_wrong_passphrase`). Também carrega o erro do par
/// `authority.key`/`authority.cert` (P31 (f)): aí o arquivo abriu, e o texto ignora `file` e `sealed`.
struct ProtectCheckFailed {
    file: String,
    /// `true`: o arquivo está selado e não abriu com a senha digitada; `false`: está em claro e não abre.
    sealed: bool,
    source: kin_identity::Error,
}

impl std::fmt::Display for ProtectCheckFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            file,
            sealed,
            source,
        } = self;
        // Os erros do par `authority.key`/`authority.cert` (P31 (f)): o arquivo abriu, o par é que não serve.
        if matches!(source, kin_identity::Error::AuthorityIsMaster) {
            write!(
                f,
                "authority.key é a própria mestra, e a mestra não pode ficar no primário: nada foi alterado nesta execução; guarde os dois arquivos fora daqui (não apague: o authority.key é a mestra)"
            )
        } else if matches!(
            source,
            kin_identity::Error::AuthorityKeyMismatch
                | kin_identity::Error::InvalidAuthorityCertificate
        ) {
            write!(
                f,
                "authority.key e authority.cert não formam um par válido ({source}): nada foi alterado nesta execução; restaure os dois arquivos da mesma cópia"
            )
        } else if !*sealed {
            write!(
                f,
                "{file} em claro não abre ({source}): nada foi alterado nesta execução; corrija ou restaure o arquivo"
            )
        } else if matches!(source, kin_identity::Error::WrongPassphraseOrCorrupt) {
            write!(
                f,
                "senha errada ou {file} corrompido: nada foi alterado nesta execução"
            )
        } else {
            write!(
                f,
                "{file} não abriu ({source}): nada foi alterado nesta execução"
            )
        }
    }
}

/// O `main` devolve o erro e o `Termination` o imprime com `Debug`: sem isto o usuário veria um dump da
/// struct. O `Debug` é o texto (mesma forma de `Error: WrongPassphraseOrCorrupt` que o lab procura).
impl std::fmt::Debug for ProtectCheckFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for ProtectCheckFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// O 2º selo falhou depois de o `device.key` já estar selado (P31 f3). `Debug` é o texto (ver `ProtectCheckFailed`).
struct SecondSealFailed(String);

impl std::fmt::Debug for SecondSealFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for SecondSealFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecondSealFailed {}

/// Roda o 2º selo (mestra ou autoridade, `second`). Se ele falha e o `device.key` existe, o 1º passo o deixou
/// selado (ou já estava, com a senha conferida): o estado é "`device.key` selado, `second` em claro", que
/// repetir o `--protect` termina, e o erro diz isso. Sem `device.key` não houve 1º selo e o erro segue cru.
fn seal_second(
    device_path: &Path,
    second: &str,
    seal: impl FnOnce() -> Result<(), kin_identity::Error>,
) -> Result<(), Box<dyn std::error::Error>> {
    let device_is_sealed = device_path.exists();
    seal().map_err(|source| -> Box<dyn std::error::Error> {
        if device_is_sealed {
            Box::new(SecondSealFailed(format!(
                "device.key já foi selado com a senha digitada, mas {second} não ({source}); rode --protect de novo depois de corrigir a causa"
            )))
        } else {
            source.into()
        }
    })
}

/// O relay não confere a senha contra `key_file`; sem o `device.key` não há quem a confira. Sem senha (chaves
/// em claro) não há o que conferir, e criar o `device.key` em claro ao lado é inofensivo.
fn refuse_device_creation_without_verifier(
    device_path: &Path,
    key_file: &str,
    passphrase: Option<&[u8]>,
) -> Result<(), Box<dyn std::error::Error>> {
    if passphrase.is_none() || present(device_path)? {
        return Ok(());
    }
    Err(Box::new(DeviceCreationRefused(format!(
        "este --data-dir tem {key_file} mas não tem device.key: o relay não abre {key_file} e não pode conferir a senha sem o device.key; abra o kin (sem --serve-relay) uma vez com a senha certa para criá-lo"
    ))))
}

/// Chave dos bancos, selada com a mesma senha das outras chaves (P13 fatia 3, ADR 0045).
pub const DB_KEY_FILE: &str = "db.key";

/// Os bancos SQLite do `--data-dir`: o MLS (também o pendente do pareamento) e o `outbox` do `Chat`.
pub const DB_FILES: [&str; 2] = ["mls.sqlite", "mls.outbox.db"];

/// Decide, cria e desbloqueia a chave dos bancos, e com `protect` migra os bancos em claro (ADR 0045).
///
/// O marcador de "sem chave" é o **estado das outras chaves**, não o `db.key`: `passphrase` `Some` (chaves
/// seladas) exige bancos cifrados, e um `db.key` ausente com banco cifrado é erro, nunca `None`. Chamar
/// **depois** de `load`, que já validou a senha e as chaves.
pub fn open_db_key(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<Option<kin_identity::DbKey>, Box<dyn std::error::Error>> {
    use kin_crypto::DbKind;

    let key_path = dir.join(DB_KEY_FILE);
    let mut plain = Vec::new();
    let mut encrypted = false;
    for name in DB_FILES {
        match kin_crypto::db_kind(&dir.join(name))? {
            DbKind::Plain => plain.push(name),
            DbKind::Encrypted => encrypted = true,
            DbKind::Absent => {}
        }
    }
    let has_key = present(&key_path)?;

    let Some(pass) = passphrase else {
        // Chaves em claro (legado ou `--no-passphrase`): os bancos também ficam em claro.
        if protect {
            return Err("--protect exige uma senha".into());
        }
        if has_key {
            return Err(format!(
                "há {DB_KEY_FILE} neste --data-dir, mas as chaves estão em claro: informe a senha (sem --no-passphrase)"
            )
            .into());
        }
        if encrypted {
            return Err("os bancos estão cifrados: informe a senha (sem --no-passphrase)".into());
        }
        return Ok(None);
    };

    // Chaves seladas exigem bancos cifrados: nunca "sem chave" por o `db.key` ter sumido.
    if !plain.is_empty() && !protect {
        return Err(format!(
            "as chaves estão cifradas mas há banco em claro ({}): rode uma vez com --protect para cifrá-lo",
            plain.join(", ")
        )
        .into());
    }
    let key = if has_key {
        kin_identity::DbKey::load_with(&key_path, pass)?
    } else if encrypted {
        return Err(format!(
            "há banco cifrado mas o {DB_KEY_FILE} não está neste --data-dir: restaure-o do backup (sem ele os bancos não abrem)"
        )
        .into());
    } else {
        // Gravado **antes** de qualquer migração: uma queda no meio nunca deixa banco cifrado sem chave.
        let key = kin_identity::DbKey::generate();
        key.save_sealed(&key_path, pass, params)?;
        key
    };
    for name in plain {
        kin_crypto::migrate_to_encrypted(&dir.join(name), &key)?;
    }
    Ok(Some(key))
}

/// Teto do `authority.cert` (o real tem ~160 bytes).
const AUTHORITY_CERT_LIMIT: u64 = 4096;

/// Lê o `authority.cert`: só arquivo regular (recusa `/dev/zero`, FIFO, dispositivo) e no máximo
/// `AUTHORITY_CERT_LIMIT` bytes **na leitura**, não só no `stat` (auditoria da 2b, achado 2: o arquivo
/// pode ser trocado entre os dois).
fn read_authority_cert(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::io::Read as _;
    if !std::fs::metadata(path)?.is_file() {
        return Err(format!("{AUTHORITY_CERT_FILE} não é um arquivo regular").into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(AUTHORITY_CERT_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > AUTHORITY_CERT_LIMIT {
        return Err(format!("{AUTHORITY_CERT_FILE} grande demais").into());
    }
    Ok(bytes)
}

/// Carrega o **primário** (P30 2b, ADR 0015): `authority.key` + `authority.cert`, sem a mestra.
/// Tudo o que este passo recusa é conferido **antes** de criar o `device.key`. O `Chat::open` ainda
/// pode recusar depois (estado MLS de outra identidade, `ensure_current_issuer`); nesse caso o
/// `device.key` criado nesta execução é apagado por [`CreatedDeviceKey`], como no modo mestra (P31 (e)).
fn load_primary(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<(LocalIdentity, DeviceKey, CreatedKeys), Box<dyn std::error::Error>> {
    let (key_path, certificate_bytes, device_path) = primary_files(dir)?;
    protect_primary_dir(
        &key_path,
        &certificate_bytes,
        &device_path,
        passphrase,
        protect,
        Verifier::Everything,
        params,
    )?;
    let key = AuthorityKey::load_with(&key_path, passphrase)?;
    let certificate = AuthorityCertificate::from_bytes(&certificate_bytes)?;
    let primary = AuthorityIdentity::new(key, certificate)?;
    let (device, device_created) = load_or_create_device_created(&device_path, passphrase, params)?;
    Ok((
        LocalIdentity::Primary(Box::new(primary)),
        device,
        CreatedKeys {
            master: None,
            device: device_created,
        },
    ))
}

/// As recusas do diretório de primário, sem efeito colateral: devolve o caminho do `authority.key`, os
/// bytes do `authority.cert` e o caminho do `device.key`.
fn primary_files(dir: &Path) -> Result<(PathBuf, Vec<u8>, PathBuf), Box<dyn std::error::Error>> {
    let key_path = dir.join(AUTHORITY_KEY_FILE);
    let cert_path = dir.join(AUTHORITY_CERT_FILE);
    let device_path = dir.join("device.key");
    if present(&dir.join("identity.key"))? {
        return Err(
            "este --data-dir tem a mestra (identity.key) e a autoridade (authority.key): a mestra não pode ficar no primário; leve o identity.key para fora (mídia offline)"
                .into(),
        );
    }
    if !present(&key_path)? || !present(&cert_path)? {
        return Err(format!(
            "primário incompleto: são precisos {AUTHORITY_KEY_FILE} e {AUTHORITY_CERT_FILE} juntos"
        )
        .into());
    }
    let certificate_bytes = read_authority_cert(&cert_path)?;
    Ok((key_path, certificate_bytes, device_path))
}

/// `--protect` no primário: cifra no lugar o `authority.key` e o `device.key` que ainda estão em claro.
fn protect_primary_dir(
    key_path: &Path,
    certificate_bytes: &[u8],
    device_path: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    verifier: Verifier,
    params: KdfParams,
) -> Result<(), Box<dyn std::error::Error>> {
    if protect {
        let pass = passphrase.ok_or("--protect exige uma senha")?;
        check_passphrase_before_sealing(key_path, device_path, pass, verifier, |path, p| {
            // A chave primeiro: com a senha errada o erro é o da senha, não o do certificado.
            let key = AuthorityKey::load_with(path, p)?;
            let certificate = AuthorityCertificate::from_bytes(certificate_bytes)?;
            AuthorityIdentity::new(key, certificate).map(|_| ())
        })?;
        // O `device.key` primeiro, pelo mesmo motivo de `protect_master_dir`.
        if device_path.exists() && !kin_identity::key_file_is_sealed(device_path)? {
            DeviceKey::protect(device_path, pass, params)?;
        }
        if !kin_identity::key_file_is_sealed(key_path)? {
            seal_second(device_path, AUTHORITY_KEY_FILE, || {
                AuthorityKey::protect(key_path, pass, params)
            })?;
        }
    }
    Ok(())
}

/// Carrega um device **pareado** (P30 2d-ii-b, ADR 0021): `primary.id` + `device.key` já existente,
/// sem mestra nem autoridade. Nunca cria chave.
fn load_paired(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<(LocalIdentity, DeviceKey), Box<dyn std::error::Error>> {
    let (expected, device) = paired_device(dir, passphrase, protect, params)?;
    Ok((LocalIdentity::Paired(expected), device))
}

/// O que um device pareado abre: a identidade de `primary.id` e o `device.key`. O relay usa só o segundo.
fn paired_device(
    dir: &Path,
    passphrase: Option<&[u8]>,
    protect: bool,
    params: KdfParams,
) -> Result<(kin_identity::IdentityId, DeviceKey), Box<dyn std::error::Error>> {
    for name in PAIRED_FORBIDDEN_KEYS {
        if present(&dir.join(name))? {
            return Err(paired_with_forbidden_key(name).into());
        }
    }
    // A identidade esperada vem do arquivo (fora do banco); `Chat::open_paired` a confere contra o
    // certificado a cada abertura (ADR 0017).
    let expected = crate::pair::read_primary_id(dir)?.ok_or(PRIMARY_ID_MISSING)?;
    // Nunca cria chave: sem `device.key` o pareamento está incompleto (ou o arquivo foi perdido).
    let device_path = dir.join("device.key");
    if !present(&device_path)? {
        return Err(PAIRED_WITHOUT_DEVICE_KEY.into());
    }
    if protect {
        let pass = passphrase.ok_or("--protect exige uma senha")?;
        if !kin_identity::key_file_is_sealed(&device_path)? {
            DeviceKey::protect(&device_path, pass, params)?;
        }
    }
    let device = DeviceKey::load_with(&device_path, passphrase)?;
    Ok((expected, device))
}

/// Abre só a identidade do **primário** (`authority.key` + `authority.cert`), sem criar `device.key`
/// (P30 2d-ii-a2): o `kin pair answer` só precisa certificar, não de um device.
pub fn load_primary_identity(
    dir: &Path,
    passphrase: Option<&[u8]>,
) -> Result<AuthorityIdentity, Box<dyn std::error::Error>> {
    let key_path = dir.join(AUTHORITY_KEY_FILE);
    let cert_path = dir.join(AUTHORITY_CERT_FILE);
    if !present(&key_path)? || !present(&cert_path)? {
        return Err(format!(
            "não é um diretório de primário: são precisos {AUTHORITY_KEY_FILE} e {AUTHORITY_CERT_FILE}"
        )
        .into());
    }
    let certificate_bytes = read_authority_cert(&cert_path)?;
    let key = AuthorityKey::load_with(&key_path, passphrase)?;
    let certificate = AuthorityCertificate::from_bytes(&certificate_bytes)?;
    Ok(AuthorityIdentity::new(key, certificate)?)
}

/// Abre o `identity.key` ou, se não existe, gera e grava um (cifrado com a senha, ou em claro sem ela).
fn load_or_create_master_created(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
) -> Result<(StandaloneIdentity, Option<CreatedFile>), Box<dyn std::error::Error>> {
    load_or_create_master_created_with(path, passphrase, params, || {})
}

/// `between` roda entre a checagem de existência e a gravação (costura de teste, como no `device.key`).
#[cfg(test)]
fn load_or_create_master_with(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
    between: impl FnOnce(),
) -> Result<StandaloneIdentity, Box<dyn std::error::Error>> {
    load_or_create_master_created_with(path, passphrase, params, between)
        .map(|(identity, _)| identity)
}

fn load_or_create_master_created_with(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
    between: impl FnOnce(),
) -> Result<(StandaloneIdentity, Option<CreatedFile>), Box<dyn std::error::Error>> {
    if path.exists() {
        return load_master_waiting_for_a_writer(path, passphrase).map(|identity| (identity, None));
    }
    between();
    let identity = StandaloneIdentity::generate();
    // Criação exclusiva (P31 (h1)): com senha por `hard_link`, sem senha por `create_new`; o `save` antigo
    // truncava o arquivo de quem chegou antes. Quem perdeu a corrida descarta a mestra gerada e carrega a
    // do vencedor.
    let created: Result<(), kin_identity::Error> = match passphrase {
        Some(pass) => identity.save_sealed_new(path, pass, params),
        None => crate::write_private(path, &identity.to_bytes()?).map_err(Into::into),
    };
    match created {
        Ok(()) => Ok((identity, CreatedFile::capture(path))),
        Err(kin_identity::Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            load_master_waiting_for_a_writer(path, passphrase).map(|identity| (identity, None))
        }
        Err(e) => Err(creation_failure(path, e, passphrase)),
    }
}

/// Erro de criar um arquivo de chave que não é "já existe": o texto próprio do hard link quando se aplica.
fn creation_failure(
    path: &Path,
    e: kin_identity::Error,
    passphrase: Option<&[u8]>,
) -> Box<dyn std::error::Error> {
    match e {
        kin_identity::Error::Io(e) => match sealed_creation_failure(path, &e, passphrase) {
            Some(message) => message.into(),
            None => e.into(),
        },
        e => e.into(),
    }
}

/// Abre o `device.key` ou, se não existe, gera e grava um (cifrado com a senha, ou em claro sem ela).
pub(crate) fn load_or_create_device(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
) -> Result<DeviceKey, Box<dyn std::error::Error>> {
    load_or_create_device_created(path, passphrase, params).map(|(device, _)| device)
}

/// Como `load_or_create_device`, mas devolve a identidade do arquivo quando esta chamada o gravou
/// (P31 (e)); quem perdeu uma corrida para outro processo carrega a chave dele sem token.
pub(crate) fn load_or_create_device_created(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
) -> Result<(DeviceKey, Option<CreatedFile>), Box<dyn std::error::Error>> {
    load_or_create_device_created_with(path, passphrase, params, || {})
}

/// `between` roda entre a checagem de existência e a gravação: nos testes, é onde outro processo "chega
/// primeiro" (P31 (h)); em produção é vazio.
#[cfg(test)]
fn load_or_create_device_with(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
    between: impl FnOnce(),
) -> Result<DeviceKey, Box<dyn std::error::Error>> {
    load_or_create_device_created_with(path, passphrase, params, between).map(|(device, _)| device)
}

fn load_or_create_device_created_with(
    path: &Path,
    passphrase: Option<&[u8]>,
    params: KdfParams,
    between: impl FnOnce(),
) -> Result<(DeviceKey, Option<CreatedFile>), Box<dyn std::error::Error>> {
    if path.exists() {
        return load_device_waiting_for_a_writer(path, passphrase).map(|device| (device, None));
    }
    between();
    let device = DeviceKey::generate();
    // Criação exclusiva: se outro processo gravou entre a checagem e aqui, ninguém é sobrescrito; quem
    // perdeu a corrida descarta a chave gerada e carrega a do vencedor (com a senha que tem).
    let created: Result<(), kin_identity::Error> = match passphrase {
        Some(pass) => device.save_sealed_new(path, pass, params),
        None => crate::write_private(path, &device.to_bytes()?).map_err(Into::into),
    };
    match created {
        Ok(()) => Ok((device, CreatedFile::capture(path))),
        Err(kin_identity::Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            load_device_waiting_for_a_writer(path, passphrase).map(|device| (device, None))
        }
        Err(e) => Err(creation_failure(path, e, passphrase)),
    }
}

/// Texto para a falha de criar um arquivo de chave (`device.key`, `identity.key`) **com senha**, que usa `hard_link` (para nunca sobrescrever
/// o de outro processo). Só diz o que o código sabe: a causa é `PermissionDenied` ou `Unsupported`, e o
/// `hard_link` é uma das operações que podem tê-la produzido (a outra é abrir o temporário). Sem senha, ou
/// com outra causa, não há texto próprio (`None`).
fn sealed_creation_failure(
    path: &Path,
    e: &std::io::Error,
    passphrase: Option<&[u8]>,
) -> Option<String> {
    passphrase?;
    let advice = match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            "confira a permissão de escrita no diretório; se ela está certa, o volume pode não aceitar \
             hard link (FAT/exFAT, alguns FUSE/SMB), e aí use um --data-dir em outro volume"
        }
        std::io::ErrorKind::Unsupported => {
            "o volume não parece aceitar hard link (FAT/exFAT, alguns FUSE/SMB): use um --data-dir em \
             outro volume"
        }
        _ => return None,
    };
    let name = path.file_name().unwrap_or(path.as_os_str());
    Some(format!(
        "não foi possível criar {}: {e}. Com senha, o {} é criado por hard link, para nunca \
         sobrescrever o de outro processo: {advice}",
        path.display(),
        name.to_string_lossy()
    ))
}

/// Tentativas e pausa das esperas por um escritor (`device.key` e `identity.key`): no máximo ~200 ms.
const KEY_LOAD_ATTEMPTS: u32 = 20;
const KEY_LOAD_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

/// O arquivo vazio ou truncado do `device.key` dá `InvalidDeviceKey` (`DeviceKey::from_bytes`).
fn device_key_is_incomplete(e: &kin_identity::Error) -> bool {
    matches!(e, kin_identity::Error::InvalidDeviceKey)
}

/// O arquivo vazio ou truncado do `identity.key` dá `Decoding` (`StandaloneIdentity::from_bytes`).
fn master_key_is_incomplete(e: &kin_identity::Error) -> bool {
    matches!(e, kin_identity::Error::Decoding(_))
}

/// Erro de abrir uma chave que existia (ou parecia existir) na checagem: `NotFound` ganha o caminho e as
/// causas possíveis (symlink pendurado, arquivo apagado durante a partida); o resto segue como veio.
fn waited_load_failure(path: &Path, e: kin_identity::Error) -> Box<dyn std::error::Error> {
    match e {
        kin_identity::Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound => format!(
            "não foi possível abrir {}: {e}. O arquivo foi apagado durante a partida, ou o caminho é \
             um symlink pendurado",
            path.display()
        )
        .into(),
        e => e.into(),
    }
}

/// Carrega o `device.key`, esperando um pouco se ele ainda está incompleto. O ramo sem senha publica o
/// arquivo vazio (`create_new`) e grava depois (`write_private`): quem chega nesse intervalo lê um arquivo
/// vazio ou truncado (`InvalidDeviceKey`). Só esse erro é repetido; qualquer outro (senha errada, arquivo
/// em claro onde se esperava cifrado) sai na hora. Um arquivo realmente corrompido falha depois da espera
/// (~200 ms).
fn load_device_waiting_for_a_writer(
    path: &Path,
    passphrase: Option<&[u8]>,
) -> Result<DeviceKey, Box<dyn std::error::Error>> {
    retry_while_incomplete(
        || DeviceKey::load_with(path, passphrase),
        device_key_is_incomplete,
        KEY_LOAD_ATTEMPTS,
        KEY_LOAD_PAUSE,
    )
    .map_err(|e| waited_load_failure(path, e))
}

/// Como [`load_device_waiting_for_a_writer`], para o `identity.key`: só `Decoding` é repetido. Um arquivo
/// realmente corrompido, ou um `Decoding` de dentro do selado, também espera ~200 ms antes de falhar.
fn load_master_waiting_for_a_writer(
    path: &Path,
    passphrase: Option<&[u8]>,
) -> Result<StandaloneIdentity, Box<dyn std::error::Error>> {
    retry_while_incomplete(
        || StandaloneIdentity::load_with(path, passphrase),
        master_key_is_incomplete,
        KEY_LOAD_ATTEMPTS,
        KEY_LOAD_PAUSE,
    )
    .map_err(|e| waited_load_failure(path, e))
}

/// Chama `load` até `attempts` vezes, com `pause` entre elas, **só** enquanto `is_incomplete` diz que o erro
/// é de um arquivo ainda sendo gravado.
fn retry_while_incomplete<T>(
    mut load: impl FnMut() -> Result<T, kin_identity::Error>,
    is_incomplete: impl Fn(&kin_identity::Error) -> bool,
    attempts: u32,
    pause: std::time::Duration,
) -> Result<T, kin_identity::Error> {
    let mut attempt = 1;
    loop {
        match load() {
            Err(e) if is_incomplete(&e) && attempt < attempts => {
                attempt += 1;
                std::thread::sleep(pause);
            }
            other => return other,
        }
    }
}

/// Confere, sem gravar nada, que `pass` abre **todos** os arquivos de chave cifrados de `dir` (P13, ADR
/// 0047): o `kin keyring save` só guarda uma senha que o kin consegue usar na partida. Uma senha que abre a
/// identidade mas não o `db.key` não serve. Recusa chave em claro (o keyring só guarda senha de chave
/// cifrada) e diretório sem arquivo de chave.
pub fn check_passphrase(dir: &Path, pass: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut found = false;
    for name in SEALED_KEY_FILES {
        let path = dir.join(name);
        if !present(&path)? {
            continue;
        }
        if !kin_identity::key_file_is_sealed(&path)? {
            return Err(format!(
                "{name} está em claro: o keyring só guarda a senha de chaves cifradas; rode uma vez com --protect antes"
            )
            .into());
        }
        // Com a mesma senha dos dois lados, `rekey_state` só diz se o arquivo abre com ela.
        kin_identity::rekey_state(&path, pass, pass).map_err(|e| format!("{name}: {e}"))?;
        found = true;
    }
    if !found {
        return Err("não há arquivo de chave neste --data-dir".into());
    }
    Ok(())
}

/// Os arquivos de chave que a senha sela, na ordem da troca (`db.key` por último).
const SEALED_KEY_FILES: [&str; 4] = [
    "identity.key",
    AUTHORITY_KEY_FILE,
    "device.key",
    DB_KEY_FILE,
];

/// Troca a senha de todos os arquivos de chave de `dir` (P13, `kin passwd`) e devolve os que foram
/// regravados. Os bancos não são tocados: o SQLCipher usa o `db.key`, e só ele é re-selado.
///
/// **Retomável**: um arquivo que já abre com a senha nova é pulado, então repetir o comando depois de
/// uma queda termina o serviço. Antes de gravar qualquer arquivo, confere **todos**: se algum não abre
/// nem com a velha nem com a nova, aborta sem gravar nada. Recusa senha nova vazia ou igual à velha,
/// diretório sem arquivo de chave e arquivo em claro (isso é o `--protect`).
pub fn change_passphrase(
    dir: &Path,
    old: &[u8],
    new: &[u8],
    params: KdfParams,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if new.is_empty() {
        return Err("a senha nova não pode ser vazia".into());
    }
    if new == old {
        return Err("a senha nova é igual à atual".into());
    }
    let _lock = match lock_dir(dir) {
        Ok(lock) => lock,
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Err("não há arquivo de chave neste --data-dir".into());
        }
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for name in SEALED_KEY_FILES {
        let path = dir.join(name);
        if present(&path)? {
            // A troca substitui o arquivo por `rename`: num link, o link some e o alvo segue na senha antiga.
            if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
                return Err(format!(
                    "{name} é um link simbólico: a troca o substituiria por um arquivo e deixaria o alvo na senha antiga; troque a senha no diretório do arquivo de destino"
                )
                .into());
            }
            if !kin_identity::key_file_is_sealed(&path)? {
                return Err(format!(
                    "{name} está em claro: rode uma vez com --protect para cifrá-lo antes de trocar a senha"
                )
                .into());
            }
            files.push((name, path));
        }
    }
    if files.is_empty() {
        return Err("não há arquivo de chave neste --data-dir".into());
    }
    // Banco cifrado sem `db.key`: o kin recusaria subir depois da troca, e "senha trocada" seria falso alívio.
    if !files.iter().any(|(name, _)| *name == DB_KEY_FILE) {
        for name in DB_FILES {
            if kin_crypto::db_kind(&dir.join(name))? == kin_crypto::DbKind::Encrypted {
                return Err(format!(
                    "há banco cifrado ({name}) mas o {DB_KEY_FILE} não está neste --data-dir: restaure-o do backup antes de trocar a senha"
                )
                .into());
            }
        }
    }
    // Confere todos antes de gravar o primeiro.
    let mut pending = Vec::new();
    for (name, path) in &files {
        let state = kin_identity::rekey_state(path, old, new).map_err(|e| {
            format!(
                "{name}: {e} (esta execução não alterou nada; se uma troca anterior foi interrompida, repita com a MESMA senha nova daquela tentativa)"
            )
        })?;
        if state == kin_identity::RekeyState::Old {
            pending.push((*name, path));
        }
    }
    let mut changed = Vec::new();
    for (name, path) in pending {
        kin_identity::rekey_file(path, old, new, params)
            .map_err(|e| format!("{name}: {e} (repita o comando para terminar a troca)"))?;
        changed.push(name.to_string());
    }
    run_test_hook();
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_identity::{Error, IdentityProvider, is_sealed};

    const PASS: &[u8] = b"senha de teste";
    /// Texto T1 do diretório ocupado (P31 (f)), copiado para o teste prender mudança acidental.
    const BUSY_TEXT: &str =
        "outro comando do kin está usando este --data-dir; espere ele terminar e tente de novo";

    // ---- aviso de migração do modo Master (P30 fatia 6) ----

    fn master_identity() -> StandaloneIdentity {
        StandaloneIdentity::generate()
    }

    fn primary_identity(master: &StandaloneIdentity) -> kin_identity::AuthorityIdentity {
        let key = kin_identity::AuthorityKey::generate();
        let chain = master.certify_authority(&key.public_key(), 1).unwrap();
        kin_identity::AuthorityIdentity::new(key, chain).unwrap()
    }

    #[test]
    fn the_master_mode_notice_gives_the_migration_roadmap() {
        let notice = notice_for(&LocalIdentity::Master(Box::new(master_identity())))
            .expect("o modo Master tem de avisar");

        for needle in [
            "kin cold init",
            "kin pair request",
            "/untrust",
            "/accept",
            "identidade NOVA",
            "identity.key",
        ] {
            assert!(
                notice.contains(needle),
                "o aviso não cita {needle}: {notice}"
            );
        }
        // o aviso nunca carrega segredo nem o prefixo do link antigo
        assert!(!notice.contains("kin://pair/"), "{notice}");
    }

    #[test]
    fn the_primary_and_the_paired_device_get_no_migration_notice() {
        let master = master_identity();
        let primary = LocalIdentity::Primary(Box::new(primary_identity(&master)));
        let paired = LocalIdentity::Paired(master.id());

        assert_eq!(notice_for(&primary), None);
        assert_eq!(notice_for(&paired), None);
    }

    fn opts(file: Option<&str>, no_passphrase: bool, protect: bool) -> KeyOptions {
        KeyOptions {
            passphrase_file: file.map(PathBuf::from),
            no_passphrase,
            protect,
            keyring: false,
        }
    }

    fn keyring_opts() -> KeyOptions {
        KeyOptions {
            keyring: true,
            ..KeyOptions::default()
        }
    }

    fn file_source() -> Source {
        Source::File(PathBuf::from("/s"))
    }

    // ---- decide ----

    #[test]
    fn new_dir_with_a_passphrase_file_creates_sealed_keys() {
        let a = decide(&opts(Some("/s"), false, false), FilesState::New, false).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: file_source(),
                protect: false
            }
        );
    }

    #[test]
    fn new_dir_on_a_terminal_prompts_twice() {
        let a = decide(&opts(None, false, false), FilesState::New, true).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: Source::Prompt { confirm: true },
                protect: false
            }
        );
    }

    // ---- --keyring (P13, ADR 0047) ----

    /// Com chaves já cifradas, `--keyring` é a fonte da senha e não precisa de terminal.
    #[test]
    fn keyring_on_sealed_keys_reads_the_passphrase_from_the_keyring() {
        for tty in [false, true] {
            let a = decide(&keyring_opts(), FilesState::Sealed, tty).unwrap();
            assert_eq!(
                a,
                Access::Sealed {
                    source: Source::Keyring,
                    protect: false
                },
                "tty={tty}"
            );
        }
    }

    #[test]
    fn keyring_does_not_mix_with_another_source_or_with_protect() {
        for opts in [
            KeyOptions {
                passphrase_file: Some(PathBuf::from("/s")),
                ..keyring_opts()
            },
            KeyOptions {
                no_passphrase: true,
                ..keyring_opts()
            },
            KeyOptions {
                protect: true,
                ..keyring_opts()
            },
        ] {
            assert!(
                decide(&opts, FilesState::Sealed, true).is_err(),
                "{opts:?} devia ser recusado"
            );
        }
    }

    /// Sem chave cifrada não há senha a ler: diretório novo e chaves em claro recusam, e dizem o caminho.
    #[test]
    fn keyring_without_sealed_keys_is_refused_and_says_what_to_do() {
        for state in [FilesState::New, FilesState::Plain, FilesState::Mixed] {
            let err = decide(&keyring_opts(), state, true).unwrap_err();
            assert!(err.contains("--keyring"), "{state:?}: {err}");
        }
        let plain = decide(&keyring_opts(), FilesState::Plain, true).unwrap_err();
        assert!(plain.contains("--protect"), "{plain}");
        let new = decide(&keyring_opts(), FilesState::New, true).unwrap_err();
        assert!(new.contains("kin keyring save"), "{new}");
    }

    // ---- check_passphrase: o `kin keyring save` só grava uma senha que abre tudo ----

    #[test]
    fn check_passphrase_accepts_the_right_one_and_refuses_a_wrong_one() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let before = key_bytes(dir.path());
        check_passphrase(dir.path(), PASS).unwrap();
        assert!(check_passphrase(dir.path(), b"errada").is_err());
        assert_eq!(key_bytes(dir.path()), before, "conferir não grava");
    }

    /// Uma senha que abre a identidade mas não o `db.key` não serve: o kin falharia na partida.
    #[test]
    fn check_passphrase_needs_every_sealed_file_to_open() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        check_passphrase(dir.path(), PASS).unwrap();
        let db_path = dir.path().join(DB_KEY_FILE);
        std::fs::remove_file(&db_path).unwrap();
        kin_identity::DbKey::generate()
            .save_sealed(&db_path, b"outra senha", KdfParams::MIN)
            .unwrap();
        assert!(check_passphrase(dir.path(), PASS).is_err());
    }

    #[test]
    fn check_passphrase_refuses_plain_keys_and_empty_directories() {
        let plain = tempfile::tempdir().unwrap();
        make_plain(plain.path());
        let err = check_passphrase(plain.path(), PASS)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--protect"), "{err}");
        let empty = tempfile::tempdir().unwrap();
        assert!(check_passphrase(empty.path(), PASS).is_err());
    }

    /// O primário sela `authority.key` em vez de `identity.key`: a conferência o cobre.
    #[test]
    fn check_passphrase_covers_a_primary_directory() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        primary_load(&primary).unwrap();
        assert!(primary.join(AUTHORITY_KEY_FILE).exists());
        check_passphrase(&primary, PASS).unwrap();
        assert!(check_passphrase(&primary, b"errada").is_err());
    }

    /// Uma troca de senha interrompida deixa arquivos em senhas diferentes: nenhuma das duas serve para o
    /// keyring até a troca terminar (o kin não abriria o diretório com nenhuma).
    #[test]
    fn check_passphrase_refuses_a_change_left_half_done() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        kin_identity::rekey_file(
            &dir.path().join("device.key"),
            PASS,
            NEW_PASS,
            KdfParams::MIN,
        )
        .unwrap();
        assert!(check_passphrase(dir.path(), PASS).is_err());
        assert!(check_passphrase(dir.path(), NEW_PASS).is_err());
    }

    #[test]
    fn new_dir_without_source_and_without_terminal_is_refused() {
        assert!(decide(&opts(None, false, false), FilesState::New, false).is_err());
    }

    #[test]
    fn no_passphrase_on_a_new_dir_is_explicit_plain() {
        let a = decide(&opts(None, true, false), FilesState::New, false).unwrap();
        assert_eq!(a, Access::Plain(PlainReason::Explicit));
    }

    #[test]
    fn sealed_dir_prompts_once_on_a_terminal() {
        let a = decide(&opts(None, false, false), FilesState::Sealed, true).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: Source::Prompt { confirm: false },
                protect: false
            }
        );
    }

    #[test]
    fn sealed_dir_without_source_and_without_terminal_is_refused() {
        assert!(decide(&opts(None, false, false), FilesState::Sealed, false).is_err());
    }

    #[test]
    fn no_passphrase_cannot_open_sealed_or_mixed_dirs() {
        for state in [FilesState::Sealed, FilesState::Mixed] {
            assert!(decide(&opts(None, true, false), state, true).is_err());
        }
    }

    #[test]
    fn legacy_plain_dir_without_a_passphrase_opens_with_a_warning() {
        for tty in [true, false] {
            let a = decide(&opts(None, false, false), FilesState::Plain, tty).unwrap();
            assert_eq!(a, Access::Plain(PlainReason::Legacy));
        }
    }

    #[test]
    fn plain_dir_with_a_passphrase_requires_protect() {
        assert!(decide(&opts(Some("/s"), false, false), FilesState::Plain, false).is_err());
        let a = decide(&opts(Some("/s"), false, true), FilesState::Plain, false).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: file_source(),
                protect: true
            }
        );
    }

    #[test]
    fn protect_on_a_terminal_prompts_twice() {
        let a = decide(&opts(None, false, true), FilesState::Plain, true).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: Source::Prompt { confirm: true },
                protect: true
            }
        );
    }

    #[test]
    fn protect_without_source_and_without_terminal_is_refused() {
        assert!(decide(&opts(None, false, true), FilesState::Plain, false).is_err());
    }

    #[test]
    fn mixed_dir_needs_protect() {
        assert!(decide(&opts(Some("/s"), false, false), FilesState::Mixed, false).is_err());
        assert!(decide(&opts(None, false, false), FilesState::Mixed, true).is_err());
        let a = decide(&opts(Some("/s"), false, true), FilesState::Mixed, false).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: file_source(),
                protect: true
            }
        );
    }

    #[test]
    fn protect_on_a_new_dir_is_refused() {
        assert!(decide(&opts(Some("/s"), false, true), FilesState::New, false).is_err());
    }

    /// P13 fatia 3: chaves já seladas (ADR 0012) com bancos ainda em claro precisam do `--protect` para
    /// migrar os bancos; a decisão sobre os bancos é do `open_db_key`, aqui só não pode recusar.
    #[test]
    fn protect_on_sealed_keys_is_accepted_to_migrate_the_databases() {
        let a = decide(&opts(Some("/s"), false, true), FilesState::Sealed, false).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: file_source(),
                protect: true
            }
        );
    }

    #[test]
    fn protect_on_sealed_keys_prompts_once_because_the_passphrase_already_exists() {
        let a = decide(&opts(None, false, true), FilesState::Sealed, true).unwrap();
        assert_eq!(
            a,
            Access::Sealed {
                source: Source::Prompt { confirm: false },
                protect: true
            }
        );
    }

    #[test]
    fn conflicting_flags_are_refused() {
        assert!(decide(&opts(Some("/s"), true, false), FilesState::New, false).is_err());
        assert!(decide(&opts(None, true, true), FilesState::Plain, false).is_err());
    }

    // ---- open_db_key (P13 fatia 3, ADR 0045) ----

    const DB_SECRET: &str = "segredo-do-banco-p13";

    fn plain_db(path: &Path) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE t (v TEXT NOT NULL);
             INSERT INTO t (v) VALUES ('{DB_SECRET}');
             PRAGMA user_version = 3;"
        ))
        .unwrap();
    }

    fn both_plain(dir: &Path) {
        for name in DB_FILES {
            plain_db(&dir.join(name));
        }
    }

    fn kind(dir: &Path, name: &str) -> kin_crypto::DbKind {
        kin_crypto::db_kind(&dir.join(name)).unwrap()
    }

    fn call(
        dir: &Path,
        pass: Option<&[u8]>,
        protect: bool,
    ) -> Result<Option<kin_identity::DbKey>, Box<dyn std::error::Error>> {
        open_db_key(dir, pass, protect, KdfParams::MIN)
    }

    fn assert_rows_and_version(dir: &Path, name: &str, key: &kin_identity::DbKey) {
        let conn = kin_crypto::open_db(&dir.join(name), Some(key)).unwrap();
        let rows: i64 = conn
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!((rows, version), (1, 3), "{name}");
    }

    fn bytes(dir: &Path, name: &str) -> Vec<u8> {
        std::fs::read(dir.join(name)).unwrap()
    }

    #[test]
    fn a_new_sealed_dir_gets_a_sealed_db_key_and_no_database_yet() {
        let dir = tempfile::tempdir().unwrap();
        let key = call(dir.path(), Some(PASS), false).unwrap().expect("chave");
        let path = dir.path().join(DB_KEY_FILE);
        assert!(kin_identity::key_file_is_sealed(&path).unwrap());
        let back = kin_identity::DbKey::load_with(&path, PASS).unwrap();
        assert_eq!(back.expose_secret(), key.expose_secret());
        for name in DB_FILES {
            assert!(!dir.path().join(name).exists(), "{name} criado cedo");
        }
    }

    #[test]
    fn the_second_start_returns_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = call(dir.path(), Some(PASS), false).unwrap().unwrap();
        let second = call(dir.path(), Some(PASS), false).unwrap().unwrap();
        assert_eq!(first.expose_secret(), second.expose_secret());
    }

    #[test]
    fn a_new_plain_dir_has_no_key_and_creates_no_db_key() {
        let dir = tempfile::tempdir().unwrap();
        assert!(call(dir.path(), None, false).unwrap().is_none());
        assert!(!dir.path().join(DB_KEY_FILE).exists());
    }

    #[test]
    fn plain_keys_with_plain_databases_stay_as_they_are() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        let before = bytes(dir.path(), "mls.sqlite");
        assert!(call(dir.path(), None, false).unwrap().is_none());
        assert_eq!(bytes(dir.path(), "mls.sqlite"), before);
        assert!(!dir.path().join(DB_KEY_FILE).exists());
    }

    #[test]
    fn sealed_keys_with_plain_databases_are_refused_without_protect_and_nothing_changes() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        let before = bytes(dir.path(), "mls.outbox.db");

        let err = call(dir.path(), Some(PASS), false).unwrap_err().to_string();

        assert!(err.contains("--protect"), "{err}");
        assert_eq!(bytes(dir.path(), "mls.outbox.db"), before);
        assert!(!dir.path().join(DB_KEY_FILE).exists(), "criou db.key à toa");
    }

    #[test]
    fn protect_migrates_both_databases_with_rows_and_user_version() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());

        let key = call(dir.path(), Some(PASS), true).unwrap().expect("chave");

        for name in DB_FILES {
            assert_eq!(kind(dir.path(), name), kin_crypto::DbKind::Encrypted);
            assert_rows_and_version(dir.path(), name, &key);
            let raw = bytes(dir.path(), name);
            assert!(
                !raw.windows(DB_SECRET.len())
                    .any(|w| w == DB_SECRET.as_bytes())
            );
        }
        let back = kin_identity::DbKey::load_with(&dir.path().join(DB_KEY_FILE), PASS).unwrap();
        assert_eq!(back.expose_secret(), key.expose_secret());
    }

    #[test]
    fn protect_resumes_after_a_crash_between_the_two_databases() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        let key = call(dir.path(), Some(PASS), true).unwrap().unwrap();
        // Estado de uma queda no meio: o segundo banco voltou a estar em claro.
        std::fs::remove_file(dir.path().join("mls.outbox.db")).unwrap();
        plain_db(&dir.path().join("mls.outbox.db"));
        let key_file_before = bytes(dir.path(), DB_KEY_FILE);

        let again = call(dir.path(), Some(PASS), true).unwrap().unwrap();

        assert_eq!(again.expose_secret(), key.expose_secret());
        assert_eq!(
            bytes(dir.path(), DB_KEY_FILE),
            key_file_before,
            "regravou o db.key"
        );
        for name in DB_FILES {
            assert_eq!(kind(dir.path(), name), kin_crypto::DbKind::Encrypted);
            assert_rows_and_version(dir.path(), name, &key);
        }
    }

    #[test]
    fn mixed_databases_without_protect_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        call(dir.path(), Some(PASS), true).unwrap();
        std::fs::remove_file(dir.path().join("mls.outbox.db")).unwrap();
        plain_db(&dir.path().join("mls.outbox.db"));

        assert!(call(dir.path(), Some(PASS), false).is_err());
        assert_eq!(kind(dir.path(), "mls.outbox.db"), kin_crypto::DbKind::Plain);
    }

    #[test]
    fn protect_when_everything_is_already_encrypted_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        let key = call(dir.path(), Some(PASS), true).unwrap().unwrap();
        let before = bytes(dir.path(), "mls.sqlite");

        let again = call(dir.path(), Some(PASS), true).unwrap().unwrap();

        assert_eq!(again.expose_secret(), key.expose_secret());
        assert_eq!(bytes(dir.path(), "mls.sqlite"), before);
    }

    /// O requisito da auditoria da fatia 2: apagar o `db.key` não pode virar "sem chave".
    #[test]
    fn sealed_keys_with_an_encrypted_database_and_no_db_key_are_an_error_not_none() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        call(dir.path(), Some(PASS), true).unwrap();
        std::fs::remove_file(dir.path().join(DB_KEY_FILE)).unwrap();
        let before = bytes(dir.path(), "mls.sqlite");

        for protect in [false, true] {
            let err = call(dir.path(), Some(PASS), protect)
                .unwrap_err()
                .to_string();
            assert!(err.contains(DB_KEY_FILE), "{err}");
        }
        assert!(!dir.path().join(DB_KEY_FILE).exists(), "gerou chave nova");
        assert_eq!(bytes(dir.path(), "mls.sqlite"), before);
    }

    /// O atacante apaga o `db.key` **e** troca o banco por um em claro: sem `--protect` é recusado, e o
    /// banco falso não é migrado em silêncio.
    #[test]
    fn deleting_the_db_key_and_swapping_in_a_plain_database_is_not_a_downgrade() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        call(dir.path(), Some(PASS), true).unwrap();
        std::fs::remove_file(dir.path().join(DB_KEY_FILE)).unwrap();
        std::fs::remove_file(dir.path().join("mls.sqlite")).unwrap();
        plain_db(&dir.path().join("mls.sqlite"));

        assert!(call(dir.path(), Some(PASS), false).is_err());
        assert_eq!(kind(dir.path(), "mls.sqlite"), kin_crypto::DbKind::Plain);
    }

    #[test]
    fn a_wrong_passphrase_does_not_open_the_db_key_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        call(dir.path(), Some(PASS), false).unwrap();
        let before = bytes(dir.path(), DB_KEY_FILE);
        assert!(call(dir.path(), Some(b"outra senha"), false).is_err());
        assert_eq!(bytes(dir.path(), DB_KEY_FILE), before);
    }

    #[test]
    fn plain_keys_with_a_db_key_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        call(dir.path(), Some(PASS), false).unwrap();
        assert!(call(dir.path(), None, false).is_err());
    }

    #[test]
    fn plain_keys_with_an_encrypted_database_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        call(dir.path(), Some(PASS), true).unwrap();
        std::fs::remove_file(dir.path().join(DB_KEY_FILE)).unwrap();
        assert!(call(dir.path(), None, false).is_err());
    }

    #[test]
    fn protect_without_a_passphrase_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        assert!(call(dir.path(), None, true).is_err());
        assert_eq!(kind(dir.path(), "mls.sqlite"), kin_crypto::DbKind::Plain);
    }

    #[test]
    fn the_error_messages_never_carry_the_key() {
        let dir = tempfile::tempdir().unwrap();
        both_plain(dir.path());
        let key = call(dir.path(), Some(PASS), true).unwrap().unwrap();
        let hex: String = key
            .expose_secret()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::remove_file(dir.path().join(DB_KEY_FILE)).unwrap();
        let err = call(dir.path(), Some(PASS), false).unwrap_err().to_string();
        assert!(!err.contains(&hex), "{err}");
    }

    // ---- read_passphrase_file ----

    fn passphrase_file(dir: &Path, content: &[u8], mode: u32) -> PathBuf {
        let path = dir.join("pass");
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = mode;
        path
    }

    #[test]
    fn passphrase_file_loses_only_the_final_newline() {
        let dir = tempfile::tempdir().unwrap();
        for (raw, want) in [
            (&b"abc def\n"[..], &b"abc def"[..]),
            (b"abc def\r\n", b"abc def"),
            (b"abc def", b"abc def"),
            (b" abc \n", b" abc "),
        ] {
            let path = passphrase_file(dir.path(), raw, 0o600);
            assert_eq!(&*read_passphrase_file(&path).unwrap(), want);
        }
    }

    #[test]
    fn passphrase_file_is_normalized_in_nfkc() {
        let dir = tempfile::tempdir().unwrap();
        let path = passphrase_file(dir.path(), "cafe\u{301}\n".as_bytes(), 0o600);
        assert_eq!(
            &*read_passphrase_file(&path).unwrap(),
            "caf\u{e9}".as_bytes()
        );
    }

    #[test]
    fn empty_oversized_and_non_utf8_passphrase_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        for content in [&b""[..], &b"\n"[..], &[0xff, 0xfe, 0x41][..]] {
            let path = passphrase_file(dir.path(), content, 0o600);
            assert!(read_passphrase_file(&path).is_err(), "{content:?}");
        }
        let path = passphrase_file(dir.path(), &vec![b'a'; 4097], 0o600);
        assert!(read_passphrase_file(&path).is_err());
    }

    #[test]
    fn missing_passphrase_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_passphrase_file(&dir.path().join("nao-existe")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_file_readable_by_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o604] {
            let path = passphrase_file(dir.path(), b"senha\n", mode);
            assert!(read_passphrase_file(&path).is_err(), "modo {mode:o}");
        }
    }

    // ---- files_state e load ----

    fn id_path(dir: &Path) -> PathBuf {
        dir.join("identity.key")
    }

    fn dev_path(dir: &Path) -> PathBuf {
        dir.join("device.key")
    }

    fn make_plain(dir: &Path) -> (kin_identity::IdentityId, kin_identity::PeerId) {
        let identity = StandaloneIdentity::generate();
        identity.save(&id_path(dir)).unwrap();
        let device = DeviceKey::generate();
        std::fs::write(dev_path(dir), device.to_bytes().unwrap()).unwrap();
        (identity.id(), device.peer_id())
    }

    #[test]
    fn files_state_reads_only_what_exists() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::New);
        StandaloneIdentity::generate()
            .save_sealed(&id_path(dir.path()), PASS, KdfParams::MIN)
            .unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::Sealed);
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::Mixed);
        DeviceKey::protect(&dev_path(dir.path()), PASS, KdfParams::MIN).unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::Sealed);
        let plain = tempfile::tempdir().unwrap();
        make_plain(plain.path());
        assert_eq!(files_state(plain.path()).unwrap(), FilesState::Plain);
    }

    /// P31 (ab): `primary.id` decide o modo pareado; sem `device.key` não é diretório novo e o `decide`
    /// recusa antes de qualquer prompt ou leitura de senha (com qualquer combinação de opções).
    #[test]
    fn a_paired_directory_without_device_key_is_refused_before_any_prompt() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(crate::pair::PRIMARY_ID_FILE),
            StandaloneIdentity::generate().id().to_base58(),
        )
        .unwrap();
        let state = files_state(dir.path()).unwrap();
        assert_ne!(
            state,
            FilesState::New,
            "pareado sem device.key não pode parecer diretório novo"
        );
        let expected = "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)";
        for key_opts in [
            opts(None, false, false),
            opts(Some("/s"), false, false),
            opts(None, true, false),
            opts(None, false, true),
            keyring_opts(),
        ] {
            for tty in [false, true] {
                let err = decide(&key_opts, state, tty).unwrap_err();
                assert_eq!(err, expected, "opts={key_opts:?} tty={tty}");
            }
        }
    }

    /// P31 (ac): `identity.key`/`authority.key`/`authority.cert` junto de `primary.id` é estado de pareado
    /// inválido; a recusa é a do pareado antes de qualquer orientação de `--protect` ou fonte de senha.
    #[test]
    fn a_paired_directory_with_a_foreign_key_is_refused_as_paired_before_protect() {
        for name in ["identity.key", AUTHORITY_KEY_FILE, AUTHORITY_CERT_FILE] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            std::fs::write(
                root.join(crate::pair::PRIMARY_ID_FILE),
                StandaloneIdentity::generate().id().to_base58(),
            )
            .unwrap();
            DeviceKey::generate()
                .save_sealed(&dev_path(root), PASS, KdfParams::MIN)
                .unwrap();
            // `device.key` selado + chave em claro dá `Mixed` hoje; a chave proibida é o
            // problema real (não "rode --protect").
            std::fs::write(root.join(name), b"conteudo da chave proibida").unwrap();
            let before = names(root);
            let state = files_state(root).unwrap();
            let expected = format!(
                "este --data-dir tem {name} e primary.id: um device pareado não guarda a mestra nem a autoridade; leve {name} para fora"
            );
            for protect in [false, true] {
                for tty in [false, true] {
                    let err = decide(&opts(None, false, protect), state, tty).unwrap_err();
                    assert_eq!(err, expected, "name={name} protect={protect} tty={tty}");
                }
            }
            let err = decide(&keyring_opts(), state, true).unwrap_err();
            assert_eq!(err, expected, "name={name} keyring");
            assert_eq!(names(root), before, "decidiu com efeito colateral");
        }
    }

    /// P31 (ac): a chave proibida é detectada só por presença (`present`): um link pendurado também é
    /// recusado, sem tentar abri-lo.
    #[cfg(unix)]
    #[test]
    fn a_dangling_foreign_key_symlink_next_to_primary_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join(crate::pair::PRIMARY_ID_FILE),
            StandaloneIdentity::generate().id().to_base58(),
        )
        .unwrap();
        DeviceKey::generate()
            .save_sealed(&dev_path(root), PASS, KdfParams::MIN)
            .unwrap();
        std::os::unix::fs::symlink("nao-existe", root.join("identity.key")).unwrap();
        let state = files_state(root).unwrap();
        let err = decide(&opts(None, false, true), state, true).unwrap_err();
        assert_eq!(
            err,
            "este --data-dir tem identity.key e primary.id: um device pareado não guarda a mestra nem a autoridade; leve identity.key para fora"
        );
    }

    /// P31 (ae): com `device.key` presente, `files_state` confere `primary.id` antes de devolver
    /// `Plain`/`Sealed` (o `decide` poderia pedir senha antes de `read_primary_id` falhar). Sem
    /// `device.key`, o link pendurado continua `PairedWithoutDeviceKey` (recusa do `decide` antes do
    /// prompt).
    #[cfg(unix)]
    #[test]
    fn files_state_refuses_an_invalid_primary_id_when_device_key_is_present() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let primary = dir.path().join(crate::pair::PRIMARY_ID_FILE);
        std::fs::write(&primary, "lixo").unwrap();
        let err = files_state(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("primary.id") && err.contains("corrompido"),
            "{err}"
        );
        // Erro de `metadata` que não é `NotFound` (link em ciclo, `ELOOP`) é erro de leitura, não
        // "sumiu".
        std::fs::remove_file(&primary).unwrap();
        let loop_target = dir.path().join("outro");
        std::os::unix::fs::symlink(&loop_target, &primary).unwrap();
        std::os::unix::fs::symlink(&primary, &loop_target).unwrap();
        let err = files_state(dir.path()).unwrap_err().to_string();
        assert!(
            err.contains("ler ") && err.contains("primary.id") && !err.contains("sumiu"),
            "{err}"
        );
        std::fs::remove_file(&primary).unwrap();
        std::fs::remove_file(&loop_target).unwrap();
        std::os::unix::fs::symlink("nao-existe", &primary).unwrap();
        let err = files_state(dir.path()).unwrap_err().to_string();
        assert_eq!(err, "primary.id sumiu enquanto o diretório era aberto");
        std::fs::remove_file(dev_path(dir.path())).unwrap();
        assert_eq!(
            files_state(dir.path()).unwrap(),
            FilesState::PairedWithoutDeviceKey
        );
    }

    /// Controle: um pareado válido (só `primary.id` + `device.key`) continua decidindo pelo estado do
    /// `device.key` (em claro/selado), sem herdar as recusas dos estados inválidos.
    #[test]
    fn a_paired_directory_with_only_device_key_keeps_the_plain_or_sealed_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(crate::pair::PRIMARY_ID_FILE),
            StandaloneIdentity::generate().id().to_base58(),
        )
        .unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::Plain);
        DeviceKey::protect(&dev_path(dir.path()), PASS, KdfParams::MIN).unwrap();
        assert_eq!(files_state(dir.path()).unwrap(), FilesState::Sealed);
    }

    #[test]
    fn load_creates_sealed_keys_that_reopen_with_the_same_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let (id, dev) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        assert!(is_sealed(&std::fs::read(id_path(dir.path())).unwrap()));
        assert!(is_sealed(&std::fs::read(dev_path(dir.path())).unwrap()));
        let (id2, dev2) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        assert_eq!(id.id(), id2.id());
        assert_eq!(dev.peer_id(), dev2.peer_id());
    }

    #[test]
    fn load_with_the_wrong_or_no_passphrase_fails_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        let before = (
            std::fs::read(id_path(dir.path())).unwrap(),
            std::fs::read(dev_path(dir.path())).unwrap(),
        );
        assert!(load(dir.path(), Some(b"errada"), false, KdfParams::MIN).is_err());
        assert!(load(dir.path(), None, false, KdfParams::MIN).is_err());
        let after = (
            std::fs::read(id_path(dir.path())).unwrap(),
            std::fs::read(dev_path(dir.path())).unwrap(),
        );
        assert_eq!(before, after);
    }

    #[test]
    fn load_without_a_passphrase_keeps_the_plain_format() {
        let dir = tempfile::tempdir().unwrap();
        let (id, _) = load(dir.path(), None, false, KdfParams::MIN).unwrap();
        assert!(!is_sealed(&std::fs::read(id_path(dir.path())).unwrap()));
        assert!(!is_sealed(&std::fs::read(dev_path(dir.path())).unwrap()));
        let (id2, _) = load(dir.path(), None, false, KdfParams::MIN).unwrap();
        assert_eq!(id.id(), id2.id());
    }

    /// P31 (f8): um diretório só com `device.key` não é diretório novo. Sem `mls.sqlite` o `load` criava uma
    /// mestra nova e reusava o device antigo; agora recusa e não toca em nada.
    #[test]
    fn a_device_key_without_master_is_not_a_new_directory() {
        let dir = tempfile::tempdir().unwrap();
        DeviceKey::generate()
            .save_sealed(&dev_path(dir.path()), PASS, KdfParams::MIN)
            .unwrap();
        let before = names(dir.path());
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        let err = load(dir.path(), Some(PASS), false, KdfParams::MIN)
            .err()
            .expect("criou uma mestra num diretório só com device.key");
        let text = err.to_string();

        assert_eq!(text, MISSING_MASTER_TEXT);
        assert_eq!(format!("{err:?}"), text, "Debug tem de imprimir o texto");
        assert!(
            err.downcast_ref::<IdentityCreationRefused>().is_some(),
            "variante errada: {err:?}"
        );
        assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
        assert_eq!(names(dir.path()), before, "criou ou apagou arquivo");
        assert_eq!(std::fs::read(dev_path(dir.path())).unwrap(), device_before);
    }

    /// P31 (f8): `present`, não `exists`: um `device.key` que é link pendurado também é recusado (com
    /// `exists` a mestra seria criada antes de o `device.key` falhar).
    #[cfg(unix)]
    #[test]
    fn a_device_key_symlink_without_master_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("nao-existe", dev_path(dir.path())).unwrap();
        let before = names(dir.path());

        let err = load(dir.path(), Some(PASS), false, KdfParams::MIN)
            .err()
            .expect("criou uma mestra num diretório com device.key pendurado");

        assert_eq!(err.to_string(), MISSING_MASTER_TEXT);
        assert!(
            err.downcast_ref::<IdentityCreationRefused>().is_some(),
            "variante errada: {err:?}"
        );
        assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
        assert_eq!(names(dir.path()), before, "criou ou apagou arquivo");
    }

    /// O estado com `mls.sqlite` e sem identidade mantém o texto antigo, mas agora também é
    /// `IdentityCreationRefused` (sem a dica de keyring errada).
    #[test]
    fn state_without_identity_is_refused_with_identity_creation_refused_type() {
        let dir = tempfile::tempdir().unwrap();
        DeviceKey::generate()
            .save_sealed(&dev_path(dir.path()), PASS, KdfParams::MIN)
            .unwrap();
        std::fs::write(dir.path().join("mls.sqlite"), b"").unwrap();
        let before = names(dir.path());

        let err = load(dir.path(), Some(PASS), false, KdfParams::MIN)
            .err()
            .expect("criou uma mestra com estado MLS sem identidade");

        assert_eq!(
            err.to_string(),
            "este --data-dir tem estado (mls.sqlite) mas nenhuma identidade: restaure identity.key ou primary.id (device pareado), ou use um diretório novo"
        );
        assert!(
            err.downcast_ref::<IdentityCreationRefused>().is_some(),
            "variante errada: {err:?}"
        );
        assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
        assert_eq!(names(dir.path()), before, "criou ou apagou arquivo");
    }

    /// A recusa vem antes do `--protect`: um `device.key` em claro sozinho não pode ser selado.
    #[test]
    fn a_plain_device_key_without_master_is_refused_before_protect_seals_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        let err = load(dir.path(), Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("criou uma mestra num diretório só com device.key");
        let text = err.to_string();

        assert_eq!(text, MISSING_MASTER_TEXT);
        assert!(
            err.downcast_ref::<IdentityCreationRefused>().is_some(),
            "variante errada: {err:?}"
        );
        assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
        assert_eq!(std::fs::read(dev_path(dir.path())).unwrap(), device_before);
        assert!(
            !kin_identity::key_file_is_sealed(&dev_path(dir.path())).unwrap(),
            "selou o device.key antes de recusar"
        );
        assert_eq!(names(dir.path()), ["device.key"]);
    }

    #[test]
    fn plain_dir_with_a_passphrase_and_no_protect_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        make_plain(dir.path());
        let before = std::fs::read(id_path(dir.path())).unwrap();
        let err = load(dir.path(), Some(PASS), false, KdfParams::MIN)
            .err()
            .unwrap();
        assert!(matches!(
            err.downcast_ref::<Error>(),
            Some(Error::PlainFileWhereSealedExpected)
        ));
        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), before);
    }

    #[test]
    fn protect_seals_both_files_and_keeps_the_identity_and_device() {
        let dir = tempfile::tempdir().unwrap();
        let (id, peer) = make_plain(dir.path());
        let (loaded, device) = load(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();
        assert_eq!(loaded.id(), id);
        assert_eq!(device.peer_id(), peer);
        assert!(is_sealed(&std::fs::read(id_path(dir.path())).unwrap()));
        assert!(is_sealed(&std::fs::read(dev_path(dir.path())).unwrap()));
    }

    #[test]
    fn protect_on_a_mixed_dir_only_touches_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save_sealed(&id_path(dir.path()), PASS, KdfParams::MIN)
            .unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();
        load(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();
        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), identity_before);
        assert!(is_sealed(&std::fs::read(dev_path(dir.path())).unwrap()));
    }

    // ---- primário (P30 2b, ADR 0015): authority.key + authority.cert, sem a mestra ----

    const MASTER_PASS: &[u8] = b"senha da mestra fria";

    /// Roda o `kin cold init` de verdade: mestra em `root/offline`, primário em `root/primary`.
    /// A senha do primário é `PASS` (a "senha da autoridade").
    fn cold_init(root: &Path) -> (PathBuf, kin_identity::IdentityId) {
        let primary = root.join("primary");
        let outcome = crate::cold::init(
            &root.join("offline/master.key"),
            &primary,
            MASTER_PASS,
            PASS,
            KdfParams::MIN,
            1_000,
        )
        .unwrap();
        (primary, outcome.identity)
    }

    fn primary_load(dir: &Path) -> Result<(LocalIdentity, DeviceKey), Box<dyn std::error::Error>> {
        load(dir, Some(PASS), false, KdfParams::MIN)
    }

    #[test]
    fn a_cold_init_directory_opens_as_the_primary_of_the_master_identity() {
        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = cold_init(root.path());

        let (loaded, device) = primary_load(&primary).unwrap();

        assert!(matches!(loaded, LocalIdentity::Primary(_)));
        assert_eq!(loaded.id(), identity);
        assert!(
            !matches!(loaded, LocalIdentity::Master(_)),
            "primário com a mestra"
        );
        assert!(!id_path(&primary).exists(), "não pode criar identity.key");
        assert!(is_sealed(&std::fs::read(dev_path(&primary)).unwrap()));
        // Reabrir dá o mesmo device e a mesma identidade.
        let (again, device_again) = primary_load(&primary).unwrap();
        assert_eq!(again.id(), identity);
        assert_eq!(device_again.peer_id(), device.peer_id());
    }

    #[test]
    fn the_primary_certifies_its_device_in_v4_under_the_master_identity() {
        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = cold_init(root.path());
        let (loaded, device) = primary_load(&primary).unwrap();

        let cert = loaded
            .provider()
            .unwrap()
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                2_000,
            )
            .unwrap();

        cert.verify().unwrap();
        assert_eq!(cert.identity(), &identity);
        assert!(matches!(cert.issuer, kin_identity::Issuer::Authority(_)));
    }

    #[test]
    fn a_primary_directory_counts_as_sealed_before_the_device_key_exists() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        assert!(!dev_path(&primary).exists());

        // Assim a CLI pede a senha uma vez (sem confirmar) em vez de tratar como diretório novo.
        assert_eq!(files_state(&primary).unwrap(), FilesState::Sealed);
    }

    #[test]
    fn a_directory_with_the_master_and_the_authority_is_refused_untouched() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        StandaloneIdentity::generate()
            .save_sealed(&id_path(&primary), PASS, KdfParams::MIN)
            .unwrap();

        assert!(primary_load(&primary).is_err());
        assert!(!dev_path(&primary).exists(), "não pode criar device.key");
    }

    #[test]
    fn half_an_authority_is_refused() {
        for missing in [AUTHORITY_KEY_FILE, AUTHORITY_CERT_FILE] {
            let root = tempfile::tempdir().unwrap();
            let (primary, _) = cold_init(root.path());
            std::fs::remove_file(primary.join(missing)).unwrap();

            assert!(primary_load(&primary).is_err(), "aceitou sem {missing}");
            assert!(!id_path(&primary).exists(), "sem {missing}: mestra nova");
            assert!(!dev_path(&primary).exists());
        }
    }

    #[test]
    fn an_authority_certificate_for_another_key_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let other = tempfile::tempdir().unwrap();
        let (other_primary, _) = cold_init(other.path());
        std::fs::remove_file(primary.join(AUTHORITY_CERT_FILE)).unwrap();
        std::fs::copy(
            other_primary.join(AUTHORITY_CERT_FILE),
            primary.join(AUTHORITY_CERT_FILE),
        )
        .unwrap();

        let err = primary_load(&primary).err().expect("aceitou o cert");

        assert!(matches!(
            err.downcast_ref::<Error>(),
            Some(Error::AuthorityKeyMismatch)
        ));
        assert!(!dev_path(&primary).exists());
    }

    #[test]
    fn a_primary_with_the_wrong_passphrase_fails_and_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());

        assert!(load(&primary, Some(b"errada"), false, KdfParams::MIN).is_err());
        assert!(load(&primary, None, false, KdfParams::MIN).is_err());
        assert!(!dev_path(&primary).exists());
        assert!(!id_path(&primary).exists());
    }

    #[test]
    fn a_directory_without_authority_files_still_opens_with_the_master() {
        let dir = tempfile::tempdir().unwrap();
        let (loaded, _) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();

        assert!(matches!(loaded, LocalIdentity::Master(_)));
    }

    // ---- auditoria da 2b ----

    /// Certificado de um device qualquer, emitido por `issuer`.
    fn device_cert(issuer: &dyn IdentityProvider) -> kin_identity::DeviceCertificate {
        let device = DeviceKey::generate();
        issuer
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &device.public_key(),
                &device.nostr_public_key(),
                2_000,
            )
            .unwrap()
    }

    fn cold_master(root: &Path) -> StandaloneIdentity {
        StandaloneIdentity::load_with(&root.join("offline/master.key"), Some(MASTER_PASS)).unwrap()
    }

    #[test]
    fn the_primary_runs_with_a_certificate_from_its_own_authority() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let (loaded, _) = primary_load(&primary).unwrap();

        let own = device_cert(loaded.provider().unwrap());

        assert!(ensure_current_issuer(&loaded, &own).is_ok());
    }

    /// Achado 1: migração no mesmo diretório (o `mls.sqlite` guardou o v3 de quando a mestra estava ali).
    #[test]
    fn the_primary_refuses_a_stored_certificate_signed_by_the_master() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let (loaded, _) = primary_load(&primary).unwrap();

        let v3 = device_cert(&cold_master(root.path()));

        assert!(ensure_current_issuer(&loaded, &v3).is_err());
    }

    /// Achado 1: rotate no mesmo diretório (o `mls.sqlite` guardou o v4 da autoridade anterior).
    #[test]
    fn the_primary_refuses_a_stored_certificate_from_a_previous_authority() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let (loaded, _) = primary_load(&primary).unwrap();
        let master = cold_master(root.path());
        let previous_key = kin_identity::AuthorityKey::generate();
        let previous_cert = master
            .certify_authority(&previous_key.public_key(), 500)
            .unwrap();
        let previous = AuthorityIdentity::new(previous_key, previous_cert).unwrap();

        let old = device_cert(&previous);

        assert!(ensure_current_issuer(&loaded, &old).is_err());
    }

    #[test]
    fn the_master_mode_does_not_check_the_issuer() {
        let dir = tempfile::tempdir().unwrap();
        let (loaded, _) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();

        let own = device_cert(loaded.provider().unwrap());

        assert!(ensure_current_issuer(&loaded, &own).is_ok());
    }

    /// Achado 5: com os arquivos da autoridade apontando para um volume não montado, o diretório não
    /// pode virar "novo" e ganhar uma mestra nova.
    #[test]
    fn dangling_authority_links_are_refused_instead_of_creating_a_new_master() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let gone = root.path().join("volume-desmontado");
        for name in [AUTHORITY_KEY_FILE, AUTHORITY_CERT_FILE] {
            std::fs::remove_file(primary.join(name)).unwrap();
            std::os::unix::fs::symlink(gone.join(name), primary.join(name)).unwrap();
        }

        assert!(!matches!(files_state(&primary), Ok(FilesState::New)));
        assert!(primary_load(&primary).is_err());
        assert!(!id_path(&primary).exists(), "virou uma mestra nova");
        assert!(!dev_path(&primary).exists());
    }

    /// Achado 2: um `authority.cert` que aponta para `/dev/zero` (tamanho 0 no `stat`) é recusado sem
    /// ler até a memória acabar. Sem prova de vermelho: antes da correção, este teste não terminaria.
    #[test]
    fn an_authority_certificate_that_is_not_a_regular_file_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::remove_file(primary.join(AUTHORITY_CERT_FILE)).unwrap();
        std::os::unix::fs::symlink("/dev/zero", primary.join(AUTHORITY_CERT_FILE)).unwrap();

        assert!(primary_load(&primary).is_err());
        assert!(!dev_path(&primary).exists());
    }

    #[test]
    fn load_primary_identity_opens_the_authority_without_creating_a_device_key() {
        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = cold_init(root.path());

        let loaded = load_primary_identity(&primary, Some(PASS)).unwrap();
        assert_eq!(loaded.id(), identity);
        assert!(!dev_path(&primary).exists(), "criou device.key");
        assert!(load_primary_identity(&primary, Some(b"senha errada")).is_err());
    }

    #[test]
    fn load_primary_identity_refuses_a_directory_that_is_not_a_primary() {
        let root = tempfile::tempdir().unwrap();
        assert!(load_primary_identity(root.path(), Some(PASS)).is_err());
        let (primary, _) = cold_init(root.path());
        std::fs::remove_file(primary.join(AUTHORITY_CERT_FILE)).unwrap();
        assert!(load_primary_identity(&primary, Some(PASS)).is_err());
    }

    // ---- device pareado (P30 2d-ii-b, ADR 0021) ----

    /// Um device pareado de verdade: `cold init` + `kin pair request`, `answer` e `accept` (a senha do
    /// device é `PASS`, a mesma da autoridade). Devolve o diretório, a identidade e o certificado v4.
    fn paired_dir(
        root: &Path,
    ) -> (
        PathBuf,
        kin_identity::IdentityId,
        kin_identity::DeviceCertificate,
    ) {
        let (primary_dir, identity) = cold_init(root);
        let primary = load_primary_identity(&primary_dir, Some(PASS)).unwrap();
        let dir = root.join("paired");
        let shown =
            crate::pair::request(&dir, &identity, Some(PASS), KdfParams::MIN, 1_000).unwrap();
        let link = crate::pair::answer(&primary, &shown.link, &shown.sas, 1_000).unwrap();
        crate::pair::accept(&dir, &link, Some(PASS), 1_000).unwrap();
        (
            dir,
            identity,
            crate::pair::certificate_from_link(&link).unwrap(),
        )
    }

    fn paired_load(dir: &Path) -> Result<(LocalIdentity, DeviceKey), Box<dyn std::error::Error>> {
        load(dir, Some(PASS), false, KdfParams::MIN)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        found
    }

    /// Texto T2 do P31 (f8), em uma cópia própria do teste (não a constante do código): mudar o texto de
    /// produção sem querer derruba os testes que o fixam.
    const MISSING_MASTER_TEXT: &str = "este --data-dir tem device.key sem identity.key: nada foi alterado nesta execução; restaure identity.key do backup ou use um --data-dir novo (se este diretório é de um --serve-relay, o chat precisa de um --data-dir novo)";

    #[test]
    fn a_paired_directory_opens_as_the_primary_identity_and_creates_no_key() {
        let root = tempfile::tempdir().unwrap();
        let (dir, identity, _) = paired_dir(root.path());
        let files_before = names(&dir);
        let device_bytes = std::fs::read(dev_path(&dir)).unwrap();
        let id_file = std::fs::read(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap();

        let (loaded, device) = paired_load(&dir).unwrap();

        assert!(matches!(loaded, LocalIdentity::Paired(_)));
        assert_eq!(loaded.id(), identity);
        assert!(
            !matches!(loaded, LocalIdentity::Master(_)),
            "pareado com a mestra"
        );
        assert_eq!(names(&dir), files_before, "criou ou apagou arquivo");
        assert!(!id_path(&dir).exists() && !dir.join(AUTHORITY_KEY_FILE).exists());
        assert_eq!(std::fs::read(dev_path(&dir)).unwrap(), device_bytes);
        assert_eq!(
            std::fs::read(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap(),
            id_file
        );
        // reabrir dá o mesmo device
        assert_eq!(paired_load(&dir).unwrap().1.peer_id(), device.peer_id());
    }

    /// Auditoria da 2d-ii-b, I1: sem `primary.id` (apagado pelo usuário) o diretório pareado parecia novo e o
    /// `load` gerava uma mestra. Estado (`mls.sqlite`) sem nenhuma identidade nunca é um diretório novo.
    #[test]
    fn state_without_any_identity_is_not_a_new_directory() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        std::fs::remove_file(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap();
        let before = names(&dir);

        assert!(paired_load(&dir).is_err());

        assert!(!id_path(&dir).exists(), "gerou uma mestra");
        assert_eq!(names(&dir), before, "criou ou apagou arquivo");
    }

    #[test]
    fn a_directory_with_a_pending_request_is_also_recognized_as_paired_mode() {
        // Antes do `accept`, só há `primary.id` + `device.key` + banco pendente: o `load` não pode cair no
        // ramo "diretório novo" e gerar uma mestra; quem recusa depois é o `Chat::open_paired`.
        let root = tempfile::tempdir().unwrap();
        let (_, identity) = cold_init(root.path());
        let dir = root.path().join("pending");
        crate::pair::request(&dir, &identity, Some(PASS), KdfParams::MIN, 1_000).unwrap();

        let (loaded, _) = paired_load(&dir).unwrap();

        assert_eq!(loaded.id(), identity);
        assert!(!id_path(&dir).exists(), "gerou uma mestra");
    }

    #[test]
    fn paired_mode_refuses_what_it_must_never_mix() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        // mestra, autoridade ou certificado de autoridade no mesmo diretório
        for name in ["identity.key", AUTHORITY_KEY_FILE, AUTHORITY_CERT_FILE] {
            std::fs::write(dir.join(name), b"x").unwrap();
            let err = paired_load(&dir)
                .err()
                .expect("aceitou uma chave proibida no pareado");
            assert_eq!(
                err.to_string(),
                format!(
                    "este --data-dir tem {name} e primary.id: um device pareado não guarda a mestra nem a autoridade; leve {name} para fora"
                ),
                "aceitou com {name}"
            );
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        // senha errada
        assert!(load(&dir, Some(b"senha errada"), false, KdfParams::MIN).is_err());
        // ainda abre depois de tudo isso
        assert!(paired_load(&dir).is_ok());
    }

    #[test]
    fn paired_mode_without_a_device_key_fails_and_never_creates_one() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        std::fs::remove_file(dev_path(&dir)).unwrap();
        let err = paired_load(&dir)
            .err()
            .expect("aceitou pareado sem device.key");
        assert_eq!(
            err.to_string(),
            "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)"
        );
        assert!(!dev_path(&dir).exists(), "criou device.key");
        assert!(!id_path(&dir).exists());
    }

    #[test]
    fn paired_mode_with_an_unreadable_primary_id_fails() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        for bad in [
            "",
            "lixo",
            "12D3KooWnaoeumaidentidadevalidaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            std::fs::write(dir.join(crate::pair::PRIMARY_ID_FILE), bad).unwrap();
            assert!(paired_load(&dir).is_err(), "aceitou primary.id {bad:?}");
        }
        assert!(!id_path(&dir).exists());
    }

    /// P31 (ae): pareado válido com o `device.key` em claro (pareamento sem senha), ponto de partida do
    /// `--protect` num pareado.
    fn paired_plain_dir(root: &Path) -> (PathBuf, kin_identity::IdentityId) {
        let (primary_dir, identity) = cold_init(root);
        let primary = load_primary_identity(&primary_dir, Some(PASS)).unwrap();
        let dir = root.join("paired_plain");
        let shown = crate::pair::request(&dir, &identity, None, KdfParams::MIN, 1_000).unwrap();
        let link = crate::pair::answer(&primary, &shown.link, &shown.sas, 1_000).unwrap();
        crate::pair::accept(&dir, &link, None, 1_000).unwrap();
        (dir, identity)
    }

    /// P31 (ae): `--protect` num pareado válido sela o `device.key` em claro e nada mais: mantém a
    /// identidade, o device e o conteúdo byte a byte de `primary.id`/`mls.sqlite`, não cria
    /// mestra/autoridade, e repetir o `--protect` é idempotente (não chama `protect` de novo sobre o
    /// arquivo já selado).
    #[test]
    fn protect_on_a_valid_paired_dir_seals_only_its_device_key() {
        let root = tempfile::tempdir().unwrap();
        let (dir, identity) = paired_plain_dir(root.path());
        let before_names = names(&dir);
        let plain_bytes = std::fs::read(dev_path(&dir)).unwrap();
        let primary_bytes = std::fs::read(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap();
        let db_bytes = std::fs::read(dir.join("mls.sqlite")).unwrap();
        let peer_before = DeviceKey::load_with(&dev_path(&dir), None)
            .unwrap()
            .peer_id();
        assert!(!kin_identity::key_file_is_sealed(&dev_path(&dir)).unwrap());
        assert_eq!(files_state(&dir).unwrap(), FilesState::Plain);

        let (loaded, device) = load(&dir, Some(PASS), true, KdfParams::MIN).unwrap();

        assert!(matches!(loaded, LocalIdentity::Paired(_)));
        assert_eq!(loaded.id(), identity);
        assert_eq!(device.peer_id(), peer_before);
        assert!(kin_identity::key_file_is_sealed(&dev_path(&dir)).unwrap());
        assert_ne!(std::fs::read(dev_path(&dir)).unwrap(), plain_bytes);
        assert_eq!(
            names(&dir),
            before_names,
            "o --protect do pareado criou/apagou arquivo"
        );
        assert_eq!(
            std::fs::read(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap(),
            primary_bytes
        );
        assert_eq!(std::fs::read(dir.join("mls.sqlite")).unwrap(), db_bytes);
        assert_eq!(files_state(&dir).unwrap(), FilesState::Sealed);
        let sealed_bytes = std::fs::read(dev_path(&dir)).unwrap();
        let (again, device_again) = load(&dir, Some(PASS), true, KdfParams::MIN).unwrap();
        assert_eq!(again.id(), identity);
        assert_eq!(device_again.peer_id(), peer_before);
        assert_eq!(std::fs::read(dev_path(&dir)).unwrap(), sealed_bytes);
        assert_eq!(
            std::fs::read(dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap(),
            primary_bytes
        );
        assert_eq!(std::fs::read(dir.join("mls.sqlite")).unwrap(), db_bytes);
    }

    /// P31 (ae): `primary.id` como link pendurado **sem `device.key`** continua sendo modo pareado
    /// (`present` usa `symlink_metadata`) e o `load` recusa sem criar mestra nem `device.key`. O FIFO
    /// (sem bloquear) e o caso com `device.key` presente (falha antes do segredo) são cobertos em
    /// `pair.rs` (`a_fifo_primary_id_is_refused_without_hanging_read_primary_id`), aqui em
    /// `files_state_refuses_an_invalid_primary_id_when_device_key_is_present` e no `main.rs`
    /// (`open_keys_refuses_an_invalid_primary_id_with_device_key_present_before_reading_the_passphrase_file`);
    /// segue aberta só a troca do caminho entre `metadata` e `File::open` (P31 (ae)).
    #[cfg(unix)]
    #[test]
    fn a_dangling_primary_id_symlink_is_paired_and_fails_the_load_without_creating_keys() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        std::os::unix::fs::symlink("nao-existe", dir.join(crate::pair::PRIMARY_ID_FILE)).unwrap();
        let state = files_state(dir).unwrap();
        assert_eq!(state, FilesState::PairedWithoutDeviceKey);
        let err = decide(&opts(None, false, false), state, true).unwrap_err();
        assert_eq!(
            err,
            "device pareado sem device.key: restaure-o do backup ou pareie de novo num --data-dir novo (`kin pair request`)"
        );
        let before = names(dir);
        let err = load(dir, None, false, KdfParams::MIN)
            .err()
            .expect("link pendurado em primary.id devia falhar o load");
        assert_eq!(
            err.to_string(),
            "primary.id sumiu enquanto o diretório era aberto"
        );
        assert_eq!(
            names(dir),
            before,
            "o load criou arquivo no diretório pareado"
        );
        assert!(!id_path(dir).exists() && !dev_path(dir).exists());
    }

    #[test]
    fn a_paired_device_only_runs_with_a_certificate_issued_by_an_authority() {
        let root = tempfile::tempdir().unwrap();
        let (dir, identity, v4) = paired_dir(root.path());
        let (loaded, _) = paired_load(&dir).unwrap();
        // v4 (da autoridade): passa
        ensure_current_issuer(&loaded, &v4).unwrap();
        // v3 (da mestra, como a de um banco criado pelo modo antigo): recusa
        let master = StandaloneIdentity::generate();
        let device = DeviceKey::generate();
        let signing = DeviceKey::generate().public_key();
        let v3 = master
            .authorize_device(
                &signing,
                &device.public_key(),
                &device.nostr_public_key(),
                1,
            )
            .unwrap();
        assert!(matches!(v3.issuer, Issuer::Master(_)));
        assert!(ensure_current_issuer(&LocalIdentity::Paired(identity), &v3).is_err());
    }

    // ---- troca de senha de um diretório (P13, `kin passwd`) ----

    const NEW_PASS: &[u8] = b"outra senha";

    /// Bytes de cada arquivo de chave que existe: para provar que nada mudou.
    fn key_bytes(dir: &Path) -> Vec<(String, Vec<u8>)> {
        SEALED_KEY_FILES
            .iter()
            .filter(|name| dir.join(name).exists())
            .map(|name| (name.to_string(), std::fs::read(dir.join(name)).unwrap()))
            .collect()
    }

    fn db_key_bytes(dir: &Path, pass: &[u8]) -> [u8; 32] {
        *kin_identity::DbKey::load_with(&dir.join(DB_KEY_FILE), pass)
            .unwrap()
            .expose_secret()
    }

    /// Diretório Master com `identity.key`, `device.key` e `db.key`, todos na senha `PASS`.
    fn master_dir(dir: &Path) -> IdentityId {
        let (loaded, _) = load(dir, Some(PASS), false, KdfParams::MIN).unwrap();
        open_db_key(dir, Some(PASS), false, KdfParams::MIN)
            .unwrap()
            .unwrap();
        loaded.id()
    }

    fn change(dir: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        change_passphrase(dir, PASS, NEW_PASS, KdfParams::MIN)
    }

    #[test]
    fn changing_the_passphrase_of_a_master_dir_keeps_identity_device_and_db_key() {
        let dir = tempfile::tempdir().unwrap();
        let id = master_dir(dir.path());
        let (_, device_before) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        let db_before = db_key_bytes(dir.path(), PASS);

        let changed = change(dir.path()).unwrap();

        assert_eq!(changed, ["identity.key", "device.key", DB_KEY_FILE]);
        let (loaded, device) = load(dir.path(), Some(NEW_PASS), false, KdfParams::MIN).unwrap();
        assert_eq!(loaded.id(), id);
        assert_eq!(device.peer_id(), device_before.peer_id());
        assert_eq!(db_key_bytes(dir.path(), NEW_PASS), db_before);
    }

    #[test]
    fn after_the_change_the_old_passphrase_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        change(dir.path()).unwrap();
        assert!(load(dir.path(), Some(PASS), false, KdfParams::MIN).is_err());
        assert!(kin_identity::DbKey::load_with(&dir.path().join(DB_KEY_FILE), PASS).is_err());
    }

    #[test]
    fn changing_the_passphrase_of_a_primary_dir_keeps_the_identity() {
        let root = tempfile::tempdir().unwrap();
        let (primary, identity) = cold_init(root.path());
        primary_load(&primary).unwrap();
        open_db_key(&primary, Some(PASS), false, KdfParams::MIN)
            .unwrap()
            .unwrap();

        let changed = change(&primary).unwrap();

        assert_eq!(changed, [AUTHORITY_KEY_FILE, "device.key", DB_KEY_FILE]);
        let (loaded, _) = load(&primary, Some(NEW_PASS), false, KdfParams::MIN).unwrap();
        assert!(matches!(loaded, LocalIdentity::Primary(_)));
        assert_eq!(loaded.id(), identity);
    }

    #[test]
    fn changing_the_passphrase_of_a_paired_dir_keeps_the_identity() {
        let root = tempfile::tempdir().unwrap();
        let (dir, identity, _) = paired_dir(root.path());
        change(&dir).unwrap();
        let (loaded, _) = load(&dir, Some(NEW_PASS), false, KdfParams::MIN).unwrap();
        assert!(matches!(loaded, LocalIdentity::Paired(_)));
        assert_eq!(loaded.id(), identity);
        assert!(load(&dir, Some(PASS), false, KdfParams::MIN).is_err());
    }

    #[test]
    fn a_wrong_old_passphrase_changes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let before = key_bytes(dir.path());
        assert!(change_passphrase(dir.path(), b"errada", NEW_PASS, KdfParams::MIN).is_err());
        assert_eq!(key_bytes(dir.path()), before);
    }

    /// Um arquivo que não abre nem com a velha nem com a nova trava a troca **antes** de gravar o primeiro.
    #[test]
    fn one_unreadable_file_stops_the_change_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let db_path = dir.path().join(DB_KEY_FILE);
        std::fs::remove_file(&db_path).unwrap();
        kin_identity::DbKey::generate()
            .save_sealed(&db_path, b"terceira senha", KdfParams::MIN)
            .unwrap();
        let before = key_bytes(dir.path());
        assert!(change(dir.path()).is_err());
        assert_eq!(key_bytes(dir.path()), before);
    }

    /// Queda no meio: o `device.key` já está na senha nova, o resto na velha. Repetir termina o serviço.
    #[test]
    fn repeating_the_change_after_an_interruption_finishes_it() {
        let dir = tempfile::tempdir().unwrap();
        let id = master_dir(dir.path());
        let db_before = db_key_bytes(dir.path(), PASS);
        kin_identity::rekey_file(
            &dir.path().join("device.key"),
            PASS,
            NEW_PASS,
            KdfParams::MIN,
        )
        .unwrap();

        let changed = change(dir.path()).unwrap();

        assert_eq!(changed, ["identity.key", DB_KEY_FILE]);
        let (loaded, _) = load(dir.path(), Some(NEW_PASS), false, KdfParams::MIN).unwrap();
        assert_eq!(loaded.id(), id);
        assert_eq!(db_key_bytes(dir.path(), NEW_PASS), db_before);
        // Uma terceira vez não encontra nada para trocar nem grava.
        let before = key_bytes(dir.path());
        assert!(change(dir.path()).unwrap().is_empty());
        assert_eq!(key_bytes(dir.path()), before);
    }

    #[test]
    fn a_plain_key_file_refuses_the_change_and_points_to_protect() {
        let dir = tempfile::tempdir().unwrap();
        make_plain(dir.path());
        let before = key_bytes(dir.path());
        let err = change(dir.path()).unwrap_err().to_string();
        assert!(err.contains("--protect"), "{err}");
        assert_eq!(key_bytes(dir.path()), before);
    }

    #[test]
    fn an_empty_or_equal_new_passphrase_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let before = key_bytes(dir.path());
        assert!(change_passphrase(dir.path(), PASS, b"", KdfParams::MIN).is_err());
        assert!(change_passphrase(dir.path(), PASS, PASS, KdfParams::MIN).is_err());
        assert_eq!(key_bytes(dir.path()), before);
    }

    #[test]
    fn a_directory_without_key_files_has_nothing_to_change() {
        let dir = tempfile::tempdir().unwrap();
        assert!(change(dir.path()).is_err());
    }

    /// Link simbólico: o `rename` o trocaria por um arquivo e o alvo ficaria na senha antiga.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_key_file_refuses_the_change_and_leaves_the_target_alone() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("identity.key");
        std::fs::rename(dir.path().join("identity.key"), &target).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("identity.key")).unwrap();
        let target_before = std::fs::read(&target).unwrap();
        let others_before = key_bytes(dir.path());

        let err = change(dir.path()).unwrap_err().to_string();

        assert!(err.contains("link simbólico"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), target_before);
        assert!(
            std::fs::symlink_metadata(dir.path().join("identity.key"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(key_bytes(dir.path()), others_before);
    }

    /// Banco cifrado sem `db.key`: "senha trocada" seria falso alívio, o kin recusaria subir.
    #[test]
    fn an_encrypted_database_without_the_db_key_refuses_the_change() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let key = kin_identity::DbKey::load_with(&dir.path().join(DB_KEY_FILE), PASS).unwrap();
        let conn = kin_crypto::open_db(&dir.path().join("mls.sqlite"), Some(&key)).unwrap();
        conn.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")
            .unwrap();
        drop(conn);
        assert_eq!(
            kin_crypto::db_kind(&dir.path().join("mls.sqlite")).unwrap(),
            kin_crypto::DbKind::Encrypted
        );
        std::fs::remove_file(dir.path().join(DB_KEY_FILE)).unwrap();
        let before = key_bytes(dir.path());

        let err = change(dir.path()).unwrap_err().to_string();

        assert!(err.contains(DB_KEY_FILE), "{err}");
        assert_eq!(key_bytes(dir.path()), before);
    }

    /// Repetir depois de uma queda com OUTRA senha nova: não troca nada e diz como se recuperar.
    #[test]
    fn retrying_with_a_different_new_passphrase_explains_the_interrupted_change() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        kin_identity::rekey_file(
            &dir.path().join("identity.key"),
            PASS,
            NEW_PASS,
            KdfParams::MIN,
        )
        .unwrap();
        let before = key_bytes(dir.path());

        let err = change_passphrase(dir.path(), PASS, b"digitada errado", KdfParams::MIN)
            .unwrap_err()
            .to_string();

        assert!(err.contains("MESMA senha nova"), "{err}");
        assert_eq!(key_bytes(dir.path()), before);
    }

    // ---- primeiro uso do device.key com outro processo chegando antes (P31 (h)) ----

    /// Roda `load_or_create_device_with` e, entre a checagem e a gravação, deixa `winner` gravar o arquivo.
    fn create_losing_the_race(
        path: &Path,
        passphrase: Option<&[u8]>,
        winner: impl FnOnce(&Path),
    ) -> Result<DeviceKey, Box<dyn std::error::Error>> {
        load_or_create_device_with(path, passphrase, KdfParams::MIN, || winner(path))
    }

    #[test]
    fn a_sealed_device_key_created_meanwhile_is_loaded_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        let got = create_losing_the_race(&path, Some(PASS), |p| {
            first.save_sealed(p, PASS, KdfParams::MIN).unwrap();
        });
        let on_disk = std::fs::read(&path).unwrap();
        let got = got.expect("quem perde a corrida carrega o arquivo do vencedor");
        assert_eq!(got.peer_id(), first.peer_id());
        assert_eq!(
            DeviceKey::load_with(&path, Some(PASS)).unwrap().peer_id(),
            first.peer_id()
        );
        assert!(is_sealed(&on_disk));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_plain_device_key_created_meanwhile_is_loaded_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        let got = create_losing_the_race(&path, None, |p| {
            crate::write_private(p, &first.to_bytes().unwrap()).unwrap();
        });
        let got = got.expect("quem perde a corrida carrega o arquivo do vencedor");
        assert_eq!(got.peer_id(), first.peer_id());
        assert_eq!(
            DeviceKey::load_with(&path, None).unwrap().peer_id(),
            first.peer_id()
        );
    }

    #[test]
    fn a_device_key_created_meanwhile_with_another_passphrase_fails_and_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        let got = create_losing_the_race(&path, Some(PASS), |p| {
            first
                .save_sealed(p, b"outra senha", KdfParams::MIN)
                .unwrap();
        });
        assert!(
            got.is_err(),
            "senha diferente não abre o arquivo do vencedor"
        );
        assert_eq!(
            DeviceKey::load_with(&path, Some(b"outra senha"))
                .unwrap()
                .peer_id(),
            first.peer_id()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// Publica `path` vazio (como o `create_new` do `write_private`) e o completa depois de 20 ms.
    fn publish_empty_then_fill(path: &Path, bytes: Vec<u8>) -> std::thread::JoinHandle<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        let path = path.to_path_buf();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::write(path, bytes).unwrap();
        })
    }

    #[test]
    fn a_plain_device_key_still_being_written_is_waited_for_when_it_already_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        let writer = publish_empty_then_fill(&path, first.to_bytes().unwrap());
        let got = load_or_create_device_with(&path, None, KdfParams::MIN, || {
            panic!("o arquivo existia: não há corrida")
        })
        .expect("espera o vencedor terminar de gravar");
        writer.join().unwrap();
        assert_eq!(got.peer_id(), first.peer_id());
    }

    #[test]
    fn a_plain_device_key_still_being_written_is_waited_for_after_losing_the_race() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        let mut writer = None;
        let got = create_losing_the_race(&path, None, |p| {
            writer = Some(publish_empty_then_fill(p, first.to_bytes().unwrap()));
        })
        .expect("espera o vencedor terminar de gravar");
        writer.unwrap().join().unwrap();
        assert_eq!(got.peer_id(), first.peer_id());
    }

    #[test]
    fn a_locked_directory_on_sealed_creation_explains_the_cause_and_creates_nothing() {
        // Cobre o ramo da mensagem pelo `PermissionDenied` da criação do temporário; o `hard_link` que
        // falha de verdade (FAT, FUSE) não é exercitado aqui (ver `sealed_creation_failure_*`).
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::File::create(locked.join("probe")).is_ok() {
            eprintln!("PULADO: root ignora o modo do diretório, o cenário não existe aqui");
            return;
        }
        let path = locked.join("device.key");
        let err = match load_or_create_device_with(&path, Some(PASS), KdfParams::MIN, || {}) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("sem permissão de escrita não cria"),
        };
        // Sem senha a criação não usa hard link: o texto do hard link não pode aparecer.
        let plain_err = match load_or_create_device_with(&path, None, KdfParams::MIN, || {}) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("sem permissão de escrita não cria"),
        };
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("hard link"), "{err}");
        assert!(err.contains("device.key"), "{err}");
        assert!(!plain_err.contains("hard link"), "{plain_err}");
        assert_eq!(std::fs::read_dir(&locked).unwrap().count(), 0);
    }

    #[test]
    fn sealed_creation_failure_names_each_cause_and_only_applies_with_a_passphrase() {
        use std::io::{Error as IoError, ErrorKind};
        let path = Path::new("/dados/device.key");
        let denied = IoError::from(ErrorKind::PermissionDenied);
        let unsupported = IoError::from(ErrorKind::Unsupported);
        let other = IoError::from(ErrorKind::StorageFull);

        let on_denied = sealed_creation_failure(path, &denied, Some(PASS)).expect("negado");
        assert!(on_denied.contains("/dados/device.key"), "{on_denied}");
        assert!(on_denied.contains("permissão de escrita"), "{on_denied}");
        assert!(on_denied.contains("hard link"), "{on_denied}");

        let on_unsupported =
            sealed_creation_failure(path, &unsupported, Some(PASS)).expect("sem suporte");
        assert!(on_unsupported.contains("hard link"), "{on_unsupported}");
        assert!(
            !on_unsupported.contains("permissão de escrita"),
            "{on_unsupported}"
        );

        assert_eq!(sealed_creation_failure(path, &denied, None), None);
        assert_eq!(sealed_creation_failure(path, &unsupported, None), None);
        assert_eq!(sealed_creation_failure(path, &other, Some(PASS)), None);
    }

    #[test]
    fn only_an_incomplete_device_key_is_retried() {
        use kin_identity::Error as E;
        let pause = std::time::Duration::ZERO;
        let calls = |make: fn() -> E, attempts: u32| {
            let mut n = 0;
            let result = retry_while_incomplete(
                || {
                    n += 1;
                    Err::<DeviceKey, E>(make())
                },
                device_key_is_incomplete,
                attempts,
                pause,
            );
            (n, result.is_err())
        };
        assert_eq!(calls(|| E::InvalidDeviceKey, 20), (20, true));
        assert_eq!(calls(|| E::WrongPassphraseOrCorrupt, 20), (1, true));
        assert_eq!(calls(|| E::PassphraseRequired, 20), (1, true));
        assert_eq!(calls(|| E::PlainFileWhereSealedExpected, 20), (1, true));
    }

    #[test]
    fn an_incomplete_device_key_that_completes_is_returned_without_waiting_longer() {
        let key = DeviceKey::generate();
        let peer = key.peer_id();
        let mut key = Some(key);
        let mut n = 0;
        let got = retry_while_incomplete(
            || {
                n += 1;
                if n < 3 {
                    Err(kin_identity::Error::InvalidDeviceKey)
                } else {
                    Ok(key.take().unwrap())
                }
            },
            device_key_is_incomplete,
            20,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert_eq!((n, got.peer_id()), (3, peer));
    }

    #[test]
    fn an_existing_device_key_is_loaded_without_creating_anything() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        first.save_sealed(&path, PASS, KdfParams::MIN).unwrap();
        let before = std::fs::read(&path).unwrap();
        let got = load_or_create_device_with(&path, Some(PASS), KdfParams::MIN, || {
            panic!("o arquivo existia: não há corrida")
        })
        .unwrap();
        assert_eq!(got.peer_id(), first.peer_id());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    // ---- primeiro uso do identity.key (modo mestra) com outro processo chegando antes (P31 (h1)) ----

    /// Roda `load_or_create_master_with` e, entre a checagem e a gravação, deixa `winner` gravar o arquivo.
    fn master_losing_the_race(
        path: &Path,
        passphrase: Option<&[u8]>,
        winner: impl FnOnce(&Path),
    ) -> Result<StandaloneIdentity, Box<dyn std::error::Error>> {
        load_or_create_master_with(path, passphrase, KdfParams::MIN, || winner(path))
    }

    #[test]
    fn a_sealed_master_key_created_meanwhile_is_loaded_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        let got = master_losing_the_race(&path, Some(PASS), |p| {
            first.save_sealed(p, PASS, KdfParams::MIN).unwrap();
        });
        let on_disk = std::fs::read(&path).unwrap();
        let got = got.expect("quem perde a corrida carrega o arquivo do vencedor");
        assert_eq!(got.id(), first.id());
        assert_eq!(
            StandaloneIdentity::load_with(&path, Some(PASS))
                .unwrap()
                .id(),
            first.id()
        );
        assert!(is_sealed(&on_disk));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_plain_master_key_created_meanwhile_is_loaded_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        let got = master_losing_the_race(&path, None, |p| {
            crate::write_private(p, &first.to_bytes().unwrap()).unwrap();
        });
        let got = got.expect("quem perde a corrida carrega o arquivo do vencedor");
        assert_eq!(got.id(), first.id());
        assert_eq!(
            StandaloneIdentity::load_with(&path, None).unwrap().id(),
            first.id()
        );
    }

    #[test]
    fn a_master_key_created_meanwhile_with_another_passphrase_fails_and_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        let got = master_losing_the_race(&path, Some(PASS), |p| {
            first
                .save_sealed(p, b"outra senha", KdfParams::MIN)
                .unwrap();
        });
        match got {
            Err(e) => assert!(
                matches!(
                    e.downcast_ref::<Error>(),
                    Some(Error::WrongPassphraseOrCorrupt)
                ),
                "{e}"
            ),
            Ok(_) => panic!("senha diferente não abre o arquivo do vencedor"),
        }
        assert_eq!(
            StandaloneIdentity::load_with(&path, Some(b"outra senha"))
                .unwrap()
                .id(),
            first.id()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_plain_master_key_still_being_written_is_waited_for_when_it_already_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        let writer = publish_empty_then_fill(&path, first.to_bytes().unwrap());
        let got = load_or_create_master_with(&path, None, KdfParams::MIN, || {
            panic!("o arquivo existia: não há corrida")
        })
        .expect("espera o vencedor terminar de gravar");
        writer.join().unwrap();
        assert_eq!(got.id(), first.id());
    }

    #[test]
    fn a_plain_master_key_still_being_written_is_waited_for_after_losing_the_race() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        let mut writer = None;
        let got = master_losing_the_race(&path, None, |p| {
            writer = Some(publish_empty_then_fill(p, first.to_bytes().unwrap()));
        })
        .expect("espera o vencedor terminar de gravar");
        writer.unwrap().join().unwrap();
        assert_eq!(got.id(), first.id());
    }

    #[test]
    fn a_locked_directory_on_sealed_master_creation_explains_the_cause_and_creates_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::File::create(locked.join("probe")).is_ok() {
            eprintln!("PULADO: root ignora o modo do diretório, o cenário não existe aqui");
            return;
        }
        let path = locked.join("identity.key");
        let err = match load_or_create_master_with(&path, Some(PASS), KdfParams::MIN, || {}) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("sem permissão de escrita não cria"),
        };
        let plain_err = match load_or_create_master_with(&path, None, KdfParams::MIN, || {}) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("sem permissão de escrita não cria"),
        };
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.contains("hard link"), "{err}");
        assert!(err.contains("identity.key é criado"), "{err}");
        assert!(!err.contains("device.key"), "{err}");
        assert!(!plain_err.contains("hard link"), "{plain_err}");
        assert_eq!(std::fs::read_dir(&locked).unwrap().count(), 0);
    }

    #[test]
    fn the_creation_failure_text_names_the_file_it_was_given() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let text = sealed_creation_failure(Path::new("/dados/identity.key"), &denied, Some(PASS))
            .expect("negado");
        assert!(
            text.contains("identity.key é criado por hard link"),
            "{text}"
        );
        assert!(!text.contains("device.key"), "{text}");

        let text = sealed_creation_failure(Path::new("/dados/device.key"), &denied, Some(PASS))
            .expect("negado");
        assert!(text.contains("device.key é criado por hard link"), "{text}");
        assert!(!text.contains("identity.key"), "{text}");
    }

    #[test]
    fn a_dangling_symlink_as_a_key_file_fails_with_the_path_and_creates_nothing() {
        // O pai do alvo existe: código que seguisse o link criaria o alvo, e o teste cairia.
        for name in ["identity.key", "device.key"] {
            for passphrase in [Some(PASS), None] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join(name);
                let mounted = dir.path().join("volume-desmontado");
                std::fs::create_dir(&mounted).unwrap();
                let target = mounted.join(name);
                std::os::unix::fs::symlink(&target, &path).unwrap();
                let err = if name == "identity.key" {
                    load_or_create_master_with(&path, passphrase, KdfParams::MIN, || {}).err()
                } else {
                    load_or_create_device_with(&path, passphrase, KdfParams::MIN, || {}).err()
                };
                let err = err
                    .expect("symlink pendurado não gera chave nova")
                    .to_string();
                assert!(err.contains("não foi possível abrir"), "{name}: {err}");
                assert!(err.contains(name), "{name}: {err}");
                assert!(err.contains("symlink pendurado"), "{name}: {err}");
                assert!(
                    std::fs::symlink_metadata(&path)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{name}: o symlink continua no lugar"
                );
                assert!(!target.exists(), "{name}: nada criado no alvo");
                assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "{name}");
            }
        }
    }

    #[test]
    fn an_io_error_that_is_not_not_found_keeps_its_own_text() {
        for name in ["identity.key", "device.key"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            let err = if name == "identity.key" {
                load_or_create_master_with(&path, None, KdfParams::MIN, || {}).err()
            } else {
                load_or_create_device_with(&path, None, KdfParams::MIN, || {}).err()
            };
            let err = err
                .expect("diretório no lugar da chave não abre")
                .to_string();
            assert!(!err.contains("symlink pendurado"), "{name}: {err}");
            assert!(!err.contains("não foi possível abrir"), "{name}: {err}");
        }
    }

    #[test]
    fn only_an_incomplete_master_key_is_retried() {
        use kin_identity::Error as E;
        let decoding = || match StandaloneIdentity::from_bytes(&[]) {
            Err(e) => e,
            Ok(_) => unreachable!("arquivo vazio não é uma mestra"),
        };
        assert!(matches!(decoding(), E::Decoding(_)), "premissa do cenário");
        let calls = |make: &dyn Fn() -> E| {
            let mut n = 0;
            let result = retry_while_incomplete(
                || {
                    n += 1;
                    Err::<(), E>(make())
                },
                master_key_is_incomplete,
                20,
                std::time::Duration::ZERO,
            );
            (n, result.is_err())
        };
        assert_eq!(calls(&decoding), (20, true));
        assert_eq!(calls(&|| E::InvalidDeviceKey), (1, true));
        assert_eq!(calls(&|| E::WrongPassphraseOrCorrupt), (1, true));
        assert_eq!(calls(&|| E::PassphraseRequired), (1, true));
        assert_eq!(calls(&|| E::PlainFileWhereSealedExpected), (1, true));
    }

    #[test]
    fn a_device_key_error_is_not_incomplete_for_the_master_and_the_other_way_round() {
        use kin_identity::Error as E;
        let decoding = match StandaloneIdentity::from_bytes(&[]) {
            Err(e) => e,
            Ok(_) => unreachable!("arquivo vazio não é uma mestra"),
        };
        assert!(master_key_is_incomplete(&decoding));
        assert!(!device_key_is_incomplete(&decoding));
        assert!(device_key_is_incomplete(&E::InvalidDeviceKey));
        assert!(!master_key_is_incomplete(&E::InvalidDeviceKey));
    }

    #[test]
    fn an_existing_master_key_is_loaded_without_creating_anything() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let first = StandaloneIdentity::generate();
        first.save_sealed(&path, PASS, KdfParams::MIN).unwrap();
        let before = std::fs::read(&path).unwrap();
        let got = load_or_create_master_with(&path, Some(PASS), KdfParams::MIN, || {
            panic!("o arquivo existia: não há corrida")
        })
        .unwrap();
        assert_eq!(got.id(), first.id());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    // ---- o relay abre só o device.key (P31 (g)) ----

    fn relay_load(dir: &Path) -> Result<DeviceKey, Box<dyn std::error::Error>> {
        load_device_only(dir, Some(PASS), false, KdfParams::MIN)
    }

    fn relay_error(dir: &Path) -> String {
        relay_load(dir)
            .err()
            .expect("o relay devia recusar")
            .to_string()
    }

    /// Um diretório de chat de verdade (mestra e device), criado pelo caminho normal.
    fn chat_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        dir
    }

    #[test]
    fn the_relay_in_a_new_directory_creates_only_the_device_key() {
        let dir = tempfile::tempdir().unwrap();

        relay_load(dir.path()).unwrap();

        assert_eq!(names(dir.path()), ["device.key"], "criou mais que o device");
        assert!(kin_identity::key_file_is_sealed(&dev_path(dir.path())).unwrap());
    }

    #[test]
    fn the_relay_in_a_new_directory_without_a_passphrase_creates_only_a_plain_device_key() {
        let dir = tempfile::tempdir().unwrap();

        load_device_only(dir.path(), None, false, KdfParams::MIN).unwrap();

        assert_eq!(names(dir.path()), ["device.key"], "criou mais que o device");
        assert!(!kin_identity::key_file_is_sealed(&dev_path(dir.path())).unwrap());
    }

    #[test]
    fn the_relay_in_a_chat_directory_returns_the_chats_device_key_and_touches_nothing() {
        let dir = chat_dir();
        let (_, chat_device) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
        let before = [
            std::fs::read(id_path(dir.path())).unwrap(),
            std::fs::read(dev_path(dir.path())).unwrap(),
        ];

        let relay = relay_load(dir.path()).unwrap();

        assert_eq!(relay.peer_id(), chat_device.peer_id());
        assert_eq!(
            [
                std::fs::read(id_path(dir.path())).unwrap(),
                std::fs::read(dev_path(dir.path())).unwrap(),
            ],
            before
        );
    }

    /// O contrato novo: a mestra não é aberta. Selada com outra senha, ela abriria o chat com erro; o relay
    /// só precisa do `device.key` e sobe.
    #[test]
    fn the_relay_does_not_open_the_master_key() {
        let dir = chat_dir();
        std::fs::remove_file(id_path(dir.path())).unwrap();
        StandaloneIdentity::generate()
            .save_sealed(&id_path(dir.path()), b"outra senha", KdfParams::MIN)
            .unwrap();
        let before = std::fs::read(id_path(dir.path())).unwrap();
        assert!(
            load(dir.path(), Some(PASS), false, KdfParams::MIN).is_err(),
            "premissa: o chat não abre esta mestra"
        );

        relay_load(dir.path()).unwrap();

        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), before);
    }

    #[test]
    fn the_relay_with_the_wrong_passphrase_fails_on_the_device_key_and_changes_nothing() {
        let dir = chat_dir();
        let before = names(dir.path());
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        let err = load_device_only(dir.path(), Some(b"errada"), false, KdfParams::MIN)
            .err()
            .expect("aceitou a senha errada");

        assert!(matches!(
            err.downcast_ref::<Error>(),
            Some(Error::WrongPassphraseOrCorrupt)
        ));
        assert_eq!(names(dir.path()), before);
        assert_eq!(std::fs::read(dev_path(dir.path())).unwrap(), device_before);
    }

    /// Sem `device.key` o relay não confere a senha contra a mestra, então não cria o device: poderia
    /// deixar o diretório com duas senhas.
    #[test]
    fn the_relay_refuses_to_create_a_device_key_next_to_a_master_key() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save_sealed(&id_path(dir.path()), PASS, KdfParams::MIN)
            .unwrap();
        let before = names(dir.path());

        let message = relay_error(dir.path());

        for needle in ["identity.key", "device.key", "abra o kin"] {
            assert!(message.contains(needle), "falta {needle}: {message}");
        }
        assert_eq!(names(dir.path()), before, "criou o device.key");
    }

    #[test]
    fn the_relay_refuses_to_create_a_device_key_next_to_an_authority_key() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        assert!(!dev_path(&primary).exists());
        let before = names(&primary);

        let message = relay_error(&primary);

        for needle in ["authority.key", "device.key", "abra o kin"] {
            assert!(message.contains(needle), "falta {needle}: {message}");
        }
        assert_eq!(names(&primary), before, "criou o device.key");
    }

    /// A autoridade também não é aberta: ilegível, o relay do primário sobe com o `device.key` que existe.
    #[test]
    fn the_relay_does_not_open_the_authority_key() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let (_, chat_device) = primary_load(&primary).unwrap();
        let authority = primary.join(AUTHORITY_KEY_FILE);
        std::fs::write(&authority, b"isto nao e uma autoridade").unwrap();
        assert!(primary_load(&primary).is_err(), "premissa: o chat recusa");

        let relay = relay_load(&primary).unwrap();

        assert_eq!(relay.peer_id(), chat_device.peer_id());
        assert_eq!(
            std::fs::read(&authority).unwrap(),
            b"isto nao e uma autoridade"
        );
    }

    #[test]
    fn the_relay_in_a_paired_directory_returns_the_device_key_and_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        let (_, chat_device) = paired_load(&dir).unwrap();
        let before = names(&dir);

        let relay = relay_load(&dir).unwrap();

        assert_eq!(relay.peer_id(), chat_device.peer_id());
        assert_eq!(names(&dir), before);
    }

    #[test]
    fn the_relay_in_a_paired_directory_without_a_device_key_refuses_and_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (dir, _, _) = paired_dir(root.path());
        std::fs::remove_file(dev_path(&dir)).unwrap();
        let before = names(&dir);

        let message = relay_error(&dir);

        assert!(
            message.contains("device pareado sem device.key"),
            "{message}"
        );
        assert_eq!(names(&dir), before, "criou o device.key");
    }

    #[test]
    fn the_relay_keeps_the_refusals_of_the_chat() {
        // Mestra e autoridade juntas.
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        StandaloneIdentity::generate()
            .save_sealed(&id_path(&primary), PASS, KdfParams::MIN)
            .unwrap();
        // Mestra num diretório pareado.
        let paired_root = tempfile::tempdir().unwrap();
        let (paired, _, _) = paired_dir(paired_root.path());
        StandaloneIdentity::generate()
            .save_sealed(&id_path(&paired), PASS, KdfParams::MIN)
            .unwrap();
        // Estado sem nenhuma identidade.
        let stateless = tempfile::tempdir().unwrap();
        std::fs::write(stateless.path().join("mls.sqlite"), b"").unwrap();

        let accepted: Vec<&Path> = [primary.as_path(), paired.as_path(), stateless.path()]
            .into_iter()
            .filter(|dir| relay_load(dir).is_ok())
            .collect();

        assert!(accepted.is_empty(), "o relay aceitou {accepted:?}");
        assert!(!dev_path(&primary).exists(), "criou o device.key");
        assert!(!dev_path(stateless.path()).exists(), "criou o device.key");
    }

    /// P31 (f8): o relay deixa o diretório só com o `device.key` (P31 g), mas o chat não adota mais esse
    /// diretório para criar uma mestra (antes criava, com ou sem a senha certa).
    #[test]
    fn a_chat_after_a_relay_refuses_instead_of_creating_a_master() {
        let dir = tempfile::tempdir().unwrap();
        relay_load(dir.path()).unwrap();
        let before = names(dir.path());
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        for pass in [Some(PASS), Some(b"outra senha"), None] {
            let err = load(dir.path(), pass, false, KdfParams::MIN)
                .err()
                .expect("o chat devia recusar");
            assert_eq!(err.to_string(), MISSING_MASTER_TEXT);
            assert!(
                err.downcast_ref::<IdentityCreationRefused>().is_some(),
                "variante errada: {err:?}"
            );
            assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
            assert_eq!(names(dir.path()), before, "criou ou apagou arquivo");
            assert_eq!(std::fs::read(dev_path(dir.path())).unwrap(), device_before);
        }
    }

    /// O relay continua abrindo o próprio diretório só com o `device.key` (a recusa nova é só do chat).
    #[test]
    fn the_relay_reopens_a_directory_with_only_the_device_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = relay_load(dir.path()).unwrap();
        let before = names(dir.path());

        let second = relay_load(dir.path()).unwrap();

        assert_eq!(second.peer_id(), first.peer_id());
        assert_eq!(names(dir.path()), before, "criou ou apagou arquivo");
        assert!(!id_path(dir.path()).exists(), "gerou uma mestra");
    }

    /// Sem senha não há o que conferir: a recusa de criar o `device.key` vale só com senha (achado da
    /// revisão do #677). Um `device.key` em claro ao lado de uma mestra em claro é inofensivo.
    #[test]
    fn the_relay_without_a_passphrase_creates_a_plain_device_key_next_to_a_plain_master() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&id_path(dir.path()))
            .unwrap();
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();

        load_device_only(dir.path(), None, false, KdfParams::MIN).unwrap();

        assert!(!kin_identity::key_file_is_sealed(&dev_path(dir.path())).unwrap());
        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), identity_before);
    }

    /// A recusa vem ANTES do `--protect`: o relay que recusa não sela a mestra em claro.
    #[test]
    fn the_relay_with_protect_refuses_before_sealing_the_plain_master_key() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&id_path(dir.path()))
            .unwrap();
        let before = std::fs::read(id_path(dir.path())).unwrap();

        let err = load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("o relay devia recusar");
        assert!(
            err.downcast_ref::<DeviceCreationRefused>().is_some(),
            "recusou por outro motivo: {err}"
        );

        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), before);
        assert!(!kin_identity::key_file_is_sealed(&id_path(dir.path())).unwrap());
        assert!(!dev_path(dir.path()).exists(), "criou o device.key");
    }

    /// `--protect` no relay segue selando o que está em claro (identidade e device), sem abrir a mestra.
    #[test]
    fn the_relay_with_protect_seals_the_plain_master_and_device_keys() {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path(), None, false, KdfParams::MIN).unwrap();

        load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();

        for path in [id_path(dir.path()), dev_path(dir.path())] {
            assert!(kin_identity::key_file_is_sealed(&path).unwrap(), "{path:?}");
        }
    }

    // ---- P31 (f) e (g1): `--protect` confere a senha contra um arquivo irmão já selado ANTES de regravar ----

    const OTHER_PASS: &[u8] = b"a outra senha";

    /// Mestra selada com `PASS` e `device.key` em claro: um diretório misto (de uma versão antiga ou de um
    /// backup misturado; o `--protect` atual sela o `device.key` primeiro).
    fn sealed_master_plain_device(dir: &Path) {
        StandaloneIdentity::generate()
            .save_sealed(&id_path(dir), PASS, KdfParams::MIN)
            .unwrap();
        std::fs::write(dev_path(dir), DeviceKey::generate().to_bytes().unwrap()).unwrap();
    }

    /// O espelho: `device.key` selado com `PASS` e mestra em claro.
    fn plain_master_sealed_device(dir: &Path) {
        StandaloneIdentity::generate().save(&id_path(dir)).unwrap();
        std::fs::write(dev_path(dir), DeviceKey::generate().to_bytes().unwrap()).unwrap();
        DeviceKey::protect(&dev_path(dir), PASS, KdfParams::MIN).unwrap();
    }

    /// A causa raiz é a senha errada (o erro pode vir embrulhado com o nome do arquivo, P31 f3).
    fn assert_wrong_passphrase(err: &(dyn std::error::Error + 'static)) {
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(err);
        let mut found = false;
        while let Some(e) = cause {
            found |= matches!(
                e.downcast_ref::<Error>(),
                Some(Error::WrongPassphraseOrCorrupt)
            );
            cause = e.source();
        }
        assert!(found, "recusou por outro motivo: {err}");
    }

    /// Mensagem de erro do `load` (chat) com `--protect`, ou do relay.
    fn protect_error(dir: &Path, pass: &[u8], relay: bool) -> Box<dyn std::error::Error> {
        let result = if relay {
            load_device_only(dir, Some(pass), true, KdfParams::MIN).map(|_| ())
        } else {
            load(dir, Some(pass), true, KdfParams::MIN).map(|_| ())
        };
        result.expect_err("o --protect devia recusar")
    }

    /// Os bytes do arquivo em claro não mudam: a conferência vem antes de qualquer escrita.
    fn assert_still_plain_and_equal(path: &Path, before: &[u8]) {
        assert!(
            !kin_identity::key_file_is_sealed(path).unwrap(),
            "{path:?} foi selado"
        );
        assert_eq!(std::fs::read(path).unwrap(), before, "{path:?} mudou");
    }

    #[test]
    fn protect_wrong_passphrase_keeps_the_plain_device_key_next_to_a_sealed_master() {
        let dir = tempfile::tempdir().unwrap();
        sealed_master_plain_device(dir.path());
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();

        let err = load(dir.path(), Some(OTHER_PASS), true, KdfParams::MIN)
            .err()
            .expect("aceitou a senha errada");

        assert_wrong_passphrase(err.as_ref());
        assert_still_plain_and_equal(&dev_path(dir.path()), &device_before);
        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), identity_before);
    }

    #[test]
    fn protect_wrong_passphrase_keeps_the_plain_master_next_to_a_sealed_device_key() {
        let dir = tempfile::tempdir().unwrap();
        plain_master_sealed_device(dir.path());
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        let err = load(dir.path(), Some(OTHER_PASS), true, KdfParams::MIN)
            .err()
            .expect("aceitou a senha errada");

        assert_wrong_passphrase(err.as_ref());
        assert_still_plain_and_equal(&id_path(dir.path()), &identity_before);
        assert_eq!(std::fs::read(dev_path(dir.path())).unwrap(), device_before);
    }

    #[test]
    fn protect_wrong_passphrase_keeps_the_plain_device_key_next_to_a_sealed_authority() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(&primary)).unwrap();
        let authority_before = std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap();

        let err = load(&primary, Some(OTHER_PASS), true, KdfParams::MIN)
            .err()
            .expect("aceitou a senha errada");

        assert_wrong_passphrase(err.as_ref());
        assert_still_plain_and_equal(&dev_path(&primary), &device_before);
        assert_eq!(
            std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap(),
            authority_before
        );
    }

    /// O relay não abre a mestra, então não tem como conferir a senha antes de selar o `device.key` em claro:
    /// recusa em vez de arriscar o diretório com duas senhas, e diz o que fazer.
    #[test]
    fn the_relay_with_protect_refuses_a_plain_device_key_next_to_a_sealed_master() {
        let dir = tempfile::tempdir().unwrap();
        sealed_master_plain_device(dir.path());
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();

        let message = load_device_only(dir.path(), Some(OTHER_PASS), true, KdfParams::MIN)
            .err()
            .expect("o relay selou o device.key sem conferir a senha")
            .to_string();

        for needle in [
            "identity.key",
            "device.key",
            "sem --serve-relay",
            "--protect",
        ] {
            assert!(message.contains(needle), "falta {needle}: {message}");
        }
        assert_still_plain_and_equal(&dev_path(dir.path()), &device_before);
        assert_eq!(std::fs::read(id_path(dir.path())).unwrap(), identity_before);
    }

    /// Mesmo com a senha certa: o relay não a confere, então a recusa não depende dela.
    #[test]
    fn the_relay_with_protect_refuses_a_plain_device_key_next_to_a_sealed_authority() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(&primary)).unwrap();
        let authority_before = std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap();

        let message = load_device_only(&primary, Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("o relay selou o device.key sem conferir a senha")
            .to_string();

        for needle in [
            "authority.key",
            "device.key",
            "sem --serve-relay",
            "--protect",
        ] {
            assert!(message.contains(needle), "falta {needle}: {message}");
        }
        assert_still_plain_and_equal(&dev_path(&primary), &device_before);
        assert_eq!(
            std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap(),
            authority_before
        );
    }

    /// Caracterização do chat (o teste do relay que fixava isto foi removido): com a senha certa o `--protect`
    /// do primário abre a autoridade selada, sela o `device.key` e deixa a autoridade igual.
    #[test]
    fn protect_with_the_right_passphrase_seals_the_plain_device_key_of_a_primary() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let authority_before = std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap();

        load(&primary, Some(PASS), true, KdfParams::MIN).unwrap();

        assert!(kin_identity::key_file_is_sealed(&dev_path(&primary)).unwrap());
        assert_eq!(
            std::fs::read(primary.join(AUTHORITY_KEY_FILE)).unwrap(),
            authority_before
        );
        DeviceKey::load_with(&dev_path(&primary), Some(PASS)).unwrap();
    }

    /// O `--protect` valida o conteúdo em claro de TODOS os arquivos antes do 1º selo: uma mestra inválida
    /// (truncada, vazia) não pode deixar o `device.key` selado com a senha de um comando que falhou.
    #[test]
    fn protect_with_an_invalid_plain_master_seals_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let garbage = b"isto nao e uma mestra".to_vec();
        std::fs::write(id_path(dir.path()), &garbage).unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        load(dir.path(), Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("selou uma mestra inválida");

        assert_still_plain_and_equal(&dev_path(dir.path()), &device_before);
        assert_still_plain_and_equal(&id_path(dir.path()), &garbage);
    }

    #[test]
    fn protect_with_an_invalid_plain_authority_seals_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        let garbage = b"isto nao e uma autoridade".to_vec();
        std::fs::write(primary.join(AUTHORITY_KEY_FILE), &garbage).unwrap();
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(&primary)).unwrap();

        load(&primary, Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("selou uma autoridade inválida");

        assert_still_plain_and_equal(&dev_path(&primary), &device_before);
        assert_still_plain_and_equal(&primary.join(AUTHORITY_KEY_FILE), &garbage);
    }

    /// O relay usa a mesma pré-validação: mestra em claro inválida não deixa o `device.key` selado.
    #[test]
    fn the_relay_with_protect_and_an_invalid_plain_master_seals_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let garbage = b"isto nao e uma mestra".to_vec();
        std::fs::write(id_path(dir.path()), &garbage).unwrap();
        std::fs::write(
            dev_path(dir.path()),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let device_before = std::fs::read(dev_path(dir.path())).unwrap();

        load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("o relay selou com uma mestra inválida");

        assert_still_plain_and_equal(&dev_path(dir.path()), &device_before);
        assert_still_plain_and_equal(&id_path(dir.path()), &garbage);
    }

    /// O mesmo para um `device.key` inválido ao lado de uma mestra em claro válida.
    #[test]
    fn protect_with_an_invalid_plain_device_key_seals_nothing() {
        let dir = tempfile::tempdir().unwrap();
        StandaloneIdentity::generate()
            .save(&id_path(dir.path()))
            .unwrap();
        let garbage = b"isto nao e um device".to_vec();
        std::fs::write(dev_path(dir.path()), &garbage).unwrap();
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();

        load(dir.path(), Some(PASS), true, KdfParams::MIN)
            .err()
            .expect("selou com um device.key inválido");

        assert_still_plain_and_equal(&id_path(dir.path()), &identity_before);
        assert_still_plain_and_equal(&dev_path(dir.path()), &garbage);
    }

    /// P31 (f3): a recusa por senha errada diz qual arquivo selado não abriu, e que nada foi alterado nesta execução.
    #[test]
    fn the_wrong_passphrase_error_names_the_sealed_file_that_did_not_open() {
        let mut wrong = Vec::new();
        let mut check = |label: &str, message: String, file: &str| {
            // A frase inteira do ramo: a causa raiz (`WrongPassphraseOrCorrupt`) já diz "senha errada" no
            // próprio `Display`, então só "senha errada" passaria também sem o ramo de senha errada.
            let branch =
                format!("senha errada ou {file} corrompido: nada foi alterado nesta execução");
            if !message.contains(&branch) {
                wrong.push(format!("{label}: falta {branch:?}: {message}"));
            }
        };

        let dir = tempfile::tempdir().unwrap();
        sealed_master_plain_device(dir.path());
        let message = protect_error(dir.path(), OTHER_PASS, false).to_string();
        check("mestra selada", message, "identity.key");

        let dir = tempfile::tempdir().unwrap();
        plain_master_sealed_device(dir.path());
        let message = protect_error(dir.path(), OTHER_PASS, false).to_string();
        check("device.key selado", message, "device.key");

        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let message = protect_error(&primary, OTHER_PASS, false).to_string();
        check("autoridade selada", message, "authority.key");

        let dir = tempfile::tempdir().unwrap();
        plain_master_sealed_device(dir.path());
        let message = protect_error(dir.path(), OTHER_PASS, true).to_string();
        check("relay, device.key selado", message, "device.key");

        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P31 (f3): um arquivo em claro que não abre não é problema de senha: o erro o nomeia e não fala de senha.
    #[test]
    fn an_unreadable_plain_key_is_named_and_is_not_blamed_on_the_passphrase() {
        let mut wrong = Vec::new();
        for (file, empty_master) in [("identity.key", true), ("device.key", false)] {
            let dir = tempfile::tempdir().unwrap();
            if empty_master {
                std::fs::write(id_path(dir.path()), b"").unwrap();
                std::fs::write(
                    dev_path(dir.path()),
                    DeviceKey::generate().to_bytes().unwrap(),
                )
                .unwrap();
            } else {
                StandaloneIdentity::generate()
                    .save(&id_path(dir.path()))
                    .unwrap();
                std::fs::write(dev_path(dir.path()), b"").unwrap();
            }
            let message = protect_error(dir.path(), PASS, false).to_string();
            for needle in [file, "em claro", "nada foi alterado nesta execução"] {
                if !message.contains(needle) {
                    wrong.push(format!("{file}: falta {needle:?}: {message}"));
                }
            }
            if message.contains("senha errada") {
                wrong.push(format!("{file}: culpou a senha: {message}"));
            }
        }
        // A autoridade em claro e ilegível (vazia), no chat e no relay: o nome vem do arquivo, não é fixo.
        for relay in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (primary, _) = cold_init(root.path());
            std::fs::write(primary.join(AUTHORITY_KEY_FILE), b"").unwrap();
            std::fs::write(
                dev_path(&primary),
                DeviceKey::generate().to_bytes().unwrap(),
            )
            .unwrap();
            let message = protect_error(&primary, PASS, relay).to_string();
            if !message.contains("authority.key em claro não abre") {
                wrong.push(format!("autoridade (relay={relay}): {message}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P31 (f3): uma causa que não é senha (E/S) num arquivo selado não é chamada de "senha errada".
    #[test]
    fn a_sealed_file_that_fails_for_another_reason_is_not_blamed_on_the_passphrase() {
        let io = kin_identity::Error::Io(std::io::Error::other("permissão negada"));
        let message = ProtectCheckFailed {
            file: "device.key".into(),
            sealed: true,
            source: io,
        }
        .to_string();
        assert!(
            message.contains("device.key não abriu")
                && message.contains("nada foi alterado nesta execução")
                && message.contains("permissão negada")
                && !message.contains("senha errada"),
            "{message}"
        );
    }

    /// O `main` devolve o erro e o `Termination` o imprime com `Debug`: o que o usuário lê tem de ser o texto.
    #[test]
    fn the_protect_errors_print_their_text_with_debug() {
        let mut wrong = Vec::new();
        let dir = tempfile::tempdir().unwrap();
        sealed_master_plain_device(dir.path());
        let cases = [
            ("conferência", protect_error(dir.path(), OTHER_PASS, false)),
            ("relay", protect_error(dir.path(), PASS, true)),
        ];
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dev_path(dir.path()), b"x").unwrap();
        let second = seal_second(&dev_path(dir.path()), "identity.key", || {
            Err(kin_identity::Error::Io(std::io::Error::other(
                "disco cheio",
            )))
        })
        .expect_err("o 2º selo devia falhar");
        for (label, err) in cases.into_iter().chain([("2º selo", second)]) {
            let (debug, display) = (format!("{err:?}"), err.to_string());
            if debug != display {
                wrong.push(format!("{label}: Debug {debug:?} != Display {display:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P31 (f5): a recusa do relay tem tipo próprio e diz que o `device.key` está em claro.
    #[test]
    fn the_relay_refusal_has_its_own_type_and_says_the_device_key_is_plain() {
        let mut wrong = Vec::new();
        let dir = tempfile::tempdir().unwrap();
        sealed_master_plain_device(dir.path());
        let err = protect_error(dir.path(), PASS, true);
        if err.downcast_ref::<RelayProtectRefused>().is_none() {
            wrong.push(format!("mestra: não é RelayProtectRefused: {err}"));
        }
        if !err.to_string().contains("device.key em claro") {
            wrong.push(format!(
                "mestra: não diz que o device.key está em claro: {err}"
            ));
        }

        let root = tempfile::tempdir().unwrap();
        let (primary, _) = cold_init(root.path());
        std::fs::write(
            dev_path(&primary),
            DeviceKey::generate().to_bytes().unwrap(),
        )
        .unwrap();
        let err = protect_error(&primary, PASS, true);
        if err.downcast_ref::<RelayProtectRefused>().is_none() {
            wrong.push(format!("autoridade: não é RelayProtectRefused: {err}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// P31 (f3): se o 2º selo falha depois do 1º, o erro diz o que já foi selado e como terminar.
    #[test]
    fn a_failed_second_seal_says_the_first_one_is_already_sealed() {
        let fail = || {
            Err(kin_identity::Error::Io(std::io::Error::other(
                "disco cheio",
            )))
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dev_path(dir.path()), b"x").unwrap();
        let message = seal_second(&dev_path(dir.path()), "identity.key", fail)
            .expect_err("o 2º selo devia falhar")
            .to_string();

        let mut wrong = Vec::new();
        for needle in [
            "device.key já foi selado",
            "mas identity.key não",
            "disco cheio",
            "--protect de novo",
        ] {
            if !message.contains(needle) {
                wrong.push(format!("falta {needle:?}: {message}"));
            }
        }
        // Sem `device.key` não houve 1º selo: o erro segue cru e não afirma que algo foi selado.
        let empty = tempfile::tempdir().unwrap();
        let raw = seal_second(&dev_path(empty.path()), "identity.key", fail)
            .expect_err("o 2º selo devia falhar")
            .to_string();
        if raw.contains("já foi selado") || !raw.contains("disco cheio") {
            wrong.push(format!("sem device.key: {raw}"));
        }
        // Sucesso do 2º selo passa sem erro.
        if seal_second(&dev_path(dir.path()), "identity.key", || Ok(())).is_err() {
            wrong.push("o sucesso do 2º selo virou erro".into());
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// O `device.key` selado é o verificador do relay: senha errada recusa antes de selar a mestra em claro.
    #[test]
    fn the_relay_with_protect_and_the_wrong_passphrase_does_not_seal_the_plain_master() {
        let dir = tempfile::tempdir().unwrap();
        plain_master_sealed_device(dir.path());
        let identity_before = std::fs::read(id_path(dir.path())).unwrap();

        let err = load_device_only(dir.path(), Some(OTHER_PASS), true, KdfParams::MIN)
            .err()
            .expect("aceitou a senha errada");

        assert_wrong_passphrase(err.as_ref());
        assert_still_plain_and_equal(&id_path(dir.path()), &identity_before);
    }

    /// Caracterização (verde de primeira): com a senha certa o relay segue selando a mestra em claro.
    #[test]
    fn the_relay_with_protect_and_the_right_passphrase_seals_the_plain_master() {
        let dir = tempfile::tempdir().unwrap();
        plain_master_sealed_device(dir.path());

        load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();

        assert!(kin_identity::key_file_is_sealed(&id_path(dir.path())).unwrap());
        assert!(kin_identity::key_file_is_sealed(&dev_path(dir.path())).unwrap());
    }

    // ---- P31 (f): `--protect` confere o par `authority.key`/`authority.cert` ANTES de selar ----

    /// Primário em claro e válido: `authority.key`, `authority.cert` e `device.key`. Devolve a mestra.
    fn plain_primary(dir: &Path) -> StandaloneIdentity {
        let master = StandaloneIdentity::generate();
        let key = kin_identity::AuthorityKey::generate();
        let chain = master.certify_authority(&key.public_key(), 1).unwrap();
        std::fs::write(dir.join(AUTHORITY_KEY_FILE), key.to_bytes().unwrap()).unwrap();
        std::fs::write(dir.join(AUTHORITY_CERT_FILE), chain.to_bytes()).unwrap();
        std::fs::write(dev_path(dir), DeviceKey::generate().to_bytes().unwrap()).unwrap();
        master
    }

    /// Troca o `authority.key` por outro em claro: o `authority.cert` deixa de ser o dele.
    fn replace_authority_key(dir: &Path) {
        let other = kin_identity::AuthorityKey::generate();
        std::fs::write(dir.join(AUTHORITY_KEY_FILE), other.to_bytes().unwrap()).unwrap();
    }

    fn invalid_pair_message(reason: Error) -> String {
        format!(
            "authority.key e authority.cert não formam um par válido ({reason}): nada foi alterado nesta execução; restaure os dois arquivos da mesma cópia"
        )
    }

    /// O `--protect` recusa com `expected` e não muda um byte de nenhum dos três arquivos.
    fn assert_protect_refuses_untouched(dir: &Path, pass: &[u8], relay: bool, expected: &str) {
        let paths = [
            dir.join(AUTHORITY_KEY_FILE),
            dir.join(AUTHORITY_CERT_FILE),
            dev_path(dir),
        ];
        let before: Vec<Vec<u8>> = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();

        let err = protect_error(dir, pass, relay);

        for (path, bytes) in paths.iter().zip(&before) {
            assert_eq!(
                &std::fs::read(path).unwrap(),
                bytes,
                "{path:?} mudou: {err}"
            );
        }
        assert_eq!(err.to_string(), expected);
        assert_eq!(format!("{err:?}"), expected);
    }

    #[test]
    fn protect_refuses_a_certificate_for_another_authority_key_before_sealing() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        replace_authority_key(dir.path());

        let expected = invalid_pair_message(Error::AuthorityKeyMismatch);
        assert_protect_refuses_untouched(dir.path(), PASS, false, &expected);
    }

    #[test]
    fn protect_refuses_a_bad_pair_without_sealing_the_authority_next_to_a_sealed_device() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        replace_authority_key(dir.path());
        DeviceKey::protect(&dev_path(dir.path()), PASS, KdfParams::MIN).unwrap();

        let expected = invalid_pair_message(Error::AuthorityKeyMismatch);
        assert_protect_refuses_untouched(dir.path(), PASS, false, &expected);
    }

    #[test]
    fn protect_refuses_a_bad_pair_without_sealing_the_device_next_to_a_sealed_authority() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        kin_identity::AuthorityKey::generate()
            .save_sealed(&dir.path().join(AUTHORITY_KEY_FILE), PASS, KdfParams::MIN)
            .unwrap();

        let expected = invalid_pair_message(Error::AuthorityKeyMismatch);
        assert_protect_refuses_untouched(dir.path(), PASS, false, &expected);
    }

    #[test]
    fn the_relay_with_protect_refuses_a_bad_pair_before_sealing() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        replace_authority_key(dir.path());

        let expected = invalid_pair_message(Error::AuthorityKeyMismatch);
        assert_protect_refuses_untouched(dir.path(), PASS, true, &expected);
    }

    #[test]
    fn protect_refuses_an_unreadable_authority_certificate_before_sealing() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        std::fs::write(dir.path().join(AUTHORITY_CERT_FILE), b"isto nao e um cert").unwrap();

        let expected = invalid_pair_message(Error::InvalidAuthorityCertificate);
        assert_protect_refuses_untouched(dir.path(), PASS, false, &expected);
    }

    /// Certificado que se lê mas cuja assinatura não confere (o último byte é da assinatura).
    #[test]
    fn protect_refuses_a_tampered_authority_certificate_before_sealing() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        let cert_path = dir.path().join(AUTHORITY_CERT_FILE);
        let mut bytes = std::fs::read(&cert_path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        assert!(AuthorityCertificate::from_bytes(&bytes).is_ok());
        std::fs::write(&cert_path, bytes).unwrap();

        let expected = invalid_pair_message(Error::InvalidAuthorityCertificate);
        assert_protect_refuses_untouched(dir.path(), PASS, false, &expected);
    }

    #[test]
    fn protect_refuses_the_master_as_its_own_authority_before_sealing() {
        let dir = tempfile::tempdir().unwrap();
        let master = plain_primary(dir.path());
        let bytes = master.to_bytes().unwrap();
        let as_authority = kin_identity::AuthorityKey::from_bytes(&bytes).unwrap();
        let chain = master
            .certify_authority(&as_authority.public_key(), 1)
            .unwrap();
        std::fs::write(dir.path().join(AUTHORITY_KEY_FILE), &bytes).unwrap();
        std::fs::write(dir.path().join(AUTHORITY_CERT_FILE), chain.to_bytes()).unwrap();

        let expected = "authority.key é a própria mestra, e a mestra não pode ficar no primário: nada foi alterado nesta execução; guarde os dois arquivos fora daqui (não apague: o authority.key é a mestra)";
        assert_protect_refuses_untouched(dir.path(), PASS, false, expected);
    }

    #[test]
    fn the_relay_with_protect_refuses_a_bad_pair_next_to_a_sealed_device() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        replace_authority_key(dir.path());
        DeviceKey::protect(&dev_path(dir.path()), PASS, KdfParams::MIN).unwrap();

        let expected = invalid_pair_message(Error::AuthorityKeyMismatch);
        assert_protect_refuses_untouched(dir.path(), PASS, true, &expected);
    }

    /// Caracterização: a chave selada é aberta antes de o certificado ser lido, então a senha errada
    /// continua sendo o erro.
    #[test]
    fn protect_with_a_wrong_passphrase_blames_the_passphrase_and_not_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        kin_identity::AuthorityKey::generate()
            .save_sealed(&dir.path().join(AUTHORITY_KEY_FILE), PASS, KdfParams::MIN)
            .unwrap();
        std::fs::write(dir.path().join(AUTHORITY_CERT_FILE), b"isto nao e um cert").unwrap();

        assert_protect_refuses_untouched(
            dir.path(),
            OTHER_PASS,
            false,
            "senha errada ou authority.key corrompido: nada foi alterado nesta execução",
        );
    }

    /// Caracterização: com as duas chaves já seladas não há o que cifrar, o par não é conferido e o relay
    /// segue subindo mesmo com o `authority.cert` ilegível (ele não usa a autoridade).
    #[test]
    fn the_relay_with_protect_and_sealed_keys_ignores_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        plain_primary(dir.path());
        let key_path = dir.path().join(AUTHORITY_KEY_FILE);
        kin_identity::AuthorityKey::generate()
            .save_sealed(&key_path, PASS, KdfParams::MIN)
            .unwrap();
        DeviceKey::protect(&dev_path(dir.path()), PASS, KdfParams::MIN).unwrap();
        std::fs::write(dir.path().join(AUTHORITY_CERT_FILE), b"isto nao e um cert").unwrap();
        let before = std::fs::read(&key_path).unwrap();

        load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();

        assert_eq!(std::fs::read(&key_path).unwrap(), before);
    }

    /// Caracterização: um par válido em claro segue sendo selado, pelo chat e pelo relay.
    #[test]
    fn protect_seals_a_plain_primary_with_a_valid_pair() {
        for relay in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            plain_primary(dir.path());

            if relay {
                load_device_only(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();
            } else {
                load(dir.path(), Some(PASS), true, KdfParams::MIN).unwrap();
            }

            for path in [dir.path().join(AUTHORITY_KEY_FILE), dev_path(dir.path())] {
                assert!(
                    kin_identity::key_file_is_sealed(&path).unwrap(),
                    "relay={relay} {path:?}"
                );
            }
            let (loaded, _) = load(dir.path(), Some(PASS), false, KdfParams::MIN).unwrap();
            assert!(matches!(loaded, LocalIdentity::Primary(_)), "relay={relay}");
        }
    }

    // ---- P31 (e): guarda dos arquivos criados nesta execução ----

    #[test]
    fn created_file_guard_removes_the_captured_file_and_keep_disarms_it() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("device.key");
        std::fs::write(&first, b"nosso").unwrap();
        let token = CreatedFile::capture(&first).unwrap();
        drop(CreatedKeyGuard::new([Some(token)]));
        assert!(!first.exists(), "não apagou o arquivo capturado");

        let second = dir.path().join("identity.key");
        std::fs::write(&second, b"nosso").unwrap();
        let token = CreatedFile::capture(&second).unwrap();
        let mut guard = CreatedKeyGuard::new([Some(token)]);
        guard.keep();
        drop(guard);
        assert!(second.exists(), "keep não desarmou a guarda");
    }

    #[cfg(unix)]
    #[test]
    fn created_file_guard_does_not_remove_a_path_replaced_after_capture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        std::fs::write(&path, b"nosso").unwrap();
        let token = CreatedFile::capture(&path).unwrap();
        let replacement = dir.path().join("outro");
        std::fs::write(&replacement, b"de outro processo").unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        drop(CreatedKeyGuard::new([Some(token)]));

        assert_eq!(std::fs::read(&path).unwrap(), b"de outro processo");
    }

    // ---- P31 (f): trava de diretório entre processos ----

    #[test]
    fn a_second_lock_on_the_same_directory_is_refused_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = lock_dir(dir.path()).unwrap();
        let second = lock_dir(dir.path());
        assert!(second.is_err(), "o 2º lock no mesmo diretório foi aceito");
        assert_eq!(
            second.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        drop(first);
        let _third = lock_dir(dir.path()).unwrap();
    }

    #[test]
    fn the_busy_directory_error_prints_the_same_text() {
        let dir = tempfile::tempdir().unwrap();
        let _first = lock_dir(dir.path()).unwrap();
        let err = lock_dir(dir.path()).err().expect("o 2º lock devia falhar");
        assert_eq!(err.to_string(), BUSY_TEXT);
        assert_eq!(format!("{err:?}"), BUSY_TEXT);
    }

    #[test]
    fn change_passphrase_refuses_while_another_command_holds_the_directory_lock() {
        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let before = key_bytes(dir.path());
        let held = lock_dir(dir.path()).unwrap();

        let result = change(dir.path());

        assert!(
            result.is_err(),
            "change_passphrase rodou enquanto outro processo tinha a trava"
        );
        let err = result.unwrap_err();
        assert_eq!(err.to_string(), BUSY_TEXT);
        assert_eq!(format!("{err:?}"), BUSY_TEXT);
        assert_eq!(key_bytes(dir.path()), before);

        drop(held);
        change(dir.path()).unwrap();
        let _released = lock_dir(dir.path()).unwrap();
    }

    #[test]
    fn lock_dir_refuses_a_regular_file_as_a_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arquivo");
        std::fs::write(&file, b"x").unwrap();
        let err = lock_dir(&file)
            .err()
            .expect("arquivo regular devia ser recusado");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotADirectory)
        );
    }

    #[test]
    fn change_passphrase_with_a_missing_directory_gives_the_domain_message() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("sumiu");
        let err = change_passphrase(&missing, PASS, NEW_PASS, KdfParams::MIN)
            .expect_err("diretório ausente devia falhar")
            .to_string();
        assert_eq!(err, "não há arquivo de chave neste --data-dir");
    }

    #[test]
    fn change_passphrase_refuses_a_regular_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arquivo");
        std::fs::write(&file, b"x").unwrap();
        let err = change_passphrase(&file, PASS, NEW_PASS, KdfParams::MIN)
            .expect_err("caminho regular devia ser recusado");
        assert_eq!(
            err.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotADirectory)
        );
    }

    /// A trava vem antes da varredura/validação dos arquivos: num diretório vazio e travado, o erro é o de
    /// ocupado, não "não há arquivo de chave".
    #[test]
    fn change_passphrase_checks_the_lock_before_reading_the_key_files() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock_dir(dir.path()).unwrap();
        let result = change(dir.path());
        assert!(
            result.is_err(),
            "change_passphrase passou com o diretório travado"
        );
        assert_eq!(result.unwrap_err().to_string(), BUSY_TEXT);
        drop(held);
        let err = change(dir.path()).unwrap_err().to_string();
        assert!(
            !err.contains("outro comando do kin"),
            "sem a trava, esperava 'sem arquivo', veio: {err}"
        );
    }

    /// A trava fica segurada até o laço que grava os arquivos re-selados.
    #[test]
    fn change_passphrase_keeps_the_lock_through_the_rekey() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        master_dir(dir.path());
        let path = dir.path().to_path_buf();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            set_test_hook(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            change(&path).map(|_| ()).map_err(|e| e.to_string())
        });
        if let Err(e) = entered_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            panic!("change_passphrase não chegou ao ponto de pausa: {e}");
        }

        let busy = lock_dir(dir.path());
        let _ = release_tx.send(());
        let result = handle.join().expect("a thread de change_passphrase caiu");

        assert!(
            busy.is_err(),
            "change_passphrase soltou a trava antes de re-selar os arquivos"
        );
        assert_eq!(
            busy.err().expect("o 2º lock devia falhar").to_string(),
            BUSY_TEXT
        );
        result.expect("change_passphrase devia terminar");
        let _released = lock_dir(dir.path()).unwrap();
    }
}
