/// Erros do crate `identity`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("falha ao assinar: {0}")]
    Signing(#[from] libp2p_identity::SigningError),
    #[error("chave inválida: {0}")]
    Decoding(#[from] libp2p_identity::DecodingError),
    #[error("a chave não é Ed25519")]
    NotEd25519,
    /// Chave pública Ed25519 de ordem pequena (um dos 8 pontos de torção, P31 (c)): o `verify` não
    /// estrito do libp2p aceita uma chave assim como qualquer outra.
    #[error("chave pública Ed25519 fraca (ponto de torção)")]
    WeakPublicKey,
    #[error("chave Nostr inválida (não é um ponto da curva secp256k1)")]
    InvalidNostrKey,
    #[error("arquivo de chave do device inválido ou de formato antigo")]
    InvalidDeviceKey,
    /// Sem detalhe de propósito: o texto veio de fora (digitado ou colado).
    #[error("identidade inválida (esperado o ID em base58 de uma chave Ed25519)")]
    InvalidIdentityId,
    /// Sem detalhe de propósito: o tombstone pode vir da rede.
    #[error("tombstone de device inválido")]
    InvalidRevocation,
    /// Sem detalhe de propósito: a prova de frescor pode vir da rede.
    #[error("prova de frescor inválida")]
    InvalidFreshness,
    /// A prova é válida, mas já venceu (`now >= not_after`): distinto de inválida, porque quem lê só avisa.
    #[error("prova de frescor vencida")]
    ExpiredFreshness,
    /// Só se revoga um device da **própria** identidade.
    #[error("o certificado a revogar é de outra identidade")]
    RevocationIdentityMismatch,
    #[error("certificado de device inválido")]
    InvalidCertificate,
    /// Sem detalhe de propósito: não dizer qual das três provas de posse falhou.
    #[error("pedido de pareamento inválido")]
    InvalidPairRequest,
    /// O certificado devolvido não é da identidade esperada ou não cobre as chaves do pedido.
    #[error("o certificado não é o esperado para este pedido de pareamento")]
    PairCertificateMismatch,
    #[error("certificado de autoridade inválido")]
    InvalidAuthorityCertificate,
    #[error("arquivo de chave de autoridade inválido")]
    InvalidAuthorityKey,
    #[error("a chave de autoridade não é a do certificado de autoridade")]
    AuthorityKeyMismatch,
    /// A mestra certificada como a própria autoridade (P30 2b): ela ficaria quente no primário.
    #[error("a chave de autoridade é a própria mestra: a mestra deve ficar fria, fora do primário")]
    AuthorityIsMaster,
    /// Senha errada e arquivo adulterado são **o mesmo erro** de propósito: distinguir os dois seria um oráculo.
    #[error("senha errada ou arquivo de chave corrompido")]
    WrongPassphraseOrCorrupt,
    /// Cabeçalho ilegível: magic, versão, parâmetros do KDF ou tamanho. Sem detalhe do conteúdo.
    #[error("arquivo de chave cifrado inválido")]
    InvalidSealedFile,
    #[error("o arquivo de chave está cifrado: informe a senha")]
    PassphraseRequired,
    #[error("a senha não pode ser vazia")]
    EmptyPassphrase,
    #[error("o arquivo de chave já está cifrado")]
    AlreadySealed,
    /// Com senha informada, um arquivo em claro é anômalo (troca de arquivo por quem tem escrita no
    /// diretório): recusa em vez de abrir a identidade de outro.
    #[error("o arquivo de chave está em claro, mas uma senha foi informada: arquivo trocado?")]
    PlainFileWhereSealedExpected,
    #[error("arquivo de chave grande demais")]
    KeyFileTooLarge,
    #[error("erro de E/S: {0}")]
    Io(#[from] std::io::Error),
}
