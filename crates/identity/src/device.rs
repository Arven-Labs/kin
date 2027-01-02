use std::path::Path;

use libp2p_identity::{Keypair, PeerId, PublicKey};
use secp256k1::{Keypair as SchnorrKeypair, Secp256k1, XOnlyPublicKey};

use crate::{AuthorityCertificate, Error, IdentityId, KdfParams, store};

const CERT_DOMAIN: &[u8] = b"kin/device-cert/v3";
/// Domínio do certificado v4 (assinado pela autoridade, ADR 0014). Nenhum domínio do Kin é prefixo
/// de outro.
const CERT_DOMAIN_V4: &[u8] = b"kin/device-cert/v4";
/// Magic e versão do certificado v4 no fio.
const V4_MAGIC: &[u8; 3] = b"KDC";
const V4_VERSION: u8 = 4;

/// Versão do formato do arquivo de chave do device (`DeviceKey::to_bytes`). O formato antigo era só o
/// protobuf do Ed25519 (começa por 0x08), então qualquer outro primeiro byte é recusado.
const DEVICE_KEY_FORMAT: u8 = 1;

/// Chave pública Nostr de um device: Schnorr BIP-340 sobre secp256k1, só a coordenada X (32 bytes).
/// É o endereço do device nos relays Nostr (ADR 0004). Só existe se for um ponto válido da curva.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NostrPublicKey(XOnlyPublicKey);

impl NostrPublicKey {
    /// Lê 32 bytes x-only. Falha se o tamanho for outro ou se a coordenada não for de um ponto da curva.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidNostrKey)?;
        XOnlyPublicKey::from_byte_array(&array)
            .map(Self)
            .map_err(|_| Error::InvalidNostrKey)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.serialize()
    }

    /// Confere uma assinatura Schnorr (BIP-340) de 64 bytes sobre `message`. Só o pareamento a usa.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = secp256k1::schnorr::Signature::from_slice(signature) else {
            return false;
        };
        Secp256k1::verification_only()
            .verify_schnorr(&signature, message, &self.0)
            .is_ok()
    }
}

/// Chaves de um device: a de rede (Ed25519, de onde sai o Peer ID) e a Nostr (Schnorr secp256k1).
/// São geradas independentemente; saber uma não revela a outra.
pub struct DeviceKey {
    network: Keypair,
    nostr: SchnorrKeypair,
}

impl DeviceKey {
    pub fn generate() -> Self {
        let secp = Secp256k1::signing_only();
        Self {
            network: Keypair::generate_ed25519(),
            nostr: SchnorrKeypair::new(&secp, &mut secp256k1::rand::thread_rng()),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.network.public()
    }

    pub fn peer_id(&self) -> PeerId {
        self.network.public().to_peer_id()
    }

    /// Chave pública Nostr deste device, a que o certificado cobre.
    pub fn nostr_public_key(&self) -> NostrPublicKey {
        NostrPublicKey(self.nostr.x_only_public_key().0)
    }

    /// Chave **secreta** Nostr do device, para o backend Nostr assinar e decifrar. Quem a recebe deve
    /// tratá-la como segredo: nunca registrar, nunca serializar fora do `device.key`.
    pub fn nostr_secret_bytes(&self) -> [u8; 32] {
        self.nostr.secret_bytes()
    }

    /// Assinatura Schnorr da chave Nostr sobre `message`. `pub(crate)`: a chave não assina bytes livres
    /// para fora do crate (S1, ADR 0013); o pareamento impõe o domínio antes de chamar.
    pub(crate) fn sign_nostr(&self, message: &[u8]) -> Vec<u8> {
        Secp256k1::signing_only()
            .sign_schnorr(message, &self.nostr)
            .to_byte_array()
            .to_vec()
    }

    /// Acesso ao keypair para o transporte (libp2p) assinar o handshake.
    pub fn keypair(&self) -> &Keypair {
        &self.network
    }

    /// Um assinador só de links de convite: leva **só a chave de rede** (nada da Nostr) e impõe o
    /// domínio do convite (P18, ADR 0033).
    pub fn invite_signer(&self) -> InviteSigner {
        InviteSigner(self.network.clone())
    }

    /// `versão u8 | len16 | keypair de rede (protobuf) | chave secreta Nostr (32 bytes)`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![DEVICE_KEY_FORMAT];
        put(
            &mut out,
            &zeroize::Zeroizing::new(self.network.to_protobuf_encoding()?),
        );
        out.extend_from_slice(&zeroize::Zeroizing::new(self.nostr.secret_bytes())[..]);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (&format, mut cur) = bytes.split_first().ok_or(Error::InvalidDeviceKey)?;
        if format != DEVICE_KEY_FORMAT {
            return Err(Error::InvalidDeviceKey);
        }
        let network =
            Keypair::from_protobuf_encoding(take(&mut cur).map_err(|_| Error::InvalidDeviceKey)?)?;
        network
            .clone()
            .try_into_ed25519()
            .map_err(|_| Error::NotEd25519)?;
        let secret = zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(cur).map_err(|_| Error::InvalidDeviceKey)?,
        );
        let nostr = SchnorrKeypair::from_seckey_slice(&Secp256k1::signing_only(), &secret[..])
            .map_err(|_| Error::InvalidDeviceKey)?;
        Ok(Self { network, nostr })
    }

    /// Grava a chave do device **cifrada** com a senha (P13, ADR 0012), de forma atômica e com modo 0600.
    pub fn save_sealed(
        &self,
        path: &Path,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<(), Error> {
        store::write_key_sealed(
            path,
            &zeroize::Zeroizing::new(self.to_bytes()?),
            passphrase,
            params,
        )
    }

    /// Como [`Self::save_sealed`], mas **falha se o arquivo já existe** (P31 (h)): nunca substitui o
    /// `device.key` de outro processo que chegou primeiro.
    pub fn save_sealed_new(
        &self,
        path: &Path,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<(), Error> {
        store::write_key_sealed_new(
            path,
            &zeroize::Zeroizing::new(self.to_bytes()?),
            passphrase,
            params,
        )
    }

    /// Cifra no lugar um `device.key` **em claro** (migração), com as mesmas garantias de
    /// `StandaloneIdentity::protect`.
    pub fn protect(path: &Path, passphrase: &[u8], params: KdfParams) -> Result<(), Error> {
        store::protect_with(path, passphrase, params, |bytes| {
            Self::from_bytes(bytes).map(|_| ())
        })
    }

    /// Lê a chave do device de um arquivo cifrado ou em claro. Cifrado sem senha:
    /// [`Error::PassphraseRequired`]; em claro **com** senha: [`Error::PlainFileWhereSealedExpected`].
    pub fn load_with(path: &Path, passphrase: Option<&[u8]>) -> Result<Self, Error> {
        Self::from_bytes(&store::read_key(path, passphrase)?)
    }
}

/// Quem assinou um [`DeviceCertificate`]. A identidade do certificado sai daqui (P31(a)): não há um
/// segundo campo que possa discordar do emissor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Issuer {
    /// A própria mestra, que é a identidade (formato v3, o de todos os devices até o P30).
    Master(IdentityId),
    /// A chave de autoridade, com o certificado que a mestra deu a ela (formato v4, P30 fatia 2a,
    /// ADR 0014); a identidade é a do certificado de autoridade. A cadeia viaja dentro do certificado
    /// do device: verificar não depende de estado. Em `Box` porque o certificado de autoridade é grande.
    Authority(Box<AuthorityCertificate>),
}

/// Domínio da assinatura do link de convite (nenhum domínio do Kin é prefixo de outro).
const INVITE_DOMAIN: &[u8] = b"kin/invite/v2";

/// O que se assina de fato: o domínio e o corpo do link.
fn invite_message(body: &[u8]) -> Vec<u8> {
    [INVITE_DOMAIN, body].concat()
}

/// Assina links de convite com a chave de rede de um device (P18, ADR 0033). Não assina bytes livres:
/// o domínio `kin/invite/v2` é imposto aqui, e a chave Nostr do device não vem junto.
pub struct InviteSigner(Keypair);

impl InviteSigner {
    /// Assinatura Ed25519 de `body` no domínio do convite.
    pub fn sign(&self, body: &[u8]) -> Vec<u8> {
        self.0
            .sign(&invite_message(body))
            .expect("assinar com Ed25519 não falha")
    }
}

/// Prova assinada pela identidade de que um device lhe pertence. Cobre as três chaves do device:
/// a de assinatura MLS, a de rede (libp2p, de onde sai o Peer ID) e a Nostr, ligando-as (P15, ADR 0004).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    /// Quem assinou: a mestra (v3) ou a autoridade certificada por ela (v4). Define a identidade.
    pub issuer: Issuer,
    /// Chave de assinatura MLS do device.
    pub signing_key: PublicKey,
    /// Chave de rede do device (a mesma do [`DeviceKey`]).
    pub network_key: PublicKey,
    /// Chave Nostr do device: onde os relays entregam o que é para ele.
    pub nostr_key: NostrPublicKey,
    pub created_at: u64,
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    /// A identidade dona do device: a mestra (v3) ou a identidade da cadeia (v4).
    pub fn identity(&self) -> &IdentityId {
        match &self.issuer {
            Issuer::Master(identity) => identity,
            Issuer::Authority(authority) => &authority.identity,
        }
    }

    /// Bytes que a identidade assina (com separador de domínio para evitar reuso da assinatura).
    pub(crate) fn signing_payload(
        signing_key: &PublicKey,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        created_at: u64,
    ) -> Vec<u8> {
        let mut payload = CERT_DOMAIN.to_vec();
        // Prefixo de tamanho: evita que duas chaves diferentes produzam o mesmo payload.
        for encoded in [
            signing_key.encode_protobuf(),
            network_key.encode_protobuf(),
            nostr_key.to_bytes().to_vec(),
        ] {
            payload.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            payload.extend_from_slice(&encoded);
        }
        payload.extend_from_slice(&created_at.to_be_bytes());
        payload
    }

    /// Bytes que a autoridade assina no v4: domínio próprio, a identidade e a chave de autoridade
    /// (no v4 quem assina não é a identidade, então ela precisa estar no conteúdo), o `created_at`
    /// do certificado de autoridade (amarra **qual** emissão; auditoria da 2a, A1) e as do device.
    pub(crate) fn signing_payload_v4(
        identity: &IdentityId,
        authority_key: &PublicKey,
        authority_created_at: u64,
        signing_key: &PublicKey,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        created_at: u64,
    ) -> Vec<u8> {
        let mut payload = CERT_DOMAIN_V4.to_vec();
        for encoded in [
            identity.public_key().encode_protobuf(),
            authority_key.encode_protobuf(),
            authority_created_at.to_be_bytes().to_vec(),
            signing_key.encode_protobuf(),
            network_key.encode_protobuf(),
            nostr_key.to_bytes().to_vec(),
        ] {
            payload.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            payload.extend_from_slice(&encoded);
        }
        payload.extend_from_slice(&created_at.to_be_bytes());
        payload
    }

    /// Confere a assinatura do certificado. No v4, confere a cadeia inteira: a mestra assinou a
    /// autoridade, e a autoridade assinou o device em nome da identidade da cadeia.
    pub fn verify(&self) -> Result<(), Error> {
        let identity = match &self.issuer {
            Issuer::Master(identity) => identity,
            Issuer::Authority(authority) => {
                authority.verify().map_err(|_| Error::InvalidCertificate)?;
                let payload = Self::signing_payload_v4(
                    &authority.identity,
                    &authority.authority_key,
                    authority.created_at,
                    &self.signing_key,
                    &self.network_key,
                    &self.nostr_key,
                    self.created_at,
                );
                return if authority.authority_key.verify(&payload, &self.signature) {
                    Ok(())
                } else {
                    Err(Error::InvalidCertificate)
                };
            }
        };
        let payload = Self::signing_payload(
            &self.signing_key,
            &self.network_key,
            &self.nostr_key,
            self.created_at,
        );
        if identity.public_key().verify(&payload, &self.signature) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate)
        }
    }

    /// Serializa o certificado: `len16|identidade | len16|chave MLS | len16|chave de rede | len16|chave Nostr | created_at u64 BE | len16|assinatura`.
    ///
    /// v4: `"KDC" | 4 | len16|certificado de autoridade (`KAUT`) | len16|chave MLS | len16|chave de rede |
    /// len16|chave Nostr | created_at u64 BE | len16|assinatura`. A identidade sai da cadeia. O v3
    /// começa sempre por `0x00` (parte alta do tamanho da identidade), então o magic não colide.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.issuer {
            Issuer::Master(identity) => put(&mut out, &identity.public_key().encode_protobuf()),
            Issuer::Authority(authority) => {
                out.extend_from_slice(V4_MAGIC);
                out.push(V4_VERSION);
                put(&mut out, &authority.to_bytes());
            }
        }
        put(&mut out, &self.signing_key.encode_protobuf());
        put(&mut out, &self.network_key.encode_protobuf());
        put(&mut out, &self.nostr_key.to_bytes());
        out.extend_from_slice(&self.created_at.to_be_bytes());
        put(&mut out, &self.signature);
        out
    }

    /// Lê um certificado serializado por [`Self::to_bytes`]. Não confere a assinatura: use `verify`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut cur = bytes;
        let issuer = match bytes.strip_prefix(V4_MAGIC.as_slice()) {
            Some(rest) => {
                cur = rest
                    .strip_prefix(&[V4_VERSION])
                    .or_else(|| rest.strip_prefix(&[V4_VERSION | 0x80]))
                    .ok_or(Error::InvalidCertificate)?;
                let authority = AuthorityCertificate::from_bytes(take(&mut cur)?)
                    .map_err(|_| Error::InvalidCertificate)?;
                Issuer::Authority(Box::new(authority))
            }
            None => {
                let identity = PublicKey::try_decode_protobuf(take(&mut cur)?)
                    .map_err(|_| Error::InvalidCertificate)?;
                Issuer::Master(IdentityId::new(identity).map_err(|_| Error::InvalidCertificate)?)
            }
        };
        let signing_key =
            decode_public_key(take(&mut cur)?).map_err(|_| Error::InvalidCertificate)?;
        let network_key =
            decode_public_key(take(&mut cur)?).map_err(|_| Error::InvalidCertificate)?;
        let nostr_key =
            NostrPublicKey::from_bytes(take(&mut cur)?).map_err(|_| Error::InvalidCertificate)?;
        let created_at = u64::from_be_bytes(
            cur.get(..8)
                .ok_or(Error::InvalidCertificate)?
                .try_into()
                .map_err(|_| Error::InvalidCertificate)?,
        );
        cur = &cur[8..];
        let signature = take(&mut cur)?.to_vec();
        if !cur.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        Ok(Self {
            issuer,
            signing_key,
            network_key,
            nostr_key,
            created_at,
            signature,
        })
    }

    /// Peer ID de rede do device certificado.
    pub fn network_peer_id(&self) -> PeerId {
        self.network_key.to_peer_id()
    }

    /// `signature` é de [`InviteSigner::sign`] sobre `body`, feita pela chave de rede deste certificado?
    /// Não confere o certificado (use [`Self::verify`]).
    pub fn verify_invite(&self, body: &[u8], signature: &[u8]) -> bool {
        self.network_key.verify(&invite_message(body), signature)
    }
}

pub(crate) fn put(out: &mut Vec<u8>, field: &[u8]) {
    let len = u16::try_from(field.len()).expect("campo do certificado maior que 64 KiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

pub(crate) fn take<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let len = u16::from_be_bytes(
        cur.get(..2)
            .ok_or(Error::InvalidCertificate)?
            .try_into()
            .map_err(|_| Error::InvalidCertificate)?,
    ) as usize;
    let field = cur.get(2..2 + len).ok_or(Error::InvalidCertificate)?;
    *cur = &cur[2 + len..];
    Ok(field)
}

/// Recusa chave pública Ed25519 de ordem pequena (um dos 8 pontos de torção, P31 (c)): o `verify`
/// não estrito do libp2p-identity aceita uma chave assim, e assinaturas podem ser forjadas com ela.
pub(crate) fn ensure_strong(key: &PublicKey) -> Result<(), Error> {
    let raw = ed25519_bytes(key)?;
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&raw).map_err(|_| Error::NotEd25519)?;
    if verifying.is_weak() {
        return Err(Error::WeakPublicKey);
    }
    Ok(())
}

/// Decodifica o protobuf de uma chave pública Ed25519 recusando ordem pequena (P31 (c)). O erro do
/// decodificador é [`Error::Decoding`] e o da guarda, [`Error::WeakPublicKey`].
pub(crate) fn decode_public_key(bytes: &[u8]) -> Result<PublicKey, Error> {
    let key = PublicKey::try_decode_protobuf(bytes)?;
    ensure_strong(&key)?;
    Ok(key)
}

/// Monta uma [`PublicKey`] a partir dos 32 bytes de uma chave pública Ed25519, recusando ordem pequena.
pub fn public_key_from_ed25519(bytes: &[u8]) -> Result<PublicKey, Error> {
    let key = libp2p_identity::ed25519::PublicKey::try_from_bytes(bytes)
        .map_err(|_| Error::NotEd25519)?;
    let key = libp2p_identity::PublicKey::from(key);
    ensure_strong(&key)?;
    Ok(key)
}

/// Extrai os 32 bytes de uma chave pública Ed25519.
pub fn ed25519_bytes(key: &PublicKey) -> Result<[u8; 32], Error> {
    Ok(key
        .clone()
        .try_into_ed25519()
        .map_err(|_| Error::NotEd25519)?
        .to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"senha de teste";

    #[test]
    fn sealed_device_key_loads_back_with_the_same_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let device = DeviceKey::generate();
        device.save_sealed(&path, PASS, KdfParams::MIN).unwrap();
        let loaded = DeviceKey::load_with(&path, Some(PASS)).unwrap();
        assert_eq!(loaded.peer_id(), device.peer_id());
        assert_eq!(loaded.nostr_public_key(), device.nostr_public_key());
        assert_eq!(loaded.nostr_secret_bytes(), device.nostr_secret_bytes());
    }

    #[test]
    fn save_sealed_new_refuses_an_existing_file_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let first = DeviceKey::generate();
        first.save_sealed_new(&path, PASS, KdfParams::MIN).unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = DeviceKey::generate()
            .save_sealed_new(&path, PASS, KdfParams::MIN)
            .unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            DeviceKey::load_with(&path, Some(PASS)).unwrap().peer_id(),
            first.peer_id()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn sealed_device_key_does_not_leak_the_nostr_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let device = DeviceKey::generate();
        device.save_sealed(&path, PASS, KdfParams::MIN).unwrap();
        let on_disk = std::fs::read(&path).unwrap();
        let secret = device.nostr_secret_bytes();
        assert!(!on_disk.windows(32).any(|w| w == secret));
    }

    #[test]
    fn sealed_device_key_needs_the_right_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        DeviceKey::generate()
            .save_sealed(&path, PASS, KdfParams::MIN)
            .unwrap();
        assert!(matches!(
            DeviceKey::load_with(&path, None).err().unwrap(),
            Error::PassphraseRequired
        ));
        assert!(matches!(
            DeviceKey::load_with(&path, Some(b"errada")).err().unwrap(),
            Error::WrongPassphraseOrCorrupt
        ));
    }

    #[test]
    fn legacy_plain_device_key_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let device = DeviceKey::generate();
        std::fs::write(&path, device.to_bytes().unwrap()).unwrap();
        let loaded = DeviceKey::load_with(&path, None).unwrap();
        assert_eq!(loaded.peer_id(), device.peer_id());
    }

    #[test]
    fn protecting_a_legacy_device_key_keeps_the_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let device = DeviceKey::generate();
        std::fs::write(&path, device.to_bytes().unwrap()).unwrap();
        DeviceKey::protect(&path, PASS, KdfParams::MIN).unwrap();
        let loaded = DeviceKey::load_with(&path, Some(PASS)).unwrap();
        assert_eq!(loaded.nostr_secret_bytes(), device.nostr_secret_bytes());
    }

    #[test]
    fn legacy_plain_device_key_is_refused_when_a_passphrase_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        std::fs::write(&path, DeviceKey::generate().to_bytes().unwrap()).unwrap();
        assert!(matches!(
            DeviceKey::load_with(&path, Some(PASS)).err().unwrap(),
            Error::PlainFileWhereSealedExpected
        ));
    }

    #[test]
    fn protecting_a_device_key_refuses_garbage_and_keeps_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        for content in [&b""[..], &b"lixo qualquer"[..]] {
            std::fs::write(&path, content).unwrap();
            assert!(DeviceKey::protect(&path, PASS, KdfParams::MIN).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), content, "original alterado");
        }
    }
}
