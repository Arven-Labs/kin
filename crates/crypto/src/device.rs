use std::rc::Rc;

use kin_identity::{
    DbKey, DeviceCertificate, DeviceRevocation, Freshness, IdentityId, IdentityProvider, Issuer,
    NostrPublicKey, PeerId, PublicKey, ed25519_bytes, public_key_from_ed25519,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, KeyPackageIn, ProtocolVersion,
    SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::signatures::Signer as _;

use crate::provider::{Provider, StoreOutcome};
use crate::{Error, credential};

pub(crate) const CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

pub(crate) struct Inner {
    pub(crate) provider: Provider,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) credential: CredentialWithKey,
    pub(crate) certificate: DeviceCertificate,
    pub(crate) identity: IdentityId,
}

/// Material criptográfico de um device: chave de assinatura MLS própria, certificada pela
/// identidade, e o estado (SQLite) de todas as suas conversas. Clonar é barato. Não é `Send`: a
/// conexão SQLite não é `Sync`, então o device vive numa thread só (ex.: `LocalSet`).
#[derive(Clone)]
pub struct CryptoDevice(pub(crate) Rc<Inner>);

impl CryptoDevice {
    /// Device só em memória: gera a chave MLS e a certifica com `identity`, junto da chave de rede
    /// `network_key` e da chave Nostr `nostr_key` do device (`created_at` em segundos Unix). Nada
    /// sobrevive ao processo.
    pub fn new(
        identity: &dyn IdentityProvider,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        created_at: u64,
    ) -> Result<Self, Error> {
        Self::build(
            Provider::open(None, None)?,
            identity,
            network_key,
            nostr_key,
            created_at,
        )
    }

    /// Device persistente: o estado MLS vive no banco SQLite em `path`. Na primeira vez gera e
    /// certifica a chave; nas seguintes recarrega a mesma. Falha se o banco é de outra identidade ou
    /// foi criado com outra chave de rede ou Nostr, se o certificado guardado não passa em `verify` ou
    /// não cobre a chave MLS guardada (P31 b), se só um de `signer_public`/`device_certificate`
    /// existe ([`Error::IncompleteDeviceState`], P31 l) ou se o signer guardado no banco não confere
    /// com a pública registrada ([`Error::SignerKeyMismatch`], P31 bc). Com `key` o banco é cifrado
    /// (SQLCipher, P13); a
    /// política de abertura (chave errada, ausente, banco em claro) está em [`crate::open_db`].
    pub fn open(
        identity: &dyn IdentityProvider,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        path: &std::path::Path,
        created_at: u64,
        key: Option<&DbKey>,
    ) -> Result<Self, Error> {
        Self::build(
            Provider::open(Some(path), key)?,
            identity,
            network_key,
            nostr_key,
            created_at,
        )
    }

    /// Reabre um device **pareado** (P30 2c-ii): o certificado, instalado por
    /// [`crate::PendingDevice::install_certificate`], está no banco. Não pede `IdentityProvider` (o device
    /// não tem a mestra nem a autoridade), mas pede a identidade `expected`, guardada **fora** deste banco
    /// (o chamador a recebeu fora de banda no pareamento): o certificado é verificado a cada abertura e
    /// tem de ser dela ([`Error::IdentityMismatch`]). Falha também se o banco não tem certificado
    /// ([`Error::NotPaired`]), se há certificado sem `signer_public` no banco
    /// ([`Error::IncompleteDeviceState`]), se o signer guardado no banco não confere com a pública
    /// registrada ([`Error::SignerKeyMismatch`], P31 bc) ou se as chaves de rede ou Nostr não são as
    /// do certificado ([`Error::DeviceMismatch`]). O certificado tem de ser v4, de uma autoridade: um banco criado pela
    /// mestra (v3) é recusado com [`Error::NotAuthorityIssued`] (trinco v4, P30 3e-i).
    pub fn open_paired(
        expected: &IdentityId,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        path: &std::path::Path,
        key: Option<&DbKey>,
    ) -> Result<Self, Error> {
        let provider = Provider::open(Some(path), key)?;
        // P31 (l): pendente/novo é `NotPaired`; certificado sem signer é estado parcial e tem erro próprio.
        let (signer, certificate, public) = match load_signer(&provider)? {
            StoredSigner::Complete(signer, certificate, public) => (signer, *certificate, public),
            StoredSigner::Absent | StoredSigner::Pending => return Err(Error::NotPaired),
            StoredSigner::PartialCertificate => return Err(Error::IncompleteDeviceState),
        };
        // O banco é só um arquivo: o certificado é conferido a cada abertura (P31(b)), e a chave MLS dele
        // tem de ser a do signer guardado, senão o device falaria com uma credencial que não é a sua.
        certificate.verify()?;
        // A identidade esperada vem de fora do banco (auditoria 2c-ii, I1): `authorize_device` não exige
        // prova de posse, então um certificado válido de outra identidade, com as mesmas três chaves,
        // passaria em todo o resto.
        if certificate.identity() != expected {
            return Err(Error::IdentityMismatch);
        }
        // Trinco v4 (P30 3e-i): um pareado só vive de certificado de autoridade. Um v3 (assinado pela
        // mestra, num banco criado por ela) deixaria a mestra neste device. Depois da identidade, para
        // não esconder `IdentityMismatch`.
        if !matches!(certificate.issuer, Issuer::Authority(_)) {
            return Err(Error::NotAuthorityIssued);
        }
        if &certificate.network_key != network_key || &certificate.nostr_key != nostr_key {
            return Err(Error::DeviceMismatch);
        }
        let signer_public =
            public_key_from_ed25519(signer.public()).map_err(|_| Error::SignerKeyMismatch)?;
        if certificate.signing_key != signer_public {
            return Err(Error::InvalidCredential);
        }
        ensure_signer_pair(&signer, &public)?;
        Ok(Self::assemble(provider, signer, certificate))
    }

    /// Monta o device a partir do que já foi conferido: o signer, o certificado dele e o banco.
    pub(crate) fn assemble(
        provider: Provider,
        signer: SignatureKeyPair,
        certificate: DeviceCertificate,
    ) -> Self {
        let credential = CredentialWithKey {
            credential: BasicCredential::new(certificate.to_bytes()).into(),
            signature_key: signer.public().into(),
        };
        let identity = certificate.identity().clone();
        Self(Rc::new(Inner {
            provider,
            signer,
            credential,
            certificate,
            identity,
        }))
    }

    fn build(
        provider: Provider,
        identity: &dyn IdentityProvider,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        created_at: u64,
    ) -> Result<Self, Error> {
        // Um pedido de pareamento pendente já declarou a chave MLS deste banco: gerar outra por cima a
        // orfanaria (P30 2c-ii).
        if provider.meta(META_CERT)?.is_none() && provider.meta(META_REQUEST)?.is_some() {
            return Err(Error::PairingInProgress);
        }
        let (signer, certificate, public) = match load_signer(&provider)? {
            StoredSigner::Complete(signer, certificate, public) => (signer, *certificate, public),
            StoredSigner::Absent => {
                let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(Error::mls)?;
                signer.store(provider.storage()).map_err(Error::mls)?;
                let public = signer.public().to_vec();
                let signing_key = public_key_from_ed25519(&public)?;
                let certificate =
                    identity.authorize_device(&signing_key, network_key, nostr_key, created_at)?;
                provider.set_meta(META_SIGNER, &public)?;
                provider.set_meta(META_CERT, &certificate.to_bytes())?;
                (signer, certificate, public)
            }
            // P31 (l): signer sem certificado (sem pedido) ou certificado sem signer é estado parcial: não
            // gera outra chave/certificado por cima do que já existe.
            StoredSigner::Pending | StoredSigner::PartialCertificate => {
                return Err(Error::IncompleteDeviceState);
            }
        };
        if *certificate.identity() != identity.id() {
            return Err(Error::IdentityMismatch);
        }
        if &certificate.network_key != network_key || &certificate.nostr_key != nostr_key {
            return Err(Error::DeviceMismatch);
        }
        // O banco é só um arquivo (P31 b): o certificado é conferido a cada abertura e a chave MLS dele tem
        // de ser a do signer guardado, como no `open_paired`. A ORDEM difere: aqui vem depois dos checks de
        // identidade e de chaves de rede, para não esconder `IdentityMismatch` e `DeviceMismatch` (o
        // `open_paired` verifica primeiro, e um certificado adulterado de outra identidade lá dá
        // `InvalidCertificate`, aqui `IdentityMismatch`).
        certificate.verify()?;
        let signer_public =
            public_key_from_ed25519(signer.public()).map_err(|_| Error::SignerKeyMismatch)?;
        if certificate.signing_key != signer_public {
            return Err(Error::InvalidCredential);
        }
        ensure_signer_pair(&signer, &public)?;
        Ok(Self::assemble(provider, signer, certificate))
    }

    /// Guarda que a conversa `conversation_id` pertence a `label` (ex.: um Peer ID), para
    /// recarregá-la depois de reiniciar.
    pub fn remember(&self, label: &str, conversation_id: &[u8]) -> Result<(), Error> {
        self.0.provider.remember(label, conversation_id)
    }

    /// Esquece o `label` guardado com [`Self::remember`] (não falha se não existe). Não apaga o grupo MLS:
    /// quem derruba uma conversa chama antes [`crate::Conversation::delete`] (P30 3d-ii-a, ADR 0028).
    pub fn forget_conversation(&self, label: &str) -> Result<(), Error> {
        self.0.provider.forget(label)
    }

    /// Pares `(label, conversation_id)` guardados com [`Self::remember`].
    pub fn remembered(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
        self.0.provider.remembered()
    }

    /// Identidade da **instância de estado** deste device (P36, ADR 0043): um id aleatório de 16 bytes gravado
    /// no próprio banco MLS, estável enquanto ele existir e **novo** se o banco for apagado (mesmo com a mesma
    /// identidade e as mesmas chaves). O `Hello` o leva para o outro lado perceber "este banco não é o de
    /// antes". Não é segredo, mas não vai a log.
    pub fn state_id(&self) -> Result<[u8; 16], Error> {
        self.0.provider.state_id()
    }

    /// Grava um tombstone de device recebido (P30, 3c; ADR 0023): confere a assinatura e é idempotente.
    /// Devolve `true` se era novo e `false` se já estava gravado (decide o repasse, ADR 0025).
    pub fn store_revocation(&self, revocation: &DeviceRevocation) -> Result<bool, Error> {
        self.0.provider.store_revocation(revocation)
    }

    /// Grava a prova de frescor de uma identidade recebida (P30, 4c; ADR 0048). `now` (segundos Unix) vem
    /// do chamador. Devolve [`StoreOutcome`]: `Written` (passou a ser a guardada), `WrittenOverUnreadable` (idem,
    /// por cima de uma linha ilegível ou inválida, sem comparar rank), `KeptEqual` (já havia, legível, uma de rank igual) ou
    /// `KeptBetter` (já havia uma de rank estritamente melhor); ver `Provider::store_freshness`.
    pub fn store_freshness(&self, proof: &Freshness, now: u64) -> Result<StoreOutcome, Error> {
        self.0.provider.store_freshness(proof, now)
    }

    /// Apaga a prova de frescor guardada de `identity`, se houver (P41 a); os tombstones ficam. Ver
    /// `Provider::forget_freshness`. **Não confere** de quem é a identidade: quem chama decide.
    pub fn forget_freshness(&self, identity: &IdentityId) -> Result<(), Error> {
        self.0.provider.forget_freshness(identity)
    }

    /// A prova de frescor guardada para `identity`, se houver (mesmo vencida: quem decide é o chamador). A
    /// assinatura/cadeia e o dono são conferidos na leitura; linha ilegível, inválida ou de outra identidade
    /// é erro (P31 bb).
    pub fn freshness(&self, identity: &IdentityId) -> Result<Option<Freshness>, Error> {
        self.0.provider.freshness(identity)
    }

    /// Os tombstones gravados, do mais recente ao mais antigo, até `limit`; com `identities`, só os dessas
    /// identidades (ver `Provider::revocations`). Linha ilegível, assinatura inválida ou identidade/chaves
    /// trocadas é erro.
    pub fn revocations(
        &self,
        identities: Option<&[IdentityId]>,
        limit: usize,
    ) -> Result<Vec<DeviceRevocation>, Error> {
        self.0.provider.revocations(identities, limit)
    }

    /// O device deste certificado tem tombstone gravado? (**Pré-condição:** o certificado já foi
    /// verificado; ver `Provider::is_revoked`.) O tombstone é reverificado na leitura e tem de revogar este
    /// certificado; erro de leitura ou linha inválida é erro, não "não revogado".
    pub fn is_revoked(&self, certificate: &DeviceCertificate) -> Result<bool, Error> {
        self.0.provider.is_revoked(certificate)
    }

    /// Existe tombstone gravado da **própria identidade** deste device cuja chave de rede é a do `peer`
    /// (P31 au5 a)? O `PeerId` de um device Ed25519 carrega a chave de rede; um Peer ID que não é desse
    /// formato (ex.: hash) devolve `false`. **Não** prova que o device é revogado: o mesmo `peer` pode ter
    /// sido re-certificado com outro `signing_key`/`nostr_key` e não estar revogado; quem chama decide (o
    /// `chat` usa só para recusar o `Hello` sem certificado de device desconhecido). Só a própria
    /// identidade: um tombstone de contato confiável com uma `network_key` qualquer não pode negar o
    /// `Hello` de um peer alheio (o certificado do contato, se conhecido, é conferido por `is_revoked`
    /// completo). Linha inválida no store é erro (P31 bb).
    pub fn is_own_network_key_revoked(&self, peer: &PeerId) -> Result<bool, Error> {
        let Some(network) = ed25519_bytes_of_peer_id(peer) else {
            return Ok(false);
        };
        self.0
            .provider
            .has_revocation_for_network_key(&self.0.identity, &network)
    }

    /// Este certificado é um v3 (da mestra) de uma identidade que já foi aceita em regime v4? É o trinco
    /// por identidade (P30 3e-ii-a, ADR 0031): o `chat` o usa para achar conversas v3 que ficaram para
    /// trás. A identidade **própria** só conta se este device é v4: um v3 da própria identidade é downgrade
    /// para um device v4 e não para um device v3 (P30 bb). (**Pré-condição:** certificado já verificado.) Erro
    /// de leitura é erro, não "não".
    pub fn is_downgraded(&self, certificate: &DeviceCertificate) -> Result<bool, Error> {
        crate::credential::is_downgrade(
            certificate,
            &crate::credential::Own::of(&self.0),
            &self.0.provider,
        )
    }

    /// Marca a identidade do certificado de um peer como em regime v4 se ele é v4 e não é a identidade própria
    /// (P30 3e-ii-b, ADR 0032): é o backfill do `chat` ao reabrir, para quem aceitou um v4 antes de o trinco
    /// existir. Idempotente. (**Pré-condição:** certificado já verificado, como o de `peer_certificates`.)
    pub fn learn_regime(&self, certificate: &DeviceCertificate) -> Result<(), Error> {
        let who = crate::credential::Verified {
            identity: certificate.identity().clone(),
            peer: certificate.network_peer_id(),
            authority: matches!(certificate.issuer, Issuer::Authority(_)),
        };
        crate::credential::mark_regime(&who, &crate::credential::Own::of(&self.0), &self.0.provider)
    }

    /// Certificado deste device (identidade + chave MLS + chave de rede): é o que um convite carrega
    /// para provar quem é e por qual Peer ID alcançá-lo.
    pub fn certificate(&self) -> &DeviceCertificate {
        &self.0.certificate
    }

    /// Identidade a quem este device pertence.
    pub fn identity(&self) -> &IdentityId {
        &self.0.identity
    }

    /// Gera um KeyPackage de uso único, para quem quiser convidar este device.
    pub fn key_package(&self) -> Result<Vec<u8>, Error> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.0.provider,
                &self.0.signer,
                self.0.credential.clone(),
            )
            .map_err(Error::mls)?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(Error::mls)
    }

    /// Certificado do device dentro de um `KeyPackage` (P31 dg1). Valida o `KeyPackage` como
    /// [`Conversation::invite`] (formato e provedor), confere o certificado (assinatura/cadeia) e que ele cobre
    /// a chave MLS do leaf; **não** consulta revogação, trinco nem `Expected` (quem aceita é
    /// `Conversation::invite`). É extração para indexação de recusa, não verificação de aceitação: o `Chat` usa
    /// isto para keyar a recusa por rebaixamento pela identidade, e não pelo Peer ID nem pelos bytes variáveis
    /// do certificado v3.
    pub fn key_package_certificate(&self, key_package: &[u8]) -> Result<DeviceCertificate, Error> {
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(|_| Error::Malformed)?
            .validate(self.0.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| Error::Malformed)?;
        let leaf = key_package.leaf_node();
        let certificate = credential::certificate_of(leaf.credential())?;
        if ed25519_bytes(&certificate.signing_key)?.as_slice() != leaf.signature_key().as_slice() {
            return Err(Error::InvalidCredential);
        }
        Ok(certificate)
    }
}

pub(crate) const META_SIGNER: &str = "signer_public";
pub(crate) const META_CERT: &str = "device_certificate";
/// Pedido de pareamento pendente (P30 2c-ii): existe só enquanto o certificado não chegou.
pub(crate) const META_REQUEST: &str = "pair_request";
/// Instante (segundos Unix, u64 BE) em que o pedido pendente foi criado: o prazo conta daqui (P30 2d-ii).
pub(crate) const META_REQUESTED_AT: &str = "pair_requested_at";

/// O que `kin_meta` diz sobre a identidade do device, classificando as duas linhas numa única
/// função (P31 l). Só `Complete` carrega o signer e o certificado; quem abre o banco decide o erro
/// para `Pending` e `PartialCertificate` conforme o ponto de entrada.
enum StoredSigner {
    Absent,
    Pending,
    PartialCertificate,
    Complete(
        SignatureKeyPair,
        Box<kin_identity::DeviceCertificate>,
        Vec<u8>,
    ),
}

/// Extrai os 32 bytes Ed25519 crus da chave de rede de um `PeerId` Ed25519 (multihash identidade
/// `0x00 | len | protobuf da chave`), conferindo o roundtrip. Outro formato devolve `None`.
fn ed25519_bytes_of_peer_id(peer: &PeerId) -> Option<[u8; 32]> {
    let bytes = peer.to_bytes();
    let [0x00, len, key @ ..] = bytes.as_slice() else {
        return None;
    };
    if usize::from(*len) != key.len() {
        return None;
    }
    let key = PublicKey::try_decode_protobuf(key).ok()?;
    if key.to_peer_id() != *peer {
        return None;
    }
    ed25519_bytes(&key).ok()
}

/// P31 (bc): confere o signer usado na abertura (guardado no banco ou recém-gerado) contra a pública
/// registrada em `kin_meta` (para a chave nova, a própria): o `SignatureKeyPair::read` do openmls usa a
/// pública só como id e devolve o JSON guardado sem conferir o campo `public` contra ela nem a privada
/// contra a pública. Um par incoerente (banco adulterado) abriria e o device assinaria com uma chave que
/// ninguém valida (mudo). Recusa se o campo `public` do par não é `expected_public` ou se a pública do
/// par não é Ed25519 forte; para a privada, assina um desafio e confere com a pública do par.
pub(crate) fn ensure_signer_pair(
    signer: &SignatureKeyPair,
    expected_public: &[u8],
) -> Result<(), Error> {
    const PROBE: &[u8] = b"kin/signer-pair/v1";
    if signer.public() != expected_public {
        return Err(Error::SignerKeyMismatch);
    }
    let public = public_key_from_ed25519(signer.public()).map_err(|_| Error::SignerKeyMismatch)?;
    let signature = signer.sign(PROBE).map_err(|_| Error::SignerKeyMismatch)?;
    if !public.verify(PROBE, &signature) {
        return Err(Error::SignerKeyMismatch);
    }
    Ok(())
}

/// Classifica os metadados do device e recarrega signer e certificado nos dois presentes.
fn load_signer(provider: &Provider) -> Result<StoredSigner, Error> {
    let (signer, certificate) = (provider.meta(META_SIGNER)?, provider.meta(META_CERT)?);
    let (public, cert) = match (signer, certificate) {
        (None, None) => return Ok(StoredSigner::Absent),
        (Some(_), None) => return Ok(StoredSigner::Pending),
        (None, Some(_)) => return Ok(StoredSigner::PartialCertificate),
        (Some(public), Some(cert)) => (public, cert),
    };
    let signer = SignatureKeyPair::read(provider.storage(), &public, SignatureScheme::ED25519)
        .ok_or_else(|| Error::storage("chave de assinatura ausente no banco"))?;
    let cert = kin_identity::DeviceCertificate::from_bytes(&cert)?;
    Ok(StoredSigner::Complete(signer, Box::new(cert), public))
}

#[cfg(test)]
mod tests {
    use kin_identity::{DeviceKey, StandaloneIdentity};

    use super::*;

    #[test]
    fn signer_pair_with_a_malformed_or_weak_public_key_is_refused() {
        for public in [vec![0u8; 31], vec![0u8; 32]] {
            let malformed =
                SignatureKeyPair::from_raw(SignatureScheme::ED25519, vec![1u8; 32], public);
            let expected = malformed.public().to_vec();
            assert!(matches!(
                ensure_signer_pair(&malformed, &expected),
                Err(Error::SignerKeyMismatch)
            ));
        }
    }

    /// P31 (au5 a): a chave de rede de um Peer ID Ed25519 conhece o tombstone da própria identidade;
    /// outro Peer ID (inclusive um aleatório sem chave Ed25519 decodificável) não. Um tombstone de outra
    /// identidade com a mesma chave de rede não conta.
    #[test]
    fn is_own_network_key_revoked_matches_the_devices_peer_id_only() {
        let owner = StandaloneIdentity::generate();
        let other_owner = StandaloneIdentity::generate();
        let key = DeviceKey::generate();
        let device =
            CryptoDevice::new(&owner, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
        let revocation = owner.revoke_device(device.certificate(), 2).unwrap();
        device.store_revocation(&revocation).unwrap();

        assert!(device.is_own_network_key_revoked(&key.peer_id()).unwrap());
        assert!(
            !device
                .is_own_network_key_revoked(&DeviceKey::generate().peer_id())
                .unwrap()
        );
        assert!(
            !device
                .is_own_network_key_revoked(&PeerId::random())
                .unwrap()
        );

        // Outra identidade também pode assinar um tombstone com a mesma chave de rede; para um device de
        // uma terceira identidade, isso não é tombstone da própria identidade.
        let third_owner = StandaloneIdentity::generate();
        let third =
            CryptoDevice::new(&third_owner, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
        let forged = other_owner
            .authorize_device(
                &key.public_key(),
                &key.public_key(),
                &key.nostr_public_key(),
                1,
            )
            .unwrap();
        let forged_revocation = other_owner.revoke_device(&forged, 2).unwrap();
        third.store_revocation(&forged_revocation).unwrap();
        assert!(
            !third.is_own_network_key_revoked(&key.peer_id()).unwrap(),
            "tombstone de outra identidade não bate por network_key"
        );

        // Peer ID em multihash identidade com o protobuf da mesma chave em ordem não canônica: o parse
        // decodifica a chave, mas o roundtrip não confere com o Peer ID; não vira tombstone.
        let canonical = key.public_key().encode_protobuf();
        assert_eq!(&canonical[..4], &[0x08, 0x01, 0x12, 0x20], "premissa");
        let mut reordered = vec![0x12, 0x20];
        reordered.extend_from_slice(&canonical[4..]);
        reordered.extend_from_slice(&[0x08, 0x01]);
        assert!(
            PublicKey::try_decode_protobuf(&reordered).is_ok(),
            "premissa"
        );
        let mut multihash = vec![0x00, reordered.len() as u8];
        multihash.extend_from_slice(&reordered);
        let noncanonical = PeerId::from_bytes(&multihash).unwrap();
        assert_ne!(noncanonical, key.peer_id(), "premissa");
        assert!(!device.is_own_network_key_revoked(&noncanonical).unwrap());
    }

    #[test]
    fn key_package_certificate_extracts_the_leaf_certificate_and_checks_its_key() {
        let identity = StandaloneIdentity::generate();
        let key = DeviceKey::generate();
        let device =
            CryptoDevice::new(&identity, &key.public_key(), &key.nostr_public_key(), 1).unwrap();
        let good = device.key_package().unwrap();
        let cert = device.key_package_certificate(&good).unwrap();
        assert_eq!(&cert, device.certificate());
        assert!(matches!(
            device.key_package_certificate(&[1, 2, 3]),
            Err(Error::Malformed)
        ));

        let other = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let mismatched = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &device.0.provider,
                &other,
                CredentialWithKey {
                    credential: BasicCredential::new(device.certificate().to_bytes()).into(),
                    signature_key: other.public().into(),
                },
            )
            .unwrap()
            .key_package()
            .tls_serialize_detached()
            .unwrap();
        assert!(matches!(
            device.key_package_certificate(&mismatched),
            Err(Error::InvalidCredential)
        ));
    }
}
