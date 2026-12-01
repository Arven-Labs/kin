use kin_identity::{DeviceCertificate, IdentityId, Issuer, NostrPublicKey, PeerId, ed25519_bytes};
use openmls::prelude::{BasicCredential, Credential};

use crate::device::Inner;
use crate::provider::Provider;
use crate::{Error, Expected};

/// Quem uma credencial MLS diz ser, já com a assinatura do certificado conferida.
pub(crate) struct Verified {
    pub(crate) identity: IdentityId,
    pub(crate) peer: PeerId,
    /// O certificado é v4 (emissor `Authority`)? Só o que decide o trinco por identidade (P30 3e-ii-a).
    pub(crate) authority: bool,
}

/// Quem é **este** device para o trinco (P30 bb, ADR 0031): a identidade dele e se o certificado dele é v4
/// (emissor `Authority`). Sai do certificado do próprio device, sem tabela.
pub(crate) struct Own<'a> {
    pub(crate) identity: &'a IdentityId,
    pub(crate) authority: bool,
}

impl<'a> Own<'a> {
    pub(crate) fn of(inner: &'a Inner) -> Self {
        Self {
            identity: &inner.identity,
            authority: {
                let _ = matches!(inner.certificate.issuer, Issuer::Authority(_));
                true
            },
        }
    }
}

/// Trinco por identidade (P30 3e-ii-a, ADR 0031): este certificado é um **v3** (da mestra) de uma
/// identidade que já foi aceita em regime v4? Um certificado v4 nunca é. Para a identidade **própria** não
/// há tabela: vale o regime **deste device** (P30 bb, ADR 0031 I1). Um device v3 (modo Master) convive com os
/// próprios irmãos; um device **v4** recusa um v3 da própria identidade, que só prova quem tem a mestra.
/// Erro de leitura é erro.
///
/// **Pré-condição:** o certificado já passou por `DeviceCertificate::verify`.
pub(crate) fn is_downgrade(
    cert: &DeviceCertificate,
    own: &Own,
    provider: &Provider,
) -> Result<bool, Error> {
    if matches!(cert.issuer, Issuer::Authority(_)) {
        return Ok(false);
    }
    if cert.identity() == own.identity {
        return Ok(own.authority);
    }
    provider.is_authority_regime(cert.identity())
}

/// Marca a identidade como em regime v4, **só** depois de o par ter sido aceito (ADR 0031): marcar em
/// todo `verify` deixaria um estranho, ou um KeyPackage ainda não aceito, gravar estado permanente.
pub(crate) fn mark_regime(who: &Verified, own: &Own, provider: &Provider) -> Result<(), Error> {
    if who.authority && &who.identity != own.identity {
        provider.mark_authority_regime(&who.identity)?;
    }
    Ok(())
}

impl Expected<'_> {
    /// O membro satisfaz todas as exigências informadas?
    pub(crate) fn accepts(&self, who: &Verified) -> bool {
        self.identity.is_none_or(|id| id == &who.identity)
            && self.peer.is_none_or(|peer| peer == &who.peer)
    }
}

/// Confere a credencial MLS e devolve a identidade e o Peer ID de rede a quem ela pertence.
///
/// A credencial carrega um `DeviceCertificate`. Aceitamos se (1) a assinatura do certificado vale,
/// (2) o certificado cobre exatamente a chave de assinatura MLS do membro (`signature_key`) e
/// (3) o device do certificado não tem tombstone em `provider`, (4) não é um v3 de identidade já em
/// regime v4 ([`is_downgrade`], `own` é a identidade e o regime deste device) e (5) identidade e Peer ID são os
/// esperados, nos campos que o chamador informou.
pub(crate) fn verify(
    credential: &Credential,
    signature_key: &[u8],
    expected: &Expected,
    own: &Own,
    provider: &Provider,
) -> Result<Verified, Error> {
    let cert = certificate_of(credential)?;
    if ed25519_bytes(&cert.signing_key)? != signature_key {
        return Err(Error::InvalidCredential);
    }
    // Ponto único da consulta (ADR 0023 I2): só depois de `certificate_of` ter conferido a assinatura do
    // certificado, porque `is_revoked` assume um certificado verificado. Falha fechada: erro de
    // leitura do store recusa com `Error::Storage` (diagnosticável, sem fingir que foi revogado).
    if provider.is_revoked(&cert)? {
        return Err(Error::Revoked);
    }
    if is_downgrade(&cert, own, provider)? {
        return Err(Error::Downgrade);
    }
    let who = Verified {
        peer: cert.network_peer_id(),
        identity: cert.identity().clone(),
        authority: matches!(cert.issuer, Issuer::Authority(_)),
    };
    if expected.identity.is_some_and(|id| id != &who.identity) {
        return Err(Error::UnexpectedIdentity);
    }
    if expected.peer.is_some_and(|peer| peer != &who.peer) {
        return Err(Error::UnexpectedPeer);
    }
    Ok(who)
}

/// Lê a identidade de uma credencial de um membro que já entrou. **Não é uma verificação**: o MLS não
/// confere revogação nem continuidade de identidade; quem decide aceitar um membro é [`verify`].
pub(crate) fn identity_of(credential: &Credential) -> Result<IdentityId, Error> {
    Ok(certificate_of(credential)?.identity().clone())
}

/// Lê o Peer ID de rede certificado numa credencial já validada pelo MLS.
pub(crate) fn peer_of(credential: &Credential) -> Result<PeerId, Error> {
    Ok(certificate_of(credential)?.network_peer_id())
}

/// Lê a chave Nostr certificada numa credencial já validada pelo MLS.
pub(crate) fn nostr_of(credential: &Credential) -> Result<NostrPublicKey, Error> {
    Ok(certificate_of(credential)?.nostr_key)
}

/// O certificado de uma credencial, com a assinatura da cadeia conferida (não consulta revogação nem
/// confere a chave MLS: quem aceita um membro é [`verify`]).
pub(crate) fn certificate_of(credential: &Credential) -> Result<DeviceCertificate, Error> {
    let basic =
        BasicCredential::try_from(credential.clone()).map_err(|_| Error::InvalidCredential)?;
    let cert =
        DeviceCertificate::from_bytes(basic.identity()).map_err(|_| Error::InvalidCredential)?;
    cert.verify().map_err(|_| Error::InvalidCredential)?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use kin_identity::{DeviceKey, IdentityProvider, PublicKey, StandaloneIdentity};

    use super::*;

    /// Os testes antigos não tratam o trinco: uma identidade própria qualquer (nunca a do certificado).
    /// O trinco tem testes próprios em `crates/crypto/tests/regime.rs`.
    fn verify(
        credential: &Credential,
        signature_key: &[u8],
        expected: &Expected,
        provider: &Provider,
    ) -> Result<Verified, Error> {
        let nobody = StandaloneIdentity::generate().id();
        let own = Own {
            identity: &nobody,
            authority: false,
        };
        super::verify(credential, signature_key, expected, &own, provider)
    }

    fn credential_for(cert: &DeviceCertificate) -> Credential {
        BasicCredential::new(cert.to_bytes()).into()
    }

    fn issue(
        id: &StandaloneIdentity,
        signing: &PublicKey,
        network: &PublicKey,
    ) -> DeviceCertificate {
        let nostr = DeviceKey::generate().nostr_public_key();
        id.authorize_device(signing, network, &nostr, 1).unwrap()
    }

    const ANY: Expected = Expected {
        identity: None,
        peer: None,
    };

    #[test]
    fn accepts_a_valid_certificate_that_covers_the_signing_key() {
        let id = StandaloneIdentity::generate();
        let (key, net) = (DeviceKey::generate(), DeviceKey::generate());
        let cert = issue(&id, &key.public_key(), &net.public_key());
        let raw = ed25519_bytes(&key.public_key()).unwrap();

        let who = verify(&credential_for(&cert), &raw, &ANY, &fresh()).unwrap();
        assert_eq!((who.identity, who.peer), (id.id(), net.peer_id()));
    }

    #[test]
    fn enforces_the_expected_network_peer() {
        let id = StandaloneIdentity::generate();
        let (key, net) = (DeviceKey::generate(), DeviceKey::generate());
        let cert = issue(&id, &key.public_key(), &net.public_key());
        let raw = ed25519_bytes(&key.public_key()).unwrap();
        let (cred, own_id) = (credential_for(&cert), id.id());

        let right = Expected {
            identity: Some(&own_id),
            peer: Some(&net.peer_id()),
        };
        assert!(verify(&cred, &raw, &right, &fresh()).is_ok());
        // Mesmo certificado válido, apresentado por outro Peer ID (o spoof do P15), é recusado.
        let other = DeviceKey::generate().peer_id();
        let wrong = Expected {
            identity: None,
            peer: Some(&other),
        };
        assert!(matches!(
            verify(&cred, &raw, &wrong, &fresh()),
            Err(Error::UnexpectedPeer)
        ));
    }

    #[test]
    fn rejects_a_certificate_that_covers_a_different_key() {
        let id = StandaloneIdentity::generate();
        let certified = DeviceKey::generate().public_key();
        let cert = issue(&id, &certified, &DeviceKey::generate().public_key());
        let other = ed25519_bytes(&DeviceKey::generate().public_key()).unwrap();

        assert!(matches!(
            verify(&credential_for(&cert), &other, &ANY, &fresh()),
            Err(Error::InvalidCredential)
        ));
    }

    #[test]
    fn rejects_a_forged_or_garbage_credential() {
        let id = StandaloneIdentity::generate();
        let key = DeviceKey::generate().public_key();
        let mut cert = issue(&id, &key, &DeviceKey::generate().public_key());
        // Alguém troca a identidade por outra, mantendo a assinatura original.
        cert.issuer = kin_identity::Issuer::Master(StandaloneIdentity::generate().id());
        let raw = ed25519_bytes(&key).unwrap();

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &ANY, &fresh()),
            Err(Error::InvalidCredential)
        ));
        let garbage: Credential = BasicCredential::new(b"lixo".to_vec()).into();
        assert!(matches!(
            verify(&garbage, &raw, &ANY, &fresh()),
            Err(Error::InvalidCredential)
        ));
    }

    // ---- revogação (P30 3d-i) ----

    /// Banco em memória, sem nenhum tombstone.
    fn fresh() -> Provider {
        Provider::open(None, None).unwrap()
    }

    /// Um certificado da `id`, com as chaves de signing/rede/Nostr, e o signing em bytes crus.
    fn device_of(id: &StandaloneIdentity) -> (DeviceCertificate, [u8; 32]) {
        let (key, net) = (DeviceKey::generate(), DeviceKey::generate());
        let cert = issue(id, &key.public_key(), &net.public_key());
        let raw = ed25519_bytes(&key.public_key()).unwrap();
        (cert, raw)
    }

    /// A identidade própria tem dois guardas (`is_downgrade` e `mark_regime`); cada um é fixado sozinho aqui
    /// (auditoria S1 da 3e-ii-a), porque pelo `regime.rs` o outro esconderia a ausência de um deles.
    ///
    /// P30 bb (ADR 0031, I1): a isenção da identidade própria deixou de ser total. Um device **v4** trata como
    /// downgrade um certificado v3 da própria identidade (quem roubou a mestra forja esse irmão); um device
    /// **v3** (modo Master) continua aceitando os próprios irmãos.
    #[test]
    fn a_v4_device_treats_a_v3_certificate_of_its_own_identity_as_a_downgrade() {
        let id = StandaloneIdentity::generate();
        let (cert, _) = device_of(&id);
        let provider = fresh();
        let (own_id, someone_else) = (id.id(), StandaloneIdentity::generate().id());
        let v4 = Own {
            identity: &own_id,
            authority: true,
        };
        let other_v4 = Own {
            identity: &someone_else,
            authority: true,
        };

        // Sem nenhuma marca no banco: só o fato de eu ser v4 e o certificado ser v3 da minha identidade.
        assert!(is_downgrade(&cert, &v4, &provider).unwrap());
        // O mesmo certificado, visto por quem é de outra identidade: só vale o trinco (sem marca, não é).
        assert!(!is_downgrade(&cert, &other_v4, &provider).unwrap());
        provider.mark_authority_regime(&own_id).unwrap();
        assert!(is_downgrade(&cert, &other_v4, &provider).unwrap());
    }

    #[test]
    fn a_v3_device_never_treats_its_own_identity_as_a_downgrade() {
        let id = StandaloneIdentity::generate();
        let (cert, _) = device_of(&id);
        let provider = fresh();
        let own_id = id.id();
        // Mesmo com a identidade na tabela do trinco, o device em modo Master convive com os próprios irmãos.
        provider.mark_authority_regime(&own_id).unwrap();
        let v3 = Own {
            identity: &own_id,
            authority: false,
        };

        assert!(!is_downgrade(&cert, &v3, &provider).unwrap());
    }

    #[test]
    fn the_own_identity_is_never_marked() {
        let id = StandaloneIdentity::generate();
        let (own_id, someone_else) = (id.id(), StandaloneIdentity::generate().id());
        let who = Verified {
            identity: own_id.clone(),
            peer: DeviceKey::generate().peer_id(),
            authority: true,
        };

        for authority in [true, false] {
            let clean = fresh();
            let own = Own {
                identity: &own_id,
                authority,
            };
            mark_regime(&who, &own, &clean).unwrap();
            assert!(!clean.is_authority_regime(&own_id).unwrap());
        }
        let clean = fresh();
        let other = Own {
            identity: &someone_else,
            authority: true,
        };
        mark_regime(&who, &other, &clean).unwrap();
        assert!(clean.is_authority_regime(&own_id).unwrap());
    }

    #[test]
    fn rejects_a_device_with_a_stored_tombstone() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let provider = fresh();
        provider
            .store_revocation(&id.revoke_device(&cert, 2).unwrap())
            .unwrap();

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &ANY, &provider),
            Err(Error::Revoked)
        ));
    }

    /// O tombstone é de UM device: outro device da mesma identidade segue aceito.
    #[test]
    fn a_tombstone_does_not_reject_another_device_of_the_same_identity() {
        let id = StandaloneIdentity::generate();
        let (revoked, _) = device_of(&id);
        let (other, raw) = device_of(&id);
        let provider = fresh();
        provider
            .store_revocation(&id.revoke_device(&revoked, 2).unwrap())
            .unwrap();

        assert!(verify(&credential_for(&other), &raw, &ANY, &provider).is_ok());
    }

    /// A chave da consulta tem as 3 chaves: mesma identidade e mesma chave de assinatura, mas rede (ou
    /// Nostr) diferente, é outro device (auditoria da 3d-i).
    #[test]
    fn a_tombstone_matches_all_three_keys_not_just_the_signing_key() {
        let id = StandaloneIdentity::generate();
        let key = DeviceKey::generate().public_key();
        let revoked = issue(&id, &key, &DeviceKey::generate().public_key());
        let same_signing_other_network = issue(&id, &key, &DeviceKey::generate().public_key());
        let raw = ed25519_bytes(&key).unwrap();
        let provider = fresh();
        provider
            .store_revocation(&id.revoke_device(&revoked, 2).unwrap())
            .unwrap();

        // `issue` sorteia a chave Nostr, então também difere nela.
        assert!(
            verify(
                &credential_for(&same_signing_other_network),
                &raw,
                &ANY,
                &provider
            )
            .is_ok()
        );
    }

    /// Ordem (auditoria I2 da 3b): a consulta vem DEPOIS da verificação do certificado. Um certificado
    /// com as chaves de um device revogado e a assinatura adulterada tem de ser `InvalidCredential`;
    /// consultar antes de verificar devolveria `Revoked` (e, com chaves sem tombstone, deixaria passar
    /// a consulta sem checar a assinatura).
    #[test]
    fn verifies_the_certificate_before_asking_about_revocation() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let provider = fresh();
        provider
            .store_revocation(&id.revoke_device(&cert, 2).unwrap())
            .unwrap();
        let mut forged = cert.clone();
        forged.signature[0] ^= 0xFF;

        assert!(matches!(
            verify(&credential_for(&forged), &raw, &ANY, &provider),
            Err(Error::InvalidCredential)
        ));
    }

    /// Falha fechada: se o store não pode ser lido, recusa com `Storage` (não aceita, e não finge `Revoked`).
    #[test]
    fn rejects_with_a_storage_error_when_the_revocation_store_cannot_be_read() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let provider = fresh();
        provider.break_revocation_store_for_test();

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &ANY, &provider),
            Err(Error::Storage(_))
        ));
    }

    // ---- ordem das recusas (P30 (bc), auditoria S1 da 3e-ii-a) ----
    //
    // Cada teste acende DUAS recusas ao mesmo tempo, para só a ordem decidir qual erro sai. O certificado
    // é v3 (da mestra) de `id`; o `own` do helper `verify` é outra identidade, então `Downgrade` é possível.

    /// Tombstone e trinco ao mesmo tempo: sai `Revoked` (a causa mais grave e mais específica).
    #[test]
    fn revoked_is_reported_before_downgrade() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let provider = fresh();
        provider
            .store_revocation(&id.revoke_device(&cert, 2).unwrap())
            .unwrap();
        provider.mark_authority_regime(&id.id()).unwrap();

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &ANY, &provider),
            Err(Error::Revoked)
        ));
    }

    /// Trinco e `Expected` errado ao mesmo tempo: sai `Downgrade`, não `UnexpectedIdentity`.
    #[test]
    fn downgrade_is_reported_before_an_unexpected_identity() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let provider = fresh();
        provider.mark_authority_regime(&id.id()).unwrap();
        let stranger = StandaloneIdentity::generate().id();
        let wrong = Expected {
            identity: Some(&stranger),
            peer: None,
        };

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &wrong, &provider),
            Err(Error::Downgrade)
        ));
    }

    /// Identidade e Peer ID errados ao mesmo tempo: sai `UnexpectedIdentity`.
    #[test]
    fn an_unexpected_identity_is_reported_before_an_unexpected_peer() {
        let id = StandaloneIdentity::generate();
        let (cert, raw) = device_of(&id);
        let stranger = StandaloneIdentity::generate().id();
        let other_peer = DeviceKey::generate().peer_id();
        let wrong = Expected {
            identity: Some(&stranger),
            peer: Some(&other_peer),
        };

        assert!(matches!(
            verify(&credential_for(&cert), &raw, &wrong, &fresh()),
            Err(Error::UnexpectedIdentity)
        ));
    }
}
