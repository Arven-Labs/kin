use kin_identity::{DeviceCertificate, IdentityId, NostrPublicKey, PeerId};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    GroupId, KeyPackageIn, LeafNode, MlsGroup, MlsGroupCreateConfig, MlsMessageBodyIn,
    MlsMessageIn, ProcessedMessageContent, Proposal, ProtocolVersion, Sender,
    SenderRatchetConfiguration, StagedWelcome,
};

use openmls_traits::OpenMlsProvider as _;

use crate::credential::Own;
use crate::device::CIPHERSUITE;
use crate::{CryptoDevice, Error, credential};

/// Quantas gerações atrás (e à frente) o MLS tolera numa mesma época: cobre a entrega fora de ordem.
const OUT_OF_ORDER_TOLERANCE: u32 = 10;
/// Quantas gerações à frente o receptor aceita pular numa mesma época. Pública para o `chat` conferir que a soma
/// dos orçamentos de reenvio (P19, P21) fica abaixo dela: acima disso o receptor recusa com
/// `Error::Mls("Generation is too far in the future ...")`, medido no CI (2000 puladas passam, 2001 não).
pub const MAX_FORWARD_DISTANCE: u32 = 2000;
/// Épocas passadas mantidas para decifrar mensagens que chegam depois de um commit.
const MAX_PAST_EPOCHS: usize = 3;
/// A conversa é 1:1 até a Fase 5 (grupos): recebe-se commit ou Welcome que a deixe com mais que isto.
const MAX_MEMBERS: usize = 2;

fn config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(
            OUT_OF_ORDER_TOLERANCE,
            MAX_FORWARD_DISTANCE,
        ))
        .max_past_epochs(MAX_PAST_EPOCHS)
        .build()
}

/// O que o chamador já sabe sobre o outro lado; cada campo informado é exigido (o que fica `None`
/// não é conferido). O Peer ID vem da conexão de rede e amarra a credencial MLS a ela (P15).
#[derive(Debug, Clone, Copy, Default)]
pub struct Expected<'a> {
    pub identity: Option<&'a IdentityId>,
    pub peer: Option<&'a PeerId>,
}

/// Resultado de [`Conversation::invite`].
#[derive(Debug, Clone)]
pub struct Invite {
    /// Commit que leva os membros atuais à nova época (em 1:1, o convidante está sozinho: ninguém
    /// precisa dele, mas em grupos maiores os outros membros precisam).
    pub commit: Vec<u8>,
    /// Welcome para o convidado entrar na conversa.
    pub welcome: Vec<u8>,
}

/// O que uma mensagem recebida produziu.
// `EpochChanged` é raro e a diferença de tamanho é só a `IdentityId`; encaixotar não compensa.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decrypted {
    /// Mensagem de aplicação decifrada.
    Message {
        sender: IdentityId,
        plaintext: Vec<u8>,
    },
    /// Era um commit; a conversa avançou de época.
    EpochChanged,
    /// Era uma proposta de outro membro; fica guardada até o committer emitir o commit (P9).
    ProposalQueued,
}

/// Conversa E2EE (grupo MLS). Só um dos lados deve emitir commits por vez (P9).
pub struct Conversation {
    device: CryptoDevice,
    group: MlsGroup,
}

impl Conversation {
    /// Cria uma conversa nova, só com este device.
    pub fn create(device: &CryptoDevice) -> Result<Self, Error> {
        let inner = &device.0;
        let group = MlsGroup::new(
            &inner.provider,
            &inner.signer,
            &config(),
            inner.credential.clone(),
        )
        .map_err(Error::mls)?;
        Ok(Self {
            device: device.clone(),
            group,
        })
    }

    /// Recarrega do banco uma conversa já existente; `None` se não houver com esse id.
    pub fn load(device: &CryptoDevice, id: &[u8]) -> Result<Option<Self>, Error> {
        let group = MlsGroup::load(device.0.provider.storage(), &GroupId::from_slice(id))
            .map_err(Error::mls)?;
        Ok(group.map(|group| Self {
            device: device.clone(),
            group,
        }))
    }

    /// Entra numa conversa a partir de um Welcome. Confere a credencial de todos os membros;
    /// `inviter` exige que algum outro membro do grupo satisfaça identidade e Peer ID informados.
    pub fn join(device: &CryptoDevice, welcome: &[u8], inviter: &Expected) -> Result<Self, Error> {
        let inner = &device.0;
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(|_| Error::Malformed)?
            .extract()
        else {
            return Err(Error::Malformed);
        };
        // Confere todos os membros com o Welcome ainda só "staged": se algo não bater, o grupo não
        // chega a ser gravado no banco (o KeyPackage, porém, já foi consumido pelo openmls).
        let staged =
            StagedWelcome::new_from_welcome(&inner.provider, config().join_config(), welcome, None)
                .map_err(|_| Error::NotForThisDevice)?;

        if staged.members().count() > MAX_MEMBERS {
            return Err(Error::TooManyMembers);
        }
        let own = staged.own_leaf_index();
        let mut verified = Vec::new();
        let (mut found_identity, mut found_both) = (
            inviter.identity.is_none(),
            inviter.peer.is_none() && inviter.identity.is_none(),
        );
        for member in staged.members() {
            let who = credential::verify(
                &member.credential,
                &member.signature_key,
                &Expected::default(),
                &Own::of(inner),
                &inner.provider,
            )?;
            if member.index == own {
                continue;
            }
            found_identity |= inviter.identity.is_some_and(|id| id == &who.identity);
            found_both |= inviter.accepts(&who);
            verified.push(who);
        }
        if !found_identity {
            return Err(Error::UnexpectedIdentity);
        }
        if !found_both {
            return Err(Error::UnexpectedPeer);
        }
        // Só agora o par foi aceito (ADR 0031): marca o regime v4 antes de gravar o grupo, para uma falha de
        // leitura/escrita abortar a entrada em vez de deixar a conversa sem o trinco.
        for who in &verified {
            credential::mark_regime(who, &Own::of(inner), &inner.provider)?;
        }
        let group = staged.into_group(&inner.provider).map_err(Error::mls)?;
        Ok(Self {
            device: device.clone(),
            group,
        })
    }

    /// Identificador da conversa (igual nos dois lados).
    pub fn id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    /// Época atual do grupo; sobe a cada commit.
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Identidades dos outros membros.
    pub fn peers(&self) -> Result<Vec<IdentityId>, Error> {
        let own = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != own)
            .map(|m| credential::identity_of(&m.credential))
            .collect()
    }

    /// Peer IDs de rede certificados dos outros membros.
    pub fn peer_ids(&self) -> Result<Vec<PeerId>, Error> {
        let own = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != own)
            .map(|m| credential::peer_of(&m.credential))
            .collect()
    }

    /// Chaves Nostr certificadas dos outros membros, na mesma ordem de [`Self::peer_ids`].
    pub fn peer_nostr_keys(&self) -> Result<Vec<NostrPublicKey>, Error> {
        let own = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != own)
            .map(|m| credential::nostr_of(&m.credential))
            .collect()
    }

    /// Certificados (já verificados) dos outros membros: dão as 3 chaves do par, para o `chat` consultar a
    /// revogação com [`CryptoDevice::is_revoked`] (P30 3d-ii-a, ADR 0028).
    pub fn peer_certificates(&self) -> Result<Vec<DeviceCertificate>, Error> {
        let own = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != own)
            .map(|m| credential::certificate_of(&m.credential))
            .collect()
    }

    /// Apaga este grupo do banco (estado, segredos de época e propostas; a chave de assinatura fica).
    /// Irreversível: é o que derruba um par revogado (P30 3d-ii-a, ADR 0028). Quem chama apaga o label
    /// depois, com [`CryptoDevice::forget_conversation`].
    pub fn delete(mut self) -> Result<(), Error> {
        self.group
            .delete(self.device.0.provider.storage())
            .map_err(Error::mls)
    }

    /// O leaf novo de um `Update` (proposta, ou `UpdatePath` de um commit) de `sender` tem de continuar
    /// sendo o **mesmo device**: `verify` com a identidade e o Peer ID que ele tem hoje no grupo, sem
    /// tombstone, e com as mesmas chaves de assinatura e Nostr (decisão do dono: as 4 chaves iguais; um
    /// certificado renovado com as mesmas chaves passa). O MLS não confere isso: sem a checagem, um par
    /// revogado "viraria" outro certificado válido dentro do grupo (P31 q).
    fn verify_continuity(&self, leaf: &LeafNode, sender: &Sender) -> Result<(), Error> {
        let Sender::Member(index) = sender else {
            return Err(Error::Unsupported);
        };
        let member = self.group.member_at(*index).ok_or(Error::Malformed)?;
        let current = credential::certificate_of(&member.credential)?;
        let (identity, peer) = (current.identity().clone(), current.network_peer_id());
        credential::verify(
            leaf.credential(),
            leaf.signature_key().as_slice(),
            &Expected {
                identity: Some(&identity),
                peer: Some(&peer),
            },
            &Own::of(&self.device.0),
            &self.device.0.provider,
        )?;
        // Identidade e Peer ID (a chave de rede) já conferem; faltam a chave de assinatura e a Nostr (as
        // 4 chaves do tombstone, ADR 0023). Sem isso, um certificado válido da mesma identidade e do mesmo
        // device trocaria em silêncio a chave Nostr, que é para onde o mailbox entrega (auditoria I1).
        let next = credential::certificate_of(leaf.credential())?;
        if next.signing_key != current.signing_key || next.nostr_key != current.nostr_key {
            return Err(Error::DeviceKeysChanged);
        }
        Ok(())
    }

    /// Reconferência das propostas `Update` guardadas que o openmls vai efetivar (P31 aq): um tombstone ou
    /// o trinco v4 que chegue entre o ingest e o commit precisa recusar antes de a fila ser consumida. O
    /// openmls usa só a **última** `Update` de cada membro (`filter_proposals`: "Only keep the last
    /// Update"); uma anterior superada fica de fora, como fica no commit. `decrypt` só guarda `Update`.
    fn verify_pending_updates(&self) -> Result<(), Error> {
        let mut latest: Vec<(u32, &LeafNode, Sender)> = Vec::new();
        for proposal in self.group.pending_proposals() {
            let Proposal::Update(update) = proposal.proposal() else {
                continue;
            };
            let Sender::Member(index) = proposal.sender() else {
                return Err(Error::Unsupported);
            };
            let leaf = update.leaf_node();
            if let Some(slot) = latest
                .iter_mut()
                .find(|(member, _, _)| *member == index.u32())
            {
                slot.1 = leaf;
            } else {
                latest.push((index.u32(), leaf, proposal.sender().clone()));
            }
        }
        for (_, leaf, sender) in latest {
            self.verify_continuity(leaf, &sender)?;
        }
        Ok(())
    }

    /// Convida o dono do KeyPackage. Valida o KeyPackage e a credencial dele antes de aceitar;
    /// `expected` exige identidade e/ou Peer ID de rede específicos. As propostas `Update` guardadas são
    /// reconferidas antes de consumir a fila (P31 aq): `add_members` consome a fila do mesmo jeito que o commit.
    pub fn invite(&mut self, key_package: &[u8], expected: &Expected) -> Result<Invite, Error> {
        let inner = &self.device.0;
        let key_package = KeyPackageIn::tls_deserialize_exact(key_package)
            .map_err(|_| Error::Malformed)?
            .validate(inner.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| Error::Malformed)?;
        let who = credential::verify(
            key_package.leaf_node().credential(),
            key_package.leaf_node().signature_key().as_slice(),
            expected,
            &Own::of(inner),
            &inner.provider,
        )?;
        // A fila é conferida depois de validar o convidado (mantém a precedência dos erros dele) e antes de
        // marcar o regime (uma recusa da fila não pode deixar a marca de um convidado que não entrou).
        // O par é aceito a partir daqui (o `expected` já conferiu): marca o regime v4 antes de gravar o
        // commit (ADR 0031). Se o `add_members` falhar depois, a marca fica, na direção segura.
        credential::mark_regime(&who, &Own::of(inner), &inner.provider)?;
        self.verify_pending_updates()?;

        let (commit, welcome, _) = self
            .group
            .add_members(
                &inner.provider,
                &inner.signer,
                core::slice::from_ref(&key_package),
            )
            .map_err(Error::mls)?;
        self.group
            .merge_pending_commit(&inner.provider)
            .map_err(Error::mls)?;
        Ok(Invite {
            commit: commit.to_bytes().map_err(Error::mls)?,
            welcome: welcome.to_bytes().map_err(Error::mls)?,
        })
    }

    /// Este device é o committer da conversa (P9)? Só ele emite commits.
    ///
    /// O committer é o membro de menor índice de folha: em 1:1, quem criou a conversa. A regra é
    /// determinística e igual em todos os devices, então ninguém precisa combinar nada pela rede.
    pub fn is_committer(&self) -> bool {
        let own = self.group.own_leaf_index();
        self.group.members().all(|m| m.index >= own)
    }

    /// Propõe renovar a chave deste membro (Update proposal). Qualquer membro pode; quem efetiva é o
    /// committer, com [`Self::commit_pending`].
    pub fn propose_rotation(&mut self) -> Result<Vec<u8>, Error> {
        let inner = &self.device.0;
        let (proposal, _) = self
            .group
            .propose_self_update(
                &inner.provider,
                &inner.signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .map_err(Error::mls)?;
        proposal.to_bytes().map_err(Error::mls)
    }

    /// Efetiva as propostas guardadas num commit para os outros membros, que o aplicam com
    /// [`Self::decrypt`]. Só o committer (P9): sem isso, dois lados poderiam commitar da mesma época.
    /// As propostas `Update` guardadas são reconferidas aqui (P31 aq): um tombstone ou o trinco v4 que
    /// chegue entre o ingest e o commit recusa antes de a fila ser consumida. Uma recusa deixa a proposta
    /// ofensora na fila (`encrypt` recusa com proposta pendente e não há API para limpá-la): o chamador
    /// deve descartar a conversa (`delete`), não seguir usando-a.
    pub fn commit_pending(&mut self) -> Result<Vec<u8>, Error> {
        if !self.is_committer() {
            return Err(Error::NotCommitter);
        }
        self.verify_pending_updates()?;
        let inner = &self.device.0;
        let (commit, _welcome, _) = self
            .group
            .commit_to_pending_proposals(&inner.provider, &inner.signer)
            .map_err(Error::mls)?;
        self.group
            .merge_pending_commit(&inner.provider)
            .map_err(Error::mls)?;
        commit.to_bytes().map_err(Error::mls)
    }

    /// Renova as chaves do grupo (post-compromise security). Devolve o commit para os outros
    /// membros, que o aplicam com [`Self::decrypt`]. Só o committer (P9); os demais usam
    /// [`Self::propose_rotation`]. As propostas `Update` guardadas são reconferidas antes (P31 aq): o
    /// `self_update` do openmls também consome a fila.
    pub fn rotate_keys(&mut self) -> Result<Vec<u8>, Error> {
        if !self.is_committer() {
            return Err(Error::NotCommitter);
        }
        self.verify_pending_updates()?;
        let inner = &self.device.0;
        let bundle = self
            .group
            .self_update(
                &inner.provider,
                &inner.signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .map_err(Error::mls)?;
        self.group
            .merge_pending_commit(&inner.provider)
            .map_err(Error::mls)?;
        bundle.into_commit().to_bytes().map_err(Error::mls)
    }

    /// Cifra `plaintext` para os outros membros.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let inner = &self.device.0;
        self.group
            .create_message(&inner.provider, &inner.signer, plaintext)
            .map_err(Error::mls)?
            .to_bytes()
            .map_err(Error::mls)
    }

    /// Processa uma mensagem recebida (aplicação ou commit). Idempotente: reentregas viram
    /// [`Error::Duplicate`], sem alterar o estado.
    pub fn decrypt(&mut self, bytes: &[u8]) -> Result<Decrypted, Error> {
        let inner = &self.device.0;
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|_| Error::Malformed)?
            .try_into_protocol_message()
            .map_err(|_| Error::Malformed)?;
        let processed = self
            .group
            .process_message(&inner.provider, message)
            .map_err(map_process_error)?;

        let sender = credential::identity_of(processed.credential())?;
        let framing_sender = processed.sender().clone();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(Decrypted::Message {
                sender,
                plaintext: m.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Antes de mesclar: o commit só é gravado se o grupo continuar com até 2 membros.
                if self.group.members().count() + staged.add_proposals().count() > MAX_MEMBERS {
                    return Err(Error::TooManyMembers);
                }
                for add in staged.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    credential::verify(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &Expected::default(),
                        &Own::of(inner),
                        &inner.provider,
                    )?;
                }
                // Os leaves novos de Update (o `UpdatePath` do commit e as propostas Update que ele
                // efetiva) continuam sendo o mesmo device de quem os enviou (P31 q).
                if let Some(leaf) = staged.update_path_leaf_node() {
                    self.verify_continuity(leaf, &framing_sender)?;
                }
                for update in staged.update_proposals() {
                    self.verify_continuity(update.update_proposal().leaf_node(), update.sender())?;
                }
                self.group
                    .merge_staged_commit(&inner.provider, *staged)
                    .map_err(Error::mls)?;
                Ok(Decrypted::EpochChanged)
            }
            // Só Update: Add/Remove soltos de um peer não podem entrar na fila que o committer
            // efetiva depois, ou o peer escolheria quem entra e quem sai da conversa.
            ProcessedMessageContent::ProposalMessage(proposal)
                if matches!(proposal.proposal(), Proposal::Update(_)) =>
            {
                if let Proposal::Update(update) = proposal.proposal() {
                    self.verify_continuity(update.leaf_node(), &framing_sender)?;
                }
                self.group
                    .store_pending_proposal(inner.provider.storage(), *proposal)
                    .map_err(Error::mls)?;
                Ok(Decrypted::ProposalQueued)
            }
            _ => Err(Error::Unsupported),
        }
    }
}

fn map_process_error<S: std::error::Error>(e: openmls::prelude::ProcessMessageError<S>) -> Error {
    use openmls::prelude::ProcessMessageError as P;
    use openmls::prelude::ValidationError as V;
    match &e {
        P::ValidationError(V::UnableToDecrypt(inner)) => {
            let text = inner.to_string();
            if text.contains("deleted to preserve forward secrecy") {
                Error::Duplicate
            } else if text.contains("too old") {
                Error::TooOld
            } else {
                Error::mls(e)
            }
        }
        P::ValidationError(V::NoPastEpochData) => Error::TooOld,
        P::ValidationError(V::WrongGroupId) => Error::WrongConversation,
        P::ValidationError(V::WrongEpoch) => Error::UnknownEpoch,
        _ => Error::mls(e),
    }
}

/// Testes que precisam do grupo MLS (campo privado) para forjar um `Update`: o MLS assina o leaf novo
/// com a chave nova e o enquadramento com a antiga, então só dá para forjar por baixo da API pública
/// (P30 3d-ii-a, ADR 0028; P31 q).
#[cfg(test)]
mod tests {
    use kin_identity::{
        AuthorityIdentity, AuthorityKey, DeviceKey, IdentityProvider, StandaloneIdentity,
    };
    use openmls::credentials::NewSignerBundle;
    use openmls::prelude::{BasicCredential, CredentialWithKey, LeafNodeParameters};

    use super::*;

    fn device_of(identity: &StandaloneIdentity) -> CryptoDevice {
        let net = DeviceKey::generate();
        CryptoDevice::new(identity, &net.public_key(), &net.nostr_public_key(), 1).unwrap()
    }

    /// Ana (committer) e Bia na mesma conversa; devolve também a identidade de Bia.
    fn pair() -> (StandaloneIdentity, Conversation, Conversation) {
        let p = pair_full();
        (p.bia_id, p.conv_ana, p.conv_bia)
    }

    /// A conversa de Ana e Bia com tudo o que os testes de continuidade precisam.
    struct Pair {
        ana: CryptoDevice,
        bia_id: StandaloneIdentity,
        bia_net: DeviceKey,
        conv_ana: Conversation,
        conv_bia: Conversation,
    }

    fn pair_full() -> Pair {
        let (ana_id, bia_id) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let bia_net = DeviceKey::generate();
        let ana = device_of(&ana_id);
        let bia = CryptoDevice::new(
            &bia_id,
            &bia_net.public_key(),
            &bia_net.nostr_public_key(),
            1,
        )
        .unwrap();
        let mut conv_ana = Conversation::create(&ana).unwrap();
        let invite = conv_ana
            .invite(&bia.key_package().unwrap(), &Expected::default())
            .unwrap();
        let conv_bia = Conversation::join(&bia, &invite.welcome, &Expected::default()).unwrap();
        Pair {
            ana,
            bia_id,
            bia_net,
            conv_ana,
            conv_bia,
        }
    }

    /// Um Update de `conv` cujo leaf novo traz a credencial de `rogue` (assinado pela chave de `rogue`),
    /// com o enquadramento ainda assinado pela chave atual de `conv`.
    fn forged_update(conv: &mut Conversation, rogue: &CryptoDevice) -> Vec<u8> {
        let inner = &conv.device.0;
        let (message, _) = conv
            .group
            .propose_self_update_with_new_signer(
                &inner.provider,
                &inner.signer,
                NewSignerBundle {
                    signer: &rogue.0.signer,
                    credential_with_key: rogue.0.credential.clone(),
                },
                LeafNodeParameters::default(),
            )
            .unwrap();
        message.to_bytes().unwrap()
    }

    /// Um commit de `conv` com `UpdatePath` cujo leaf novo traz a credencial de `rogue`.
    fn forged_commit(conv: &mut Conversation, rogue: &CryptoDevice) -> Vec<u8> {
        let inner = &conv.device.0;
        let bundle = conv
            .group
            .self_update_with_new_signer(
                &inner.provider,
                &inner.signer,
                NewSignerBundle {
                    signer: &rogue.0.signer,
                    credential_with_key: rogue.0.credential.clone(),
                },
                LeafNodeParameters::default(),
            )
            .unwrap();
        bundle.into_commit().to_bytes().unwrap()
    }

    #[test]
    fn an_update_proposal_with_another_identity_is_refused() {
        let (_, mut conv_ana, mut conv_bia) = pair();
        let rogue = device_of(&StandaloneIdentity::generate());

        let forged = forged_update(&mut conv_bia, &rogue);

        assert!(matches!(
            conv_ana.decrypt(&forged),
            Err(Error::UnexpectedIdentity)
        ));
    }

    /// Mesma identidade, mas outro device (outro Peer ID): também não é a continuação de Bia.
    #[test]
    fn an_update_proposal_with_another_peer_id_is_refused() {
        let (bia_id, mut conv_ana, mut conv_bia) = pair();
        let other_device = device_of(&bia_id);

        let forged = forged_update(&mut conv_bia, &other_device);

        assert!(matches!(
            conv_ana.decrypt(&forged),
            Err(Error::UnexpectedPeer)
        ));
    }

    #[test]
    fn a_commit_with_an_update_path_with_another_identity_is_refused() {
        let (_, mut conv_ana, mut conv_bia) = pair();
        let rogue = device_of(&StandaloneIdentity::generate());

        let forged = forged_commit(&mut conv_bia, &rogue);

        assert!(matches!(
            conv_ana.decrypt(&forged),
            Err(Error::UnexpectedIdentity)
        ));
    }

    /// Mesma identidade e mesmo Peer ID, mas **outra chave Nostr** (certificado novo e válido): o `Update`
    /// não pode trocar para onde os relays entregam o que é do membro (auditoria da 3d-ii-a, I1).
    #[test]
    fn an_update_proposal_with_another_nostr_key_is_refused() {
        let mut p = pair_full();
        let rogue = CryptoDevice::new(
            &p.bia_id,
            &p.bia_net.public_key(),
            &DeviceKey::generate().nostr_public_key(),
            2,
        )
        .unwrap();

        let forged = forged_update(&mut p.conv_bia, &rogue);

        assert!(matches!(
            p.conv_ana.decrypt(&forged),
            Err(Error::DeviceKeysChanged)
        ));
    }

    /// Mesma identidade, Peer ID e chave Nostr, mas **outra chave de assinatura** (certificado novo): a
    /// rotação de chave MLS com certificado novo ainda não existe (decisão do dono: as 4 chaves iguais).
    #[test]
    fn an_update_proposal_with_another_signing_key_is_refused() {
        let mut p = pair_full();
        let rogue = CryptoDevice::new(
            &p.bia_id,
            &p.bia_net.public_key(),
            &p.bia_net.nostr_public_key(),
            2,
        )
        .unwrap();

        let forged = forged_update(&mut p.conv_bia, &rogue);

        assert!(matches!(
            p.conv_ana.decrypt(&forged),
            Err(Error::DeviceKeysChanged)
        ));
    }

    /// O mesmo para o `UpdatePath` de um commit.
    #[test]
    fn a_commit_with_an_update_path_with_another_nostr_key_is_refused() {
        let mut p = pair_full();
        let rogue = CryptoDevice::new(
            &p.bia_id,
            &p.bia_net.public_key(),
            &DeviceKey::generate().nostr_public_key(),
            2,
        )
        .unwrap();

        let forged = forged_commit(&mut p.conv_bia, &rogue);

        assert!(matches!(
            p.conv_ana.decrypt(&forged),
            Err(Error::DeviceKeysChanged)
        ));
    }

    /// Um Update do mesmo device cujo certificado tem tombstone é `Revoked` (ADR 0027 dentro da continuidade).
    #[test]
    fn a_legitimate_rotation_from_a_revoked_device_is_refused() {
        let mut p = pair_full();
        let cert = p.conv_ana.peer_certificates().unwrap().remove(0);
        p.ana
            .store_revocation(&p.bia_id.revoke_device(&cert, 2_000).unwrap())
            .unwrap();

        let proposal = p.conv_bia.propose_rotation().unwrap();

        assert!(matches!(p.conv_ana.decrypt(&proposal), Err(Error::Revoked)));
    }

    /// A rejeição não mexe no estado: a época e a conversa seguem como estavam e a seguinte mensagem boa passa.
    #[test]
    fn a_refused_update_leaves_the_conversation_usable() {
        let mut p = pair_full();
        let rogue = device_of(&StandaloneIdentity::generate());
        let epoch = p.conv_ana.epoch();

        let forged = forged_update(&mut p.conv_bia, &rogue);
        assert!(p.conv_ana.decrypt(&forged).is_err());

        // Se a proposta forjada tivesse entrado na fila de Ana, ela não conseguiria cifrar ("pending
        // proposal exists"). O grupo de Bia é que ficou com a proposta dela, por isso é Ana quem fala.
        assert_eq!(p.conv_ana.epoch(), epoch);
        let hello = p.conv_ana.encrypt(b"oi").unwrap();
        assert!(matches!(
            p.conv_bia.decrypt(&hello),
            Ok(Decrypted::Message { .. })
        ));
    }

    /// Põe na fila de Ana uma proposta `Update` legítima de Bia (P31 aq).
    fn queue_bia_rotation(p: &mut Pair) {
        let proposal = p.conv_bia.propose_rotation().unwrap();
        assert!(matches!(
            p.conv_ana.decrypt(&proposal),
            Ok(Decrypted::ProposalQueued)
        ));
    }

    /// Revoga o device de Bia no store de Ana depois de a proposta entrar na fila.
    fn revoke_bia_in_ana(p: &Pair) {
        let certificate = p.conv_ana.peer_certificates().unwrap().remove(0);
        p.ana
            .store_revocation(&p.bia_id.revoke_device(&certificate, 2_000).unwrap())
            .unwrap();
    }

    /// Marca a identidade de Bia no trinco v4 de Ana depois de a proposta entrar na fila.
    fn latch_bia_in_ana(p: &Pair) {
        p.ana
            .0
            .provider
            .mark_authority_regime(&p.bia_id.id())
            .unwrap();
    }

    /// Device de uma identidade nova certificado pela autoridade (v4).
    fn v4_device(master: &StandaloneIdentity) -> CryptoDevice {
        let authority = AuthorityKey::generate();
        let certificate = master
            .certify_authority(&authority.public_key(), 1_000)
            .unwrap();
        let primary = AuthorityIdentity::new(authority, certificate).unwrap();
        let network = DeviceKey::generate();
        CryptoDevice::new(
            &primary,
            &network.public_key(),
            &network.nostr_public_key(),
            2_000,
        )
        .unwrap()
    }

    /// Segunda `Update` de Bia (v4, mesmas chaves da v3 atual): fixa a seleção da última por membro.
    fn bia_v4_update(p: &mut Pair) -> (Vec<u8>, DeviceCertificate) {
        let authority = AuthorityKey::generate();
        let certificate = p
            .bia_id
            .certify_authority(&authority.public_key(), 1_000)
            .unwrap();
        let primary = AuthorityIdentity::new(authority, certificate).unwrap();
        let device = p.conv_bia.device.clone();
        let current = &device.0.certificate;
        let v4 = primary
            .authorize_device(
                &current.signing_key,
                &current.network_key,
                &current.nostr_key,
                2_000,
            )
            .unwrap();
        let inner = &device.0;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(v4.to_bytes()).into(),
            signature_key: inner.signer.public().into(),
        };
        let (message, _) = p
            .conv_bia
            .group
            .propose_self_update_with_new_signer(
                &inner.provider,
                &inner.signer,
                NewSignerBundle {
                    signer: &inner.signer,
                    credential_with_key: credential,
                },
                LeafNodeParameters::default(),
            )
            .unwrap();
        (message.to_bytes().unwrap(), v4)
    }

    /// A recusa não consome a proposta nem deixa commit pendente: a fila continua com a ofensora.
    fn assert_queued_update_remains(conversation: &Conversation) {
        assert_eq!(conversation.group.pending_proposals().count(), 1);
        assert!(conversation.group.pending_commit().is_none());
    }

    /// P31 (aq): a proposta `Update` já na fila do committer é conferida de novo na hora do commit. Se o
    /// device dela ganhou tombstone depois de a proposta entrar na fila, `commit_pending` recusa e a época
    /// não anda (sem isso o committer efetivaria uma proposta de um device revogado). A fila fica intacta.
    #[test]
    fn a_pending_update_from_a_revoked_device_is_refused_at_commit() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        revoke_bia_in_ana(&p);
        let epoch = p.conv_ana.epoch();

        assert!(matches!(p.conv_ana.commit_pending(), Err(Error::Revoked)));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_queued_update_remains(&p.conv_ana);
        assert!(matches!(p.conv_ana.commit_pending(), Err(Error::Revoked)));
    }

    /// O mesmo para o trinco v4: a identidade de quem propôs vira regime v4 depois de a proposta entrar
    /// na fila; o commit do committer recusa `Downgrade`, não avança a época e mantém a fila.
    #[test]
    fn a_pending_update_of_a_latched_identity_is_refused_at_commit() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        latch_bia_in_ana(&p);
        let epoch = p.conv_ana.epoch();

        assert!(matches!(p.conv_ana.commit_pending(), Err(Error::Downgrade)));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_queued_update_remains(&p.conv_ana);
        assert!(matches!(p.conv_ana.commit_pending(), Err(Error::Downgrade)));
    }

    /// P31 (aq), auditoria: `rotate_keys` usa `self_update`, que também consome a fila de propostas; a
    /// proposta já na fila é reconferida e a recusa não avança a época.
    #[test]
    fn a_pending_update_from_a_revoked_device_is_refused_by_rotate_keys() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        revoke_bia_in_ana(&p);
        let epoch = p.conv_ana.epoch();

        assert!(matches!(p.conv_ana.rotate_keys(), Err(Error::Revoked)));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_queued_update_remains(&p.conv_ana);
    }

    #[test]
    fn a_pending_update_of_a_latched_identity_is_refused_by_rotate_keys() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        latch_bia_in_ana(&p);
        let epoch = p.conv_ana.epoch();

        assert!(matches!(p.conv_ana.rotate_keys(), Err(Error::Downgrade)));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_queued_update_remains(&p.conv_ana);
    }

    /// P31 (aq), auditoria: `invite` usa `add_members`, que também consome a fila; a proposta revogada
    /// recusa o convite antes de mudar membros ou época.
    #[test]
    fn a_pending_update_from_a_revoked_device_is_refused_by_invite() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        revoke_bia_in_ana(&p);
        let cleo = device_of(&StandaloneIdentity::generate());
        let key_package = cleo.key_package().unwrap();
        let epoch = p.conv_ana.epoch();
        let members = p.conv_ana.group.members().count();

        assert!(matches!(
            p.conv_ana.invite(&key_package, &Expected::default()),
            Err(Error::Revoked)
        ));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_eq!(p.conv_ana.group.members().count(), members);
        assert_queued_update_remains(&p.conv_ana);
    }

    /// O trinco v4 recusa o convite antes de mudar membros ou época.
    #[test]
    fn a_pending_update_of_a_latched_identity_is_refused_by_invite() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        latch_bia_in_ana(&p);
        let cleo = device_of(&StandaloneIdentity::generate());
        let key_package = cleo.key_package().unwrap();
        let epoch = p.conv_ana.epoch();
        let members = p.conv_ana.group.members().count();

        assert!(matches!(
            p.conv_ana.invite(&key_package, &Expected::default()),
            Err(Error::Downgrade)
        ));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_eq!(p.conv_ana.group.members().count(), members);
        assert_queued_update_remains(&p.conv_ana);
    }

    /// P31 (aq): `invite` confere a fila antes de `mark_regime`. Com convidado v4 e fila ofensora, o
    /// convite recusa e o trinco da identidade do convidado não é marcado.
    #[test]
    fn a_refused_invite_does_not_mark_the_v4_guest_regime() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        revoke_bia_in_ana(&p);
        let cleo_id = StandaloneIdentity::generate();
        let cleo = v4_device(&cleo_id);
        let key_package = cleo.key_package().unwrap();
        let epoch = p.conv_ana.epoch();
        let members = p.conv_ana.group.members().count();

        assert!(matches!(
            p.conv_ana.invite(&key_package, &Expected::default()),
            Err(Error::Revoked)
        ));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_eq!(p.conv_ana.group.members().count(), members);
        assert_queued_update_remains(&p.conv_ana);
        assert!(!p.ana.0.provider.is_authority_regime(&cleo_id.id()).unwrap());
    }

    /// Controle do teste acima: com a fila limpa, o convidado v4 entra e marca o trinco.
    #[test]
    fn a_successful_invite_marks_the_v4_guest_regime() {
        let ana = device_of(&StandaloneIdentity::generate());
        let mut conv = Conversation::create(&ana).unwrap();
        let cleo_id = StandaloneIdentity::generate();
        let cleo = v4_device(&cleo_id);
        let key_package = cleo.key_package().unwrap();

        assert!(conv.invite(&key_package, &Expected::default()).is_ok());
        assert!(ana.0.provider.is_authority_regime(&cleo_id.id()).unwrap());
    }

    /// P31 (aq): com duas `Update` do mesmo membro, o openmls efetiva só a última (`filter_proposals`);
    /// `verify_pending_updates` confere só ela. A primeira (v3) vira `Downgrade` quando o trinco v4 sobe
    /// depois do ingest (fixado em `a_pending_update_of_a_latched_identity_is_refused_at_commit`); a
    /// segunda (v4, mesmas chaves) é válida e é a credencial que sobra no grupo depois do commit.
    #[test]
    fn only_the_last_update_of_a_member_is_checked() {
        let mut p = pair_full();
        let v3_update = p.conv_bia.propose_rotation().unwrap();
        assert!(matches!(
            p.conv_ana.decrypt(&v3_update),
            Ok(Decrypted::ProposalQueued)
        ));
        latch_bia_in_ana(&p);
        let (v4_update, v4_cert) = bia_v4_update(&mut p);
        assert!(matches!(
            p.conv_ana.decrypt(&v4_update),
            Ok(Decrypted::ProposalQueued)
        ));
        assert_eq!(p.conv_ana.group.pending_proposals().count(), 2);
        let epoch = p.conv_ana.epoch();

        let commit = p.conv_ana.commit_pending().unwrap();
        assert_eq!(p.conv_ana.epoch(), epoch + 1);
        assert_eq!(p.conv_ana.group.pending_proposals().count(), 0);
        assert_eq!(
            p.conv_ana.peer_certificates().unwrap()[0].to_bytes(),
            v4_cert.to_bytes()
        );
        assert!(matches!(
            p.conv_bia.decrypt(&commit),
            Ok(Decrypted::EpochChanged)
        ));
    }

    /// P31 (aq): a seleção é por membro. A `Update` própria do committer (Ana) não esconde a de Bia:
    /// com a de Bia revogada, o commit recusa mesmo com a própria válida vindo depois na fila.
    #[test]
    fn an_own_update_does_not_hide_a_revoked_member_update() {
        let mut p = pair_full();
        queue_bia_rotation(&mut p);
        p.conv_ana.propose_rotation().unwrap();
        assert_eq!(p.conv_ana.group.pending_proposals().count(), 2);
        assert_eq!(
            p.conv_ana
                .group
                .pending_proposals()
                .last()
                .unwrap()
                .sender(),
            &Sender::Member(p.conv_ana.group.own_leaf_index())
        );
        revoke_bia_in_ana(&p);
        let epoch = p.conv_ana.epoch();

        assert!(matches!(p.conv_ana.commit_pending(), Err(Error::Revoked)));
        assert_eq!(p.conv_ana.epoch(), epoch);
        assert_eq!(p.conv_ana.group.pending_proposals().count(), 2);
        assert!(p.conv_ana.group.pending_commit().is_none());
    }

    /// A rotação legítima (mesma credencial) segue aceita, como proposta e como commit.
    #[test]
    fn a_legitimate_rotation_is_still_accepted() {
        let (_, mut conv_ana, mut conv_bia) = pair();

        let proposal = conv_bia.propose_rotation().unwrap();
        assert!(matches!(
            conv_ana.decrypt(&proposal),
            Ok(Decrypted::ProposalQueued)
        ));

        let commit = conv_ana.rotate_keys().unwrap();
        assert!(matches!(
            conv_bia.decrypt(&commit),
            Ok(Decrypted::EpochChanged)
        ));
    }

    // ---- o `own` de `verify_continuity` (P30 (bc), auditoria S1 da 3e-ii-a) ----
    //
    // Uma rotação legítima (mesma credencial v3) de uma identidade que o receptor já viu em v4 é `Downgrade`
    // (ADR 0031). O `own` que `verify_continuity` passa a `verify` tem de ser a identidade do RECEPTOR: se
    // fosse a do remetente, a "identidade própria nunca é downgrade" a isentaria e a rotação passaria.

    /// Proposta `Update` legítima de Bia, cuja identidade Ana já viu em v4: recusada como `Downgrade`.
    #[test]
    fn a_legitimate_update_proposal_of_a_latched_identity_is_refused_as_a_downgrade() {
        let mut p = pair_full();
        p.ana
            .0
            .provider
            .mark_authority_regime(&p.bia_id.id())
            .unwrap();

        let proposal = p.conv_bia.propose_rotation().unwrap();

        assert!(matches!(
            p.conv_ana.decrypt(&proposal),
            Err(Error::Downgrade)
        ));
    }

    /// Commit legítimo de Ana (o `UpdatePath` da rotação), cuja identidade Bia já viu em v4: `Downgrade`,
    /// e a época de Bia não anda.
    #[test]
    fn a_legitimate_commit_of_a_latched_identity_is_refused_as_a_downgrade() {
        let mut p = pair_full();
        p.conv_bia
            .device
            .0
            .provider
            .mark_authority_regime(p.ana.identity())
            .unwrap();
        let epoch = p.conv_bia.epoch();

        let commit = p.conv_ana.rotate_keys().unwrap();

        assert!(matches!(p.conv_bia.decrypt(&commit), Err(Error::Downgrade)));
        assert_eq!(p.conv_bia.epoch(), epoch);
    }
}
