use libp2p_identity::{PeerId, PublicKey};

use crate::{DeviceCertificate, Error, NostrPublicKey};

/// ID estável de uma identidade: a chave pública mestra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityId(PublicKey);

impl IdentityId {
    /// Constrói o ID a partir da chave pública: recusa chave Ed25519 de ordem pequena
    /// ([`Error::WeakPublicKey`], P31 (c)). Para a própria chave gerada localmente, `from_trusted`.
    pub fn new(key: PublicKey) -> Result<Self, Error> {
        crate::device::ensure_strong(&key)?;
        Ok(Self(key))
    }

    /// Chave mestra gerada por um keypair local (nunca é ponto de ordem pequena): não usar com bytes
    /// de fora; para eles há [`Self::new`] e [`Self::from_base58`].
    pub(crate) fn from_trusted(key: PublicKey) -> Self {
        Self(key)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }

    /// Representação textual estável (a mesma do Peer ID derivado da chave mestra).
    pub fn to_base58(&self) -> String {
        self.0.to_peer_id().to_base58()
    }

    pub fn as_peer_id(&self) -> PeerId {
        self.0.to_peer_id()
    }

    /// Inverso de [`Self::to_base58`]: lê o texto que o primário imprime (P30 2d-ii-a2). Só aceita o
    /// Peer ID de uma chave Ed25519 que carrega a própria chave (multihash identidade); qualquer outra
    /// coisa é [`Error::InvalidIdentityId`], sem detalhe do que veio.
    pub fn from_base58(text: &str) -> Result<Self, Error> {
        // Um Peer ID Ed25519 em base58 tem ~52 caracteres; o teto barra entrada gigante antes do parse.
        if text.is_empty() || text.len() > 128 {
            return Err(Error::InvalidIdentityId);
        }
        let text = text.trim();
        let peer_id: PeerId = text.parse().map_err(|_| Error::InvalidIdentityId)?;
        // Multihash identidade: código 0x00, tamanho, chave protobuf. Qualquer outro formato não carrega
        // a chave (é só um hash), então não dá para voltar à identidade.
        let bytes = peer_id.to_bytes();
        let [0x00, len, key @ ..] = bytes.as_slice() else {
            return Err(Error::InvalidIdentityId);
        };
        if usize::from(*len) != key.len() {
            return Err(Error::InvalidIdentityId);
        }
        let key = PublicKey::try_decode_protobuf(key).map_err(|_| Error::InvalidIdentityId)?;
        if key.clone().try_into_ed25519().is_err() {
            return Err(Error::InvalidIdentityId);
        }
        // Confere o caminho de volta: o texto lido é exatamente o Peer ID desta chave.
        let id = IdentityId::new(key).map_err(|_| Error::InvalidIdentityId)?;
        if id.as_peer_id() != peer_id {
            return Err(Error::InvalidIdentityId);
        }
        Ok(id)
    }
}

/// O que o Kin exige de uma identidade, seja qual for a origem (D7).
pub trait IdentityProvider {
    /// ID estável da identidade.
    fn id(&self) -> IdentityId;

    // Sem `sign` livre (auditoria da fatia 1b, S1, ADR 0013): a chave da identidade só assina por
    // métodos com domínio, como este, para ninguém obter dela uma assinatura sobre bytes escolhidos.

    /// Autoriza um device ("este device pertence a esta identidade"), certificando a chave de
    /// assinatura MLS, a chave de rede e a chave Nostr juntas.
    /// `created_at` é o instante em segundos Unix, passado de fora para manter o código testável.
    fn authorize_device(
        &self,
        signing_key: &PublicKey,
        network_key: &PublicKey,
        nostr_key: &NostrPublicKey,
        created_at: u64,
    ) -> Result<DeviceCertificate, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKey, StandaloneIdentity};

    /// Peer ID base58 de um multihash identidade (0x00) carregando `payload` cru, sem passar por
    /// `PublicKey` (o chamador escolhe bytes canônicos ou não). `PeerId::from_bytes` só aceita digest
    /// de até 42 bytes (`MAX_INLINE_KEY_LENGTH`), não os 255 de um `u8`.
    fn identity_multihash_peer_id(payload: &[u8]) -> String {
        assert!(
            payload.len() <= 42,
            "multihash identidade do PeerId aceita até 42 bytes"
        );
        let mut bytes = vec![
            0x00,
            u8::try_from(payload.len()).expect("payload <= 42 cabe em u8"),
        ];
        bytes.extend_from_slice(payload);
        PeerId::from_bytes(&bytes)
            .expect("multihash identidade cabe em PeerId")
            .to_base58()
    }

    #[test]
    fn base58_round_trips_the_identity() {
        let id = StandaloneIdentity::generate().id();
        assert_eq!(IdentityId::from_base58(&id.to_base58()).unwrap(), id);
    }

    #[test]
    fn base58_trims_surrounding_whitespace_and_newline() {
        let id = StandaloneIdentity::generate().id();
        let padded = format!("  {}\n", id.to_base58());
        assert_eq!(IdentityId::from_base58(&padded).unwrap(), id);
    }

    #[test]
    fn base58_rejects_garbage_empty_and_oversized_input() {
        for bad in ["", "   ", "não é base58", "0OIl", &"1".repeat(4096)] {
            assert!(
                matches!(IdentityId::from_base58(bad), Err(Error::InvalidIdentityId)),
                "aceitou {bad:?}"
            );
        }
    }

    #[test]
    fn base58_rejects_prefixes_and_an_identity_multihash_that_is_not_a_key() {
        let id = StandaloneIdentity::generate().id();
        let text = id.to_base58();
        // multiaddr, caractere a mais e a mais na frente
        for bad in [
            format!("/p2p/{text}"),
            format!("1{text}"),
            format!("{text}1"),
        ] {
            assert!(IdentityId::from_base58(&bad).is_err(), "aceitou {bad}");
        }
        // multihash identidade (0x00) que carrega lixo no lugar da chave protobuf
        let junk = PeerId::from_bytes(&[0x00, 0x04, 1, 2, 3, 4]).unwrap();
        assert!(matches!(
            IdentityId::from_base58(&junk.to_base58()),
            Err(Error::InvalidIdentityId)
        ));
    }

    #[test]
    fn base58_rejects_a_peer_id_that_is_not_an_ed25519_identity_multihash() {
        // Peer ID aleatório: base58 válido de PeerId, mas não carrega uma chave Ed25519.
        let not_a_key = PeerId::random().to_base58();
        assert!(matches!(
            IdentityId::from_base58(&not_a_key),
            Err(Error::InvalidIdentityId)
        ));
    }

    /// P31 (w): vetores não canônicos de um Peer ID Ed25519 válido. O parser do libp2p aceita
    /// protobuf fora da ordem canônica, mas o `from_base58` exige que o texto lido seja exatamente o
    /// que `as_peer_id()` produz (o `to_base58` de volta).
    #[test]
    fn base58_rejects_non_canonical_ed25519_peer_ids() {
        let key = DeviceKey::generate().public_key();
        let canonical = key.encode_protobuf();
        assert_eq!(canonical.len(), 36, "tipo + chave Ed25519 de 32 bytes");
        assert_eq!(&canonical[..4], &[0x08, 0x01, 0x12, 0x20]);
        let decoded = PublicKey::try_decode_protobuf(&canonical).unwrap();
        assert_eq!(decoded.encode_protobuf(), canonical);

        // Campos na ordem inversa (Data antes de Type): decodifica para a mesma chave, mas o encode
        // canônico muda a ordem.
        let mut reordered = canonical[2..].to_vec();
        reordered.extend_from_slice(&canonical[..2]);
        assert_eq!(
            PublicKey::try_decode_protobuf(&reordered).unwrap(),
            decoded,
            "o parser aceita a ordem inversa"
        );
        // Campo desconhecido (tag 3, varint 1) no fim: decodifica e é descartado no encode canônico.
        let mut with_unknown = canonical.clone();
        with_unknown.extend_from_slice(&[0x18, 0x01]);
        assert_eq!(
            PublicKey::try_decode_protobuf(&with_unknown).unwrap(),
            decoded,
            "o parser ignora o campo desconhecido"
        );
        let canonical_text = decoded.to_peer_id().to_base58();
        for (label, payload) in [
            ("campos fora de ordem", &reordered),
            ("campo desconhecido", &with_unknown),
        ] {
            let text = identity_multihash_peer_id(payload);
            assert_ne!(
                text, canonical_text,
                "{label}: o texto não canônico é outro"
            );
            assert!(
                matches!(
                    IdentityId::from_base58(&text),
                    Err(Error::InvalidIdentityId)
                ),
                "{label}"
            );
        }

        // `1` no início é um byte zero à esquerda (base58 do mesmo número com zero extra): recusado
        // já no parse do PeerId (sobra de bytes no multihash), antes das guardas do `from_base58`.
        for bad in [format!("1{canonical_text}"), format!("111{canonical_text}")] {
            assert!(
                matches!(IdentityId::from_base58(&bad), Err(Error::InvalidIdentityId)),
                "aceitou {bad}"
            );
        }
    }

    /// P31 (w): Peer ID com multihash `0x12` (código sha2-256) e digest de 36 bytes contendo a chave
    /// Ed25519 canônica — o libp2p 0.3.0 aceita `0x12` com qualquer tamanho até 64, então é um PeerId
    /// válido, mas não o multihash identidade (0x00) que `from_base58` exige. Sem a guarda do `0x00`,
    /// o roundtrip ainda recusaria; o teste fixa a recusa da API pública.
    #[test]
    fn base58_rejects_a_hashed_peer_id_that_embeds_a_valid_ed25519_key() {
        let payload = DeviceKey::generate().public_key().encode_protobuf();
        let mut bytes = vec![0x12, u8::try_from(payload.len()).unwrap()];
        bytes.extend_from_slice(&payload);
        let peer = PeerId::from_bytes(&bytes)
            .expect("multihash 0x12 de 36 bytes é aceito pelo libp2p 0.3.0");
        assert!(matches!(
            IdentityId::from_base58(&peer.to_base58()),
            Err(Error::InvalidIdentityId)
        ));
    }

    /// P31 (w): outros tipos de chave no protobuf (RSA, Secp256k1, ECDSA, desconhecido) não passam.
    /// O `Cargo.toml` liga `libp2p-identity` com `ed25519, peerid, rand`, sem `rsa`, `secp256k1` nem
    /// `ecdsa`: a recusa vem já no `try_decode_protobuf` (`missing_feature`/tipo desconhecido), e a
    /// guarda `try_into_ed25519().is_err()` fica como defesa para quando outra feature for ligada —
    /// não é alcançável hoje e uma mutação que a remove sobrevive.
    #[test]
    fn base58_rejects_non_ed25519_key_types() {
        let valid = DeviceKey::generate().public_key().encode_protobuf();
        assert!(
            PublicKey::try_decode_protobuf(&valid).is_ok(),
            "controle Ed25519"
        );
        for (key_type, name) in [
            (0u8, "RSA"),
            (2, "Secp256k1"),
            (3, "ECDSA"),
            (9, "desconhecido"),
        ] {
            let mut payload = vec![0x08, key_type, 0x12, 0x20];
            payload.extend_from_slice(&[0x11; 32]);
            assert!(
                PublicKey::try_decode_protobuf(&payload).is_err(),
                "{name}: o decode recusa antes da guarda de Ed25519"
            );
            let text = identity_multihash_peer_id(&payload);
            assert!(
                matches!(
                    IdentityId::from_base58(&text),
                    Err(Error::InvalidIdentityId)
                ),
                "{name}"
            );
        }
    }

    /// P31 (w): fixa a ordem `trim` antes da checagem de tamanho: o ID válido cercado por >128 bytes
    /// de espaço/newline é aceito. O valor 128 em si não é observável pela API pública (remover o
    /// teto dá o mesmo erro de parse para entradas grandes); a mutação que move o teto antes do
    /// `trim` derruba este teste.
    #[test]
    fn base58_trims_before_the_size_check() {
        let id = StandaloneIdentity::generate().id();
        let padded = format!("{}{}{}", " ".repeat(200), id.to_base58(), "\n".repeat(200));
        assert!(padded.len() > 128);
        assert_eq!(IdentityId::from_base58(&padded).unwrap(), id);
    }
}
