//! Prova de frescor da identidade (P30 fatia 4b, ADR 0048): a declaração assinada pela **autoridade** de que,
//! numa data, o conjunto de tombstones da identidade tem tal resumo e a prova vale até tal data. É só o
//! **formato**: emitir, serializar, ler e verificar. Canal, store, emissão periódica, aviso e recusa são as
//! fatias 4c a 4f.
//!
//! Mesmo desenho do tombstone (ADR 0022): Ed25519 da chave de autoridade, domínio próprio, `push(len32)` na
//! assinatura e a cadeia mestra → autoridade dentro da prova. Um device roubado não tem a chave de autoridade:
//! repassa a última prova boa até ela vencer, mas não emite outra. **Não fecha a mestra roubada** (quem tem a
//! mestra certifica a própria autoridade), ver o ADR 0048.

use sha2::{Digest, Sha256};

use crate::device::{put, take};
use crate::{AuthorityCertificate, DeviceRevocation, Error, IdentityId};

/// Domínio de assinatura da prova: diferente dos do tombstone, do certificado de device e de autoridade e do
/// convite, para uma assinatura de um nunca valer como a de outro.
pub(crate) const FRESHNESS_DOMAIN: &[u8] = b"kin/freshness/v1";

/// Domínio do resumo dos tombstones (separado do de assinatura).
const SUMMARY_DOMAIN: &[u8] = b"kin/freshness-revocations/v1";

/// Magic e versão do formato de fio (não entram na assinatura, que tem o seu domínio).
const MAGIC: &[u8; 3] = b"KFR";
const VERSION: u8 = 1;
/// Teto da prova serializada (a real tem ~300 bytes com a cadeia). Barra entrada gigante antes do parse.
const MAX_LEN: usize = 1024;

/// Validade máxima de uma prova (o mesmo teto de 7 dias do convite, ADR 0033).
pub const MAX_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Quanto uma prova pode estar no **futuro** em relação ao relógio de quem lê (5 minutos): um emissor
/// malicioso não trava o contato com um `issued_at` enorme (a lição do `seq = u64::MAX` do ADR 0011).
pub const CLOCK_SKEW_SECS: u64 = 5 * 60;

/// `(len32 | campo)` acrescentado a `out`: o prefixo de tamanho impede que dois conjuntos diferentes de
/// campos produzam os mesmos bytes.
fn push(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// O que a prova diz sobre os tombstones da identidade: quantos e um resumo da lista **ordenada** das
/// triplas de chaves (MLS, rede, Nostr) revogadas. A tripla, e não o `cert_hash`, é a chave do store
/// (ADR 0023): dois tombstones da mesma tripla contam uma vez.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationSummary {
    pub count: u32,
    pub digest: [u8; 32],
}

impl RevocationSummary {
    /// Resume `revocations`. **Pré-condição:** são tombstones já verificados da mesma identidade.
    pub fn of(revocations: &[DeviceRevocation]) -> Self {
        let mut triples: Vec<Vec<u8>> = revocations.iter().map(key_triple).collect();
        // Ordenada e sem repetição: a mesma lista em outra ordem, ou com o mesmo tombstone duas vezes, dá o
        // mesmo resumo (o store guarda uma linha por tripla).
        triples.sort();
        triples.dedup();
        let mut input = SUMMARY_DOMAIN.to_vec();
        for triple in &triples {
            push(&mut input, triple);
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(Sha256::digest(&input).as_slice());
        Self {
            count: u32::try_from(triples.len()).unwrap_or(u32::MAX),
            digest,
        }
    }
}

/// A tripla de chaves (MLS, rede, Nostr) que o tombstone revoga, com prefixo de tamanho em cada uma.
fn key_triple(revocation: &DeviceRevocation) -> Vec<u8> {
    let mut triple = Vec::new();
    push(&mut triple, &revocation.signing_key.encode_protobuf());
    push(&mut triple, &revocation.network_key.encode_protobuf());
    push(&mut triple, &revocation.nostr_key.to_bytes());
    triple
}

/// Prova de frescor: a autoridade da identidade declara o resumo dos tombstones e a validade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Freshness {
    /// Quem assinou: a autoridade (a cadeia mestra → autoridade viaja dentro). Define a identidade.
    pub issuer: AuthorityCertificate,
    /// Instante de emissão (segundos Unix).
    pub issued_at: u64,
    /// Instante em que a prova deixa de valer (segundos Unix).
    pub not_after: u64,
    pub revocations: RevocationSummary,
    pub signature: Vec<u8>,
}

/// Bytes que a autoridade assina: domínio, identidade, chave de autoridade e o `created_at` dela (amarram
/// **qual** emissão assina), as datas e o resumo.
fn signing_payload(
    issuer: &AuthorityCertificate,
    issued_at: u64,
    not_after: u64,
    summary: &RevocationSummary,
) -> Vec<u8> {
    let mut payload = FRESHNESS_DOMAIN.to_vec();
    push(
        &mut payload,
        &issuer.identity.public_key().encode_protobuf(),
    );
    push(&mut payload, &issuer.authority_key.encode_protobuf());
    push(&mut payload, &issuer.created_at.to_be_bytes());
    push(&mut payload, &issued_at.to_be_bytes());
    push(&mut payload, &not_after.to_be_bytes());
    push(&mut payload, &summary.count.to_be_bytes());
    push(&mut payload, &summary.digest);
    payload
}

impl Freshness {
    /// A identidade dona da prova: a da cadeia de autoridade.
    pub fn identity(&self) -> &IdentityId {
        &self.issuer.identity
    }

    /// Monta e assina a prova. **Permissivo de propósito** (como o `DeviceRevocation::build`): não confere os
    /// limites de validade, que são da leitura ([`Self::verify`]); quem emite pela API pública
    /// (`AuthorityIdentity::issue_freshness`) confere antes.
    pub(crate) fn build(
        issuer: AuthorityCertificate,
        issued_at: u64,
        ttl: u64,
        revocations: RevocationSummary,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, Error>,
    ) -> Result<Self, Error> {
        let not_after = issued_at.checked_add(ttl).ok_or(Error::InvalidFreshness)?;
        let payload = signing_payload(&issuer, issued_at, not_after, &revocations);
        let signature = sign(&payload)?;
        Ok(Self {
            issuer,
            issued_at,
            not_after,
            revocations,
            signature,
        })
    }

    /// Confere a assinatura, a cadeia inteira e a janela (`issued_at < not_after`, validade até 7 dias).
    /// Não olha o relógio: use [`Self::verify_at`].
    pub fn verify(&self) -> Result<(), Error> {
        // A janela primeiro (barata): positiva e de no máximo 7 dias.
        if self.not_after <= self.issued_at || self.not_after - self.issued_at > MAX_TTL_SECS {
            return Err(Error::InvalidFreshness);
        }
        // A cadeia inteira: a mestra assinou a autoridade, e a autoridade assinou a prova.
        self.issuer.verify().map_err(|_| Error::InvalidFreshness)?;
        let payload = signing_payload(
            &self.issuer,
            self.issued_at,
            self.not_after,
            &self.revocations,
        );
        if self.issuer.authority_key.verify(&payload, &self.signature) {
            Ok(())
        } else {
            Err(Error::InvalidFreshness)
        }
    }

    /// [`Self::verify`] e o relógio de quem lê: recusa prova do futuro (mais de 5 minutos) e dá
    /// [`Error::ExpiredFreshness`] se já venceu (`now >= not_after`).
    pub fn verify_at(&self, now: u64) -> Result<(), Error> {
        self.verify()?;
        if self.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Error::InvalidFreshness);
        }
        if now >= self.not_after {
            return Err(Error::ExpiredFreshness);
        }
        Ok(())
    }

    /// `"KFR" | 1 | len16|emissor (KAUT) | issued_at u64 BE | not_after u64 BE | count u32 BE | len16|digest |
    /// len16|assinatura`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        put(&mut out, &self.issuer.to_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.revocations.count.to_be_bytes());
        put(&mut out, &self.revocations.digest);
        put(&mut out, &self.signature);
        out
    }

    /// Lê uma prova serializada. Não confere a assinatura: use [`Self::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        fn invalid<E>(_: E) -> Error {
            Error::InvalidFreshness
        }
        if bytes.len() > MAX_LEN {
            return Err(Error::InvalidFreshness);
        }
        let mut cur = bytes
            .strip_prefix(MAGIC.as_slice())
            .and_then(|rest| rest.strip_prefix(&[VERSION]))
            .ok_or(Error::InvalidFreshness)?;
        let issuer =
            AuthorityCertificate::from_bytes(take(&mut cur).map_err(invalid)?).map_err(invalid)?;
        let issued_at = u64::from_be_bytes(
            cur.get(..8)
                .ok_or(Error::InvalidFreshness)?
                .try_into()
                .map_err(invalid)?,
        );
        let not_after = u64::from_be_bytes(
            cur.get(8..16)
                .ok_or(Error::InvalidFreshness)?
                .try_into()
                .map_err(invalid)?,
        );
        let count = u32::from_be_bytes(
            cur.get(16..20)
                .ok_or(Error::InvalidFreshness)?
                .try_into()
                .map_err(invalid)?,
        );
        cur = &cur[20..];
        let digest: [u8; 32] = take(&mut cur)
            .map_err(invalid)?
            .try_into()
            .map_err(invalid)?;
        let signature = take(&mut cur).map_err(invalid)?.to_vec();
        if !cur.is_empty() {
            return Err(Error::InvalidFreshness);
        }
        let parsed = Self {
            issuer,
            issued_at,
            not_after,
            revocations: RevocationSummary { count, digest },
            signature,
        };
        // Forma canônica (como no tombstone, ADR 0022 I1): o decodificador de chave do libp2p aceita campo
        // desconhecido e varint não mínimo, e a assinatura cobre a chave **decodificada**, não os bytes
        // recebidos. Sem esta volta, a mesma prova teria N encodings com a mesma assinatura válida.
        if parsed.to_bytes() != bytes {
            return Err(Error::InvalidFreshness);
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthorityIdentity, AuthorityKey, DeviceKey, IdentityProvider, StandaloneIdentity};

    const NOW: u64 = 1_700_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn authority_of(master: &StandaloneIdentity) -> AuthorityIdentity {
        let key = AuthorityKey::generate();
        let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
        AuthorityIdentity::new(key, cert).unwrap()
    }

    /// Um tombstone da autoridade de `master` para um device v4 novo.
    fn revocation_of(authority: &AuthorityIdentity) -> DeviceRevocation {
        let key = DeviceKey::generate();
        let cert = authority
            .authorize_device(
                &DeviceKey::generate().public_key(),
                &key.public_key(),
                &key.nostr_public_key(),
                NOW,
            )
            .unwrap();
        authority.revoke_device(&cert, NOW + 60).unwrap()
    }

    fn empty() -> RevocationSummary {
        RevocationSummary::of(&[])
    }

    /// Uma prova emitida pela autoridade de `master` com a validade `ttl`, sem passar pela conferência de
    /// limites da API pública.
    fn proof(authority: &AuthorityIdentity, issued_at: u64, ttl: u64) -> Freshness {
        authority_proof(authority, issued_at, ttl, empty())
    }

    fn authority_proof(
        authority: &AuthorityIdentity,
        issued_at: u64,
        ttl: u64,
        summary: RevocationSummary,
    ) -> Freshness {
        authority.build_freshness_for_test(issued_at, ttl, summary)
    }

    // ---- T1, T2: emitir, ler, ida e volta ----

    #[test]
    fn a_fresh_proof_verifies_and_names_the_identity() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let proof = authority.issue_freshness(NOW, MAX_TTL_SECS, &[]).unwrap();

        proof.verify().unwrap();
        proof.verify_at(NOW + DAY).unwrap();
        assert_eq!(proof.identity(), &master.id());
        assert_eq!(
            (proof.issued_at, proof.not_after),
            (NOW, NOW + MAX_TTL_SECS)
        );
    }

    #[test]
    fn a_proof_round_trips_through_the_wire_format() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let revocations = [revocation_of(&authority)];
        let proof = authority.issue_freshness(NOW, DAY, &revocations).unwrap();

        let again = Freshness::from_bytes(&proof.to_bytes()).unwrap();

        assert_eq!(again, proof);
        again.verify().unwrap();
        assert_eq!(again.revocations.count, 1);
    }

    // ---- T3: o instante do vencimento ----

    #[test]
    fn a_proof_expires_exactly_at_not_after() {
        let authority = authority_of(&StandaloneIdentity::generate());
        let proof = proof(&authority, NOW, DAY);

        assert!(proof.verify_at(NOW + DAY - 1).is_ok());
        assert!(matches!(
            proof.verify_at(NOW + DAY),
            Err(Error::ExpiredFreshness)
        ));
        assert!(matches!(
            proof.verify_at(NOW + DAY + 1),
            Err(Error::ExpiredFreshness)
        ));
    }

    // ---- T4: a folga de relógio para o futuro ----

    #[test]
    fn a_proof_from_the_future_is_refused_beyond_the_clock_skew() {
        let authority = authority_of(&StandaloneIdentity::generate());
        // `now` é NOW; a prova foi emitida 4 e 6 minutos depois.
        let near = proof(&authority, NOW + 4 * 60, DAY);
        let far = proof(&authority, NOW + 6 * 60, DAY);

        assert!(near.verify_at(NOW).is_ok());
        assert!(matches!(far.verify_at(NOW), Err(Error::InvalidFreshness)));
    }

    // ---- T5: os limites da validade ----

    #[test]
    fn the_validity_must_be_positive_and_at_most_seven_days() {
        let authority = authority_of(&StandaloneIdentity::generate());

        assert!(proof(&authority, NOW, MAX_TTL_SECS).verify().is_ok());
        assert!(matches!(
            proof(&authority, NOW, MAX_TTL_SECS + 1).verify(),
            Err(Error::InvalidFreshness)
        ));
        assert!(matches!(
            proof(&authority, NOW, 0).verify(),
            Err(Error::InvalidFreshness)
        ));
        // A API pública também não emite fora dos limites.
        assert!(authority.issue_freshness(NOW, 0, &[]).is_err());
        assert!(
            authority
                .issue_freshness(NOW, MAX_TTL_SECS + 1, &[])
                .is_err()
        );
    }

    // ---- T6: um byte alterado em cada campo ----

    #[test]
    fn altering_any_field_breaks_the_signature() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let good = proof(&authority, NOW, DAY);
        good.verify().unwrap();

        let mut cases: Vec<(&str, Freshness)> = Vec::new();
        let mut p = good.clone();
        p.issued_at += 1;
        cases.push(("issued_at", p));
        let mut p = good.clone();
        p.not_after += 1;
        cases.push(("not_after", p));
        let mut p = good.clone();
        p.revocations.count += 1;
        cases.push(("count", p));
        let mut p = good.clone();
        p.revocations.digest[0] ^= 1;
        cases.push(("digest", p));
        let mut p = good.clone();
        p.signature[0] ^= 1;
        cases.push(("signature", p));
        let mut p = good.clone();
        p.issuer.created_at += 1;
        cases.push(("issuer", p));

        // Acumula os campos cuja alteração passou, para o log dizer quais.
        let accepted: Vec<&str> = cases
            .iter()
            .filter(|(_, p)| p.verify().is_ok())
            .map(|(name, _)| *name)
            .collect();
        assert!(
            accepted.is_empty(),
            "campos alterados que ainda verificam: {accepted:?}"
        );
    }

    // ---- T7: domínios separados ----

    #[test]
    fn the_signature_domain_is_not_shared_with_any_other_format() {
        use crate::authority::AUTHORITY_DOMAIN;
        use crate::revocation::REVOCATION_DOMAIN;

        for other in [REVOCATION_DOMAIN, AUTHORITY_DOMAIN] {
            assert_ne!(FRESHNESS_DOMAIN, other);
        }
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let tombstone = revocation_of(&authority);
        let good = proof(&authority, NOW, DAY);

        // A assinatura de um tombstone não vale como a de uma prova, e a de uma prova não vale num tombstone.
        let mut as_proof = good.clone();
        as_proof.signature = tombstone.signature.clone();
        assert!(as_proof.verify().is_err());
        let mut as_tombstone = tombstone.clone();
        as_tombstone.signature = good.signature.clone();
        assert!(as_tombstone.verify().is_err());
    }

    // ---- T8: o emissor ----

    #[test]
    fn a_proof_whose_issuer_chain_is_not_the_masters_is_refused() {
        let authority = authority_of(&StandaloneIdentity::generate());
        let good = proof(&authority, NOW, DAY);

        // A cadeia de OUTRA identidade com a assinatura desta: a autoridade não assina por ela.
        let other = authority_of(&StandaloneIdentity::generate());
        let mut forged = good.clone();
        forged.issuer = other.certificate().clone();
        assert!(forged.verify().is_err());

        // Uma autoridade que a mestra **não** certificou: o `created_at` da cadeia não bate com a assinatura.
        let mut uncertified = good.clone();
        uncertified.issuer.signature[0] ^= 1;
        assert!(uncertified.verify().is_err());
    }

    /// P31 (ag7): a identidade e o `created_at` do emissor entram no payload. Trocar a cadeia por
    /// **outra válida da mesma chave de autoridade** (certificada por outra mestra no mesmo instante, ou
    /// pela mesma em outro) tem de quebrar a assinatura da prova. Mexer em um campo solto da cadeia
    /// quebra a própria cadeia primeiro e não isola isto. A chave de autoridade no payload e a
    /// codificação dos campos ficam com o vetor de `tests/format_vectors.rs`.
    #[test]
    fn rewrapping_the_signature_in_another_valid_chain_of_the_same_authority_key_fails() {
        let master = StandaloneIdentity::generate();
        let good = proof(&authority_of(&master), NOW, DAY);
        good.verify().unwrap();
        let key = &good.issuer.authority_key;
        let created_at = good.issuer.created_at;
        let other_master = StandaloneIdentity::generate().certify_authority(key, created_at);
        let other_time = master.certify_authority(key, created_at + 1);

        let mut accepted = Vec::new();
        for (name, chain) in [
            ("outra mestra", other_master.unwrap()),
            ("outro instante", other_time.unwrap()),
        ] {
            chain.verify().unwrap(); // a cadeia nova é válida por si só
            let mut copy = good.clone();
            copy.issuer = chain;
            if copy.verify().is_ok() {
                accepted.push(name);
            }
        }
        assert!(
            accepted.is_empty(),
            "reembrulhou numa cadeia válida: {accepted:?}"
        );
    }

    // ---- T9: o resumo dos tombstones ----

    #[test]
    fn the_revocation_summary_ignores_order_and_counts_each_key_triple_once() {
        let authority = authority_of(&StandaloneIdentity::generate());
        let (a, b, c) = (
            revocation_of(&authority),
            revocation_of(&authority),
            revocation_of(&authority),
        );

        let forward = RevocationSummary::of(&[a.clone(), b.clone()]);
        let backward = RevocationSummary::of(&[b.clone(), a.clone()]);
        let with_third = RevocationSummary::of(&[a.clone(), b.clone(), c]);
        let duplicated = RevocationSummary::of(&[a.clone(), a.clone(), b.clone()]);

        assert_eq!(forward, backward);
        assert_eq!(forward.count, 2);
        assert_ne!(forward.digest, with_third.digest);
        assert_eq!(with_third.count, 3);
        // Dois tombstones da mesma tripla de chaves contam uma vez.
        assert_eq!(duplicated, forward);
        assert_ne!(RevocationSummary::of(&[]).digest, forward.digest);
    }

    // ---- T10: entrada malformada ----

    #[test]
    fn malformed_bytes_are_refused_without_panicking() {
        let authority = authority_of(&StandaloneIdentity::generate());
        let good = proof(&authority, NOW, DAY).to_bytes();

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        cases.push(("vazio", Vec::new()));
        cases.push(("truncada", good[..good.len() - 1].to_vec()));
        let mut v = good.clone();
        v[0] = b'X';
        cases.push(("magic", v));
        let mut v = good.clone();
        v[3] = 2;
        cases.push(("versão", v));
        let mut v = good.clone();
        v.push(0);
        cases.push(("bytes sobrando", v));
        // Estruturalmente válida (a assinatura é só um campo de bytes) mas maior que o teto: só o teto a barra.
        let mut oversized = proof(&authority, NOW, DAY);
        oversized.signature = vec![0; MAX_LEN];
        cases.push(("maior que o teto", oversized.to_bytes()));

        let accepted: Vec<&str> = cases
            .iter()
            .filter(|(_, bytes)| Freshness::from_bytes(bytes).is_ok())
            .map(|(name, _)| *name)
            .collect();
        assert!(accepted.is_empty(), "entradas aceitas: {accepted:?}");
        // Controle: a prova real cabe com folga e é aceita.
        assert!(good.len() < MAX_LEN / 2, "a real devia caber com folga");
        assert!(Freshness::from_bytes(&good).is_ok());
    }

    // ---- T11: forma canônica ----

    /// Como no tombstone (ADR 0022, auditoria I1): o decodificador de chave do libp2p aceita campo desconhecido
    /// e varint não mínimo, e a assinatura cobre a chave **decodificada**. Sem a volta de `to_bytes`, a mesma
    /// prova (mesma assinatura válida) teria N encodings.
    #[test]
    fn a_non_canonical_encoding_of_a_valid_proof_is_refused() {
        let authority = authority_of(&StandaloneIdentity::generate());
        let p = proof(&authority, NOW, DAY);
        // Remonta a prova na ordem do fio, deixando a chave da identidade do emissor ser alterada por `tweak`.
        let build = |tweak: &dyn Fn(Vec<u8>) -> Vec<u8>| {
            let mut issuer = b"KAUT".to_vec();
            issuer.push(1);
            put(
                &mut issuer,
                &tweak(p.issuer.identity.public_key().encode_protobuf()),
            );
            put(&mut issuer, &p.issuer.authority_key.encode_protobuf());
            issuer.extend_from_slice(&p.issuer.created_at.to_be_bytes());
            put(&mut issuer, &p.issuer.signature);
            let mut out = MAGIC.to_vec();
            out.push(VERSION);
            put(&mut out, &issuer);
            out.extend_from_slice(&p.issued_at.to_be_bytes());
            out.extend_from_slice(&p.not_after.to_be_bytes());
            out.extend_from_slice(&p.revocations.count.to_be_bytes());
            put(&mut out, &p.revocations.digest);
            put(&mut out, &p.signature);
            out
        };
        // Controle: a remontagem sem alteração é exatamente o `to_bytes` e é aceita.
        let canonical = build(&|key| key);
        assert_eq!(canonical, p.to_bytes());
        assert!(Freshness::from_bytes(&canonical).is_ok());
        // Campo desconhecido (tag 3, varint 0) no fim do protobuf da chave.
        let unknown_field = build(&|mut key| {
            key.extend_from_slice(&[0x18, 0x00]);
            key
        });
        assert!(Freshness::from_bytes(&unknown_field).is_err());
        // Varint não mínimo: o tipo de chave `08 01` vira `08 81 00`.
        let long_varint = build(&|key| {
            let mut out = vec![0x08, 0x81, 0x00];
            out.extend_from_slice(&key[2..]);
            out
        });
        assert!(Freshness::from_bytes(&long_varint).is_err());
    }
}
