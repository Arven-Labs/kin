use std::path::Path;
use std::rc::Rc;

use kin_identity::{
    CLOCK_SKEW_SECS, DbKey, DeviceCertificate, DeviceRevocation, Freshness, IdentityId,
    NostrPublicKey, PublicKey, ed25519_bytes,
};
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use openmls_traits::random::OpenMlsRand as _;
use rusqlite::{OptionalExtension as _, Transaction, TransactionBehavior, params};
use serde::Serialize;

use crate::{Error, open_db};

/// Chave em `kin_meta` da identidade da instância de estado (P36).
const STATE_ID_KEY: &str = "state_id";

/// Codec do storage MLS: JSON. Simples e estável; o custo de tamanho não importa neste volume.
#[derive(Default)]
pub(crate) struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// O que `store_freshness` fez com a prova que recebeu (P41 a/s). Só descreve o resultado; quem decide o que
/// fazer com ele (avisar o usuário, repassar) é o chamador.
#[must_use = "o resultado diz se a prova foi gravada, ignorada por rank ou gravada por cima de uma linha inválida ou ilegível"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreOutcome {
    /// A prova passou a ser a guardada: não havia linha, ou a linha legível era de rank menor.
    Written,
    /// A prova passou a ser a guardada **por cima de uma linha que não era legível/confiável** (corrompida,
    /// vazia, de formato que este binário não lê, ou que decodificava mas não passava em
    /// `Freshness::verify`/não era da identidade da linha — P31 bb). Contam falha de **decodificação**
    /// (`Freshness::from_bytes`), de verificação (`verify`) e de dono; erro ao ler o banco, inclusive coluna
    /// de tipo errado, continua erro e não grava. Essa substituição
    /// **não compara rank**: o que havia não pôde ser lido/confiado, então não se sabe se era melhor (ver a ressalva em
    /// `Provider::store_freshness`).
    ///
    /// O resultado **não distingue** "ilegível e pior" de "ilegível e melhor": quem avisar o usuário a partir
    /// dele não pode afirmar "perdi uma prova melhor" nem "nada se perdeu".
    WrittenOverUnreadable,
    /// Nada foi gravado: já havia, legível, uma prova de rank **estritamente melhor** (a recebida tem
    /// `issued_at` menor ou autoridade mais velha). É o caso que a aplicação pode querer dizer à pessoa (P41 a).
    /// Vale para o caminho rápido, sem lock, e para a releitura sob o lock de escrita.
    KeptBetter,
    /// Nada foi gravado: já havia, legível, uma prova de rank **igual** (a mesma prova de novo, ou outra do
    /// mesmo `created_at` e `issued_at`). É o caso normal: o primário reenvia a mesma prova a cada conexão
    /// (`announce_freshness`), e a aplicação não deve avisar nada.
    KeptEqual,
}

/// Provider do `openmls`: criptografia em Rust + estado MLS no SQLite. Os metadados do Kin
/// (chave do device, conversas conhecidas) ficam no mesmo banco, em tabelas próprias.
pub(crate) struct Provider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Rc<Connection>>,
    conn: Rc<Connection>,
    /// Só para teste: costura chamada pelo `store_freshness` em pontos fixos (ver [`Seam`]), para um teste
    /// agir "como outro processo" entre dois passos, sem depender de tempo.
    #[cfg(test)]
    seam: std::cell::RefCell<Option<SeamHook>>,
}

#[cfg(test)]
type SeamHook = Box<dyn Fn(Seam)>;

/// Pontos do `store_freshness` onde a costura de teste é chamada.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seam {
    /// Depois da leitura sem lock (caminho rápido) e antes de pedir o lock de escrita.
    UnlockedRead,
    /// Depois da releitura sob o lock e antes do `INSERT`.
    LockedReread,
    /// Depois do `INSERT` e antes do `COMMIT`.
    Inserted,
}

impl Provider {
    /// Abre (ou cria) o banco em `path`, cifrado se houver `key` (política em [`open_db`]); sem caminho, usa
    /// memória (nada sobrevive ao processo, e `key` não tem o que cifrar).
    pub(crate) fn open(path: Option<&Path>, key: Option<&DbKey>) -> Result<Self, Error> {
        let mut conn = match path {
            Some(path) => open_db(path, key)?,
            None => Connection::open_in_memory().map_err(Error::storage)?,
        };
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS kin_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_conversations (
                 label TEXT PRIMARY KEY, group_id BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_revocations (
                 identity TEXT NOT NULL, signing_key BLOB NOT NULL,
                 network_key BLOB NOT NULL, nostr_key BLOB NOT NULL, tombstone BLOB NOT NULL,
                 PRIMARY KEY (identity, signing_key, network_key, nostr_key));
             CREATE TABLE IF NOT EXISTS kin_regime (identity TEXT PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS kin_freshness (
                 identity TEXT PRIMARY KEY, proof BLOB NOT NULL);",
        )
        .map_err(Error::storage)?;
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut conn)
            .run_migrations()
            .map_err(Error::storage)?;
        let conn = Rc::new(conn);
        Ok(Self {
            crypto: RustCrypto::default(),
            storage: SqliteStorageProvider::new(conn.clone()),
            conn,
            #[cfg(test)]
            seam: std::cell::RefCell::new(None),
        })
    }

    /// Só para teste: instala a costura (ver [`Seam`]).
    #[cfg(test)]
    fn set_seam(&self, hook: impl Fn(Seam) + 'static) {
        *self.seam.borrow_mut() = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn at_seam(&self, point: Seam) {
        if let Some(hook) = self.seam.borrow().as_ref() {
            hook(point);
        }
    }

    pub(crate) fn meta(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row("SELECT value FROM kin_meta WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(Error::storage)
    }

    /// Lê `value` de `kin_meta` só quando o valor guardado é **BLOB**; linha ausente ou com outro tipo SQL
    /// (`TEXT`, `INTEGER`, ...) devolve `Ok(None)` (valor ilegível para quem espera bytes), não erro. Erro do
    /// SQLite continua `Error::Storage`. Serve a quem trata tipo errado como "sem valor" (P31 t, hora do
    /// pedido).
    pub(crate) fn meta_if_blob(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        let value: Option<rusqlite::types::Value> = self
            .conn
            .query_row("SELECT value FROM kin_meta WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(Error::storage)?;
        Ok(match value {
            Some(rusqlite::types::Value::Blob(bytes)) => Some(bytes),
            Some(rusqlite::types::Value::Text(text)) => Some(text.into_bytes()),
            _ => None,
        })
    }

    pub(crate) fn set_meta(&self, key: &str, value: &[u8]) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Identidade da instância de estado (P36, ADR 0043): 16 bytes aleatórios gravados **neste** banco, então
    /// somem junto com ele. Lê o gravado; se não há (banco novo, ou valor de outro tamanho, que não é nosso),
    /// gera um novo e grava. Estável enquanto o banco existir.
    pub(crate) fn state_id(&self) -> Result<[u8; 16], Error> {
        if let Some(bytes) = self.meta(STATE_ID_KEY)?
            && let Ok(id) = <[u8; 16]>::try_from(bytes.as_slice())
        {
            return Ok(id);
        }
        let id: [u8; 16] = self.rand().random_array().map_err(Error::mls)?;
        self.set_meta(STATE_ID_KEY, &id)?;
        Ok(id)
    }

    pub(crate) fn delete_meta(&self, key: &str) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM kin_meta WHERE key = ?1", [key])
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Grava um tombstone de device (P30, fatia 3b, ADR 0023). Confere a assinatura (`verify`) e usa a
    /// identidade da **cadeia assinada**, nunca um parâmetro do chamador. Idempotente, cumulativo e **sem
    /// despejo**: não passa por teto nenhum. Devolve `true` se o tombstone era **novo** (nenhuma linha com a
    /// mesma chave), `false` se já estava gravado; é o que decide o repasse (P30, 3c-ii, ADR 0025).
    pub(crate) fn store_revocation(&self, revocation: &DeviceRevocation) -> Result<bool, Error> {
        revocation.verify()?;
        let key = RevocationKey::new(
            revocation.identity(),
            &revocation.signing_key,
            &revocation.network_key,
            &revocation.nostr_key,
        )?;
        let inserted = self
            .conn
            .execute(
                "INSERT INTO kin_revocations
                     (identity, signing_key, network_key, nostr_key, tombstone)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (identity, signing_key, network_key, nostr_key) DO NOTHING",
                params![
                    key.identity,
                    key.signing.as_slice(),
                    key.network.as_slice(),
                    key.nostr.as_slice(),
                    revocation.to_bytes()
                ],
            )
            .map_err(Error::storage)?;
        Ok(inserted > 0)
    }

    /// Grava a prova de frescor de uma identidade (P30, fatia 4c, ADR 0048). Confere a assinatura, a cadeia e a
    /// janela contra `now` (`Freshness::verify_at`) e usa a identidade da **cadeia assinada**, nunca um
    /// parâmetro do chamador. `now == 0` (relógio que falhou) recusa tudo: com `issued_at` pequeno a prova
    /// passaria em `verify_at(0)`.
    ///
    /// Guarda **uma** prova por identidade: a da autoridade mais nova (`created_at` maior); dentro da mesma
    /// autoridade, a de `issued_at` maior. **Se este banco já guarda a prova da autoridade nova**, uma
    /// autoridade já substituída, mas com a chave ainda em mãos, não a desloca; quem só viu a velha guarda a
    /// velha. O `created_at` da autoridade (assinado pela mestra, sem teto no certificado) também não pode
    /// passar de `now` mais a folga de 5 minutos: sem isso um valor enorme prenderia o frescor da identidade
    /// àquela autoridade (auditoria da 4c, I1). Devolve [`StoreOutcome::Written`] se a prova passou a ser a guardada,
    /// [`StoreOutcome::WrittenOverUnreadable`] se passou a ser a guardada **por cima de uma linha inválida ou ilegível** e
    /// [`StoreOutcome::KeptEqual`] se já havia, legível, uma de rank **igual** (a mesma prova de novo: idempotente)
    /// ou [`StoreOutcome::KeptBetter`] se já havia uma de rank **estritamente melhor** (o chamador, e não esta
    /// função, decide o que fazer com o sinal). Prova vencida é recusada ao gravar, mas a já gravada **não** é apagada
    /// ao vencer.
    ///
    /// **Dois caminhos** (P41 b). *Rápido, sem lock:* lê o rank guardado sem transação e, se a guardada é
    /// legível e igual ou melhor, devolve `Ok(KeptEqual)` (igual) ou `Ok(KeptBetter)` (estritamente melhor) direto.
    /// É seguro porque, por esta função, o rank guardado
    /// só cresce: "pior ou igual" visto sem lock continua verdadeiro, e repetir uma prova (reenvio ao
    /// conectar, replay de um contato) não toma o lock de escrita. *Com lock, só para gravar* (rank melhor,
    /// sem linha, ou linha ilegível/inválida): `BEGIN IMMEDIATE`, **relê** dentro da transação, decide de novo e grava
    /// na mesma transação; assim outro processo no mesmo arquivo não deixa a pior sobrescrever a melhor.
    /// Uma linha guardada que **não decodifica** (P41 c), ou que **decodifica mas não passa em `verify()`/no
    /// dono** (P31 bb), é substituída pela nova (nunca é "pior ou igual") e o
    /// resultado é `WrittenOverUnreadable`, decidido pela releitura **sob o lock**; um erro ao ler o banco, em
    /// qualquer dos caminhos, continua erro.
    ///
    /// **Ressalva do "rank só cresce" (`forget_freshness`):** a pessoa pode apagar a linha (`/forget-proof`), e o
    /// caminho rápido pode então devolver `KeptBetter` sobre uma linha apagada um instante antes; essa prova se
    /// perde até o próximo reenvio (benigno). **Ressalva do "rank só cresce":** vale para linhas que **este binário lê** e só para escritas feitas por
    /// esta função. A substituição de uma linha ilegível ou inválida **não compara rank** (é o que `WrittenOverUnreadable`
    /// sinaliza): um binário mais velho pode trocar uma prova de formato futuro, melhor, por uma v1 mais
    /// antiga, e um binário novo veria o rank cair.
    ///
    /// **Custo:** o caminho de gravação pode esperar até 5 s pelo lock de outro processo (o `busy_timeout`
    /// padrão do rusqlite 0.37, `inner_connection.rs`; o `open_db` não o muda) e depois vira `Error::Storage`
    /// (`SQLITE_BUSY`): falha fechada, nunca um `Ok(KeptEqual)` nem `Ok(KeptBetter)` por não ter conseguido gravar.
    ///
    /// **Limite de `KeptEqual`:** compara só o rank `(created_at, issued_at)`, não os bytes: duas provas de mesmo
    /// rank com resumos de tombstones diferentes ficam como a 1ª guardada, em silêncio. Um primário correto não
    /// as emite (a 4d faz o `issued_at` estritamente crescente).
    pub(crate) fn store_freshness(
        &self,
        proof: &Freshness,
        now: u64,
    ) -> Result<StoreOutcome, Error> {
        if now == 0 {
            return Err(kin_identity::Error::InvalidFreshness.into());
        }
        proof.verify_at(now)?;
        if proof.issuer.created_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(kin_identity::Error::InvalidFreshness.into());
        }
        let identity = proof.identity();
        let rank = (proof.issuer.created_at, proof.issued_at);
        // Caminho rápido, sem lock: a guardada, se legível, é igual ou melhor.
        if let Some(outcome) = kept_outcome(kept_against(&self.conn, identity, rank)?) {
            return Ok(outcome);
        }
        #[cfg(test)]
        self.at_seam(Seam::UnlockedRead);
        // Caminho de gravação: o lock de escrita **antes** de reler (`BEGIN IMMEDIATE`), porque outro processo
        // pode ter gravado uma melhor depois da leitura rápida. Não encontrei nada que impeça dois processos no
        // mesmo `mls.sqlite`. Se o lock não vem dentro do `busy_timeout` da conexão, é `SQLITE_BUSY`, que sai
        // como `Error::Storage`. O descarte da transação (`Drop`) desfaz tudo em qualquer retorno antecipado.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .map_err(Error::storage)?;
        // Uma linha que não **decodifica** (corrompida, ou um `KFR` futuro que este binário não lê), ou que
        // decodifica mas não passa em `verify()`/no dono, não prende a identidade: a prova nova já passou por
        // `verify_at`, então substitui a linha inválida/ilegível. Um erro ao **ler** o
        // banco continua erro (`?`): gravar por cima de uma linha que não se conseguiu olhar reabriria o
        // fail-open. A leitura pública (`freshness`) segue falhando fechada na mesma linha.
        // A classificação do resultado vem **desta** leitura, sob o lock, e não da rápida: outra conexão pode ter
        // mudado a linha entre as duas.
        let kept = kept_against(&tx, identity, rank)?;
        if let Some(outcome) = kept_outcome(kept) {
            return Ok(outcome);
        }
        #[cfg(test)]
        self.at_seam(Seam::LockedReread);
        tx.execute(
            "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)
             ON CONFLICT (identity) DO UPDATE SET proof = excluded.proof",
            params![identity.to_base58(), proof.to_bytes()],
        )
        .map_err(Error::storage)?;
        #[cfg(test)]
        self.at_seam(Seam::Inserted);
        tx.commit().map_err(Error::storage)?;
        Ok(if kept == Kept::Unreadable {
            StoreOutcome::WrittenOverUnreadable
        } else {
            StoreOutcome::Written
        })
    }

    /// A prova de frescor guardada para `identity`, se houver (mesmo vencida). O blob é relido e confere a
    /// assinatura/cadeia (`verify`, sem relógio) e o dono (`proof.identity() == identity`), P31 bb. Linha
    /// ilegível, assinatura inválida ou prova de outra identidade sob esta chave é **erro**, nunca "sem prova".
    pub(crate) fn freshness(&self, identity: &IdentityId) -> Result<Option<Freshness>, Error> {
        freshness_blob(&self.conn, identity)?
            .map(|bytes| verified_freshness(&bytes, identity))
            .transpose()
    }

    /// Apaga a prova de frescor guardada de `identity` (P41 a, `/forget-proof`). Só a linha de `kin_freshness`:
    /// os tombstones ficam. Sem prova guardada é `Ok` (nada a apagar). Uma linha ilegível também é apagada: o
    /// `DELETE` não a decodifica. Erro de banco (`SQLITE_BUSY` depois do `busy_timeout`) é `Error::Storage`.
    pub(crate) fn forget_freshness(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM kin_freshness WHERE identity = ?1",
                params![identity.to_base58()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Os tombstones gravados, do mais recente ao mais antigo, até `limit` (P30, 3c-ii-b, ADR 0026). Com
    /// `identities` só os dessas identidades (o filtro é no SQL: pegar os mais recentes e filtrar depois
    /// poderia devolver zero e esconder o que o peer deveria receber); com `None`, de todas. Cada linha é
    /// relida com `DeviceRevocation::from_bytes` **e `verify()`**, e a identidade e as três chaves da cadeia
    /// têm de bater com as colunas da linha (P31 bb): linha ilegível, assinatura/cadeia inválida ou
    /// identidade/chaves trocadas é **erro**, nunca pulada em silêncio.
    pub(crate) fn revocations(
        &self,
        identities: Option<&[IdentityId]>,
        limit: usize,
    ) -> Result<Vec<DeviceRevocation>, Error> {
        use rusqlite::types::Value;
        let mut sql = String::from(
            "SELECT identity, signing_key, network_key, nostr_key, tombstone FROM kin_revocations",
        );
        let mut values: Vec<Value> = Vec::new();
        if let Some(identities) = identities {
            if identities.is_empty() {
                return Ok(Vec::new());
            }
            sql.push_str(" WHERE identity IN (");
            sql.push_str(&vec!["?"; identities.len()].join(","));
            sql.push(')');
            values.extend(identities.iter().map(|id| Value::Text(id.to_base58())));
        }
        sql.push_str(" ORDER BY rowid DESC LIMIT ?");
        values.push(Value::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        let mut stmt = self.conn.prepare(&sql).map_err(Error::storage)?;
        let blobs = stmt
            .query_map(rusqlite::params_from_iter(values), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(Error::storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Error::storage)?;
        // Uma linha ilegível, com assinatura inválida, identidade trocada ou chaves que não batem com o blob
        // é erro (nunca pulada): quem lê não pode achar que tem menos tombstones nem repassar um que não era
        // dali. A consistência usa a mesma chave (identidade + três chaves) que o store grava.
        blobs
            .into_iter()
            .map(
                |(row_identity, row_signing, row_network, row_nostr, bytes)| {
                    decode_revocation_row(row_identity, row_signing, row_network, row_nostr, bytes)
                },
            )
            .collect()
    }

    /// Existe tombstone gravado da identidade `identity` para a chave de rede `network_key` (32 bytes
    /// Ed25519 crus)? P31 (au5 a): o chat conhece só o Peer ID de um `Hello` sem certificado e, para
    /// tombstones da **própria** identidade (que um contato não pode assinar), precisa saber se a chave de
    /// rede bate com algum. **Não** diz que o device é revogado (a chave de rede vem acompanhada de
    /// `signing_key` e `nostr_key` no tombstone; outro certificado com a mesma chave de rede não é
    /// revogado): quem chama decide o que fazer com a resposta.
    ///
    /// Cada linha encontrada é relida com [`decode_revocation_row`] (mesma checagem de
    /// `revocations`): linha ilegível, assinatura/cadeia inválida ou colunas trocadas é erro,
    /// nunca pulada em silêncio. O filtro é no SQL por `identity` e `network_key`.
    pub(crate) fn has_revocation_for_network_key(
        &self,
        identity: &IdentityId,
        network_key: &[u8; 32],
    ) -> Result<bool, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT identity, signing_key, network_key, nostr_key, tombstone FROM kin_revocations
                     WHERE identity = ?1 AND network_key = ?2",
            )
            .map_err(Error::storage)?;
        let rows = stmt
            .query_map(params![identity.to_base58(), network_key.as_slice()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(Error::storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Error::storage)?;
        let mut found = false;
        for (row_identity, row_signing, row_network, row_nostr, bytes) in rows {
            decode_revocation_row(row_identity, row_signing, row_network, row_nostr, bytes)?;
            found = true;
        }
        Ok(found)
    }

    /// O device deste certificado está revogado? Chave `(identidade, 3 chaves)`; erro de leitura é erro.
    ///
    /// **Pré-condição:** o certificado já passou por `DeviceCertificate::verify` (em `credential::verify`).
    /// Um certificado não verificado traz identidade e cadeia à escolha do atacante, e a consulta
    /// devolveria "não revogado" para um device revogado (auditoria da 3b, I2).
    ///
    /// P31 (bb): a linha achada pela chave é **relida e verificada**, e o tombstone tem de revogar este
    /// certificado (`revokes`). Linha forjada, assinatura inválida ou blob de outro device sob estas colunas
    /// vira **erro** (falha fechada), nunca "revogado" nem "não revogado". Apagar a linha continua sem
    /// detecção (P13/ADR 0023 S4).
    pub(crate) fn is_revoked(&self, certificate: &DeviceCertificate) -> Result<bool, Error> {
        let key = RevocationKey::new(
            certificate.identity(),
            &certificate.signing_key,
            &certificate.network_key,
            &certificate.nostr_key,
        )?;
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT tombstone FROM kin_revocations
                     WHERE identity = ?1 AND signing_key = ?2 AND network_key = ?3 AND nostr_key = ?4",
                params![
                    key.identity,
                    key.signing.as_slice(),
                    key.network.as_slice(),
                    key.nostr.as_slice()
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(Error::storage)?;
        let Some(bytes) = bytes else {
            return Ok(false);
        };
        let revocation = verified_revocation(&bytes)?;
        if !revocation.revokes(certificate) {
            return Err(kin_identity::Error::InvalidRevocation.into());
        }
        Ok(true)
    }

    /// Grava que esta identidade já foi aceita em regime v4 (trinco por identidade, P30 3e-ii-a, ADR 0031).
    /// Idempotente e **monotônico**: nunca se desmarca. A tabela não guarda evidência assinada (só a
    /// identidade): inserir ou apagar linha no banco em claro não é detectado na leitura (limite do P31 bb,
    /// modelo do P13/ADR 0023 S4).
    pub(crate) fn mark_authority_regime(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_regime (identity) VALUES (?1)",
                [identity.to_base58()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Esta identidade já foi aceita em regime v4? Erro de leitura é erro (falha fechada), não "não".
    /// A tabela não guarda evidência assinada: inserir/apagar a linha no banco em claro não é detectado
    /// (limite aceito do P31 bb; o P13/ADR 0023 S4 cobre deleção/rollback).
    pub(crate) fn is_authority_regime(&self, identity: &IdentityId) -> Result<bool, Error> {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM kin_regime WHERE identity = ?1)",
                [identity.to_base58()],
                |r| r.get(0),
            )
            .map_err(Error::storage)
    }

    /// Só para teste: apaga a tabela de tombstones, para a leitura falhar (fail-closed, P30 3d-i).
    #[cfg(test)]
    pub(crate) fn break_revocation_store_for_test(&self) {
        self.conn.execute("DROP TABLE kin_revocations", []).unwrap();
    }

    /// Conclui um pareamento: grava o certificado e apaga o pedido pendente **na mesma transação**, para
    /// um corte no meio não deixar o banco com os dois. É um compare-and-swap: o certificado entra com
    /// `INSERT` simples (falha se já existe um) e o pedido só é apagado se ainda for **exatamente** o
    /// `request` lido; senão a transação é desfeita ([`Error::NotPending`]). As chaves de `also_delete`
    /// (a hora do pedido) saem na mesma transação, para não ficar resíduo no banco já pareado.
    pub(crate) fn finish_pairing(
        &self,
        certificate: &[u8],
        cert_key: &str,
        request: &[u8],
        request_key: &str,
        also_delete: &[&str],
    ) -> Result<(), Error> {
        let tx = self.conn.unchecked_transaction().map_err(Error::storage)?;
        tx.execute(
            "INSERT INTO kin_meta (key, value) VALUES (?1, ?2)",
            params![cert_key, certificate],
        )
        .map_err(Error::storage)?;
        let removed = tx
            .execute(
                "DELETE FROM kin_meta WHERE key = ?1 AND value = ?2",
                params![request_key, request],
            )
            .map_err(Error::storage)?;
        if removed != 1 {
            return Err(Error::NotPending);
        }
        for key in also_delete {
            tx.execute("DELETE FROM kin_meta WHERE key = ?1", [*key])
                .map_err(Error::storage)?;
        }
        tx.commit().map_err(Error::storage)
    }

    pub(crate) fn remember(&self, label: &str, group_id: &[u8]) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_conversations (label, group_id) VALUES (?1, ?2)",
                params![label, group_id],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Esquece o `label` (não falha se não existe). Não toca o grupo MLS.
    pub(crate) fn forget(&self, label: &str) -> Result<(), Error> {
        self.conn
            .execute("DELETE FROM kin_conversations WHERE label = ?1", [label])
            .map_err(Error::storage)?;
        Ok(())
    }

    pub(crate) fn remembered(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT label, group_id FROM kin_conversations ORDER BY label")
            .map_err(Error::storage)?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(Error::storage)?
            .collect::<Result<_, _>>()
            .map_err(Error::storage)
    }
}

/// Os bytes da prova guardada para `identity`, sem decodificar. Erro do banco é `Error::Storage`; quem decodifica
/// decide o que fazer com uma linha ilegível ou inválida.
fn freshness_blob(conn: &Connection, identity: &IdentityId) -> Result<Option<Vec<u8>>, Error> {
    conn.query_row(
        "SELECT proof FROM kin_freshness WHERE identity = ?1",
        [identity.to_base58()],
        |r| r.get(0),
    )
    .optional()
    .map_err(Error::storage)
}

/// Decodifica uma prova guardada e confere assinatura/cadeia (`verify`, sem relógio) e dono: a prova tem de
/// ser da identidade `identity` (a chave da linha). Falha de qualquer um vira erro (P31 bb).
fn verified_freshness(bytes: &[u8], identity: &IdentityId) -> Result<Freshness, Error> {
    let proof = Freshness::from_bytes(bytes)?;
    proof.verify()?;
    if proof.identity() != identity {
        return Err(kin_identity::Error::InvalidFreshness.into());
    }
    Ok(proof)
}

/// Decodifica um tombstone guardado e confere assinatura/cadeia (`verify`); quem chama confere a chave da
/// linha (identidade e, em `is_revoked`, as três chaves do certificado). Falha vira erro (P31 bb).
fn verified_revocation(bytes: &[u8]) -> Result<DeviceRevocation, Error> {
    let revocation = DeviceRevocation::from_bytes(bytes)?;
    revocation.verify()?;
    Ok(revocation)
}

/// Lê uma linha de `kin_revocations` como tombstone confiável: decodifica e verifica o blob
/// ([`verified_revocation`]) e confere que a identidade e as três colunas de chave batem com o que
/// o blob assinado carrega (P31 bb). Linha adulterada vira erro.
fn decode_revocation_row(
    row_identity: String,
    row_signing: Vec<u8>,
    row_network: Vec<u8>,
    row_nostr: Vec<u8>,
    bytes: Vec<u8>,
) -> Result<DeviceRevocation, Error> {
    let revocation = verified_revocation(&bytes)?;
    let key = RevocationKey::new(
        revocation.identity(),
        &revocation.signing_key,
        &revocation.network_key,
        &revocation.nostr_key,
    )?;
    if key.identity.as_str() != row_identity.as_str()
        || key.signing.as_slice() != row_signing.as_slice()
        || key.network.as_slice() != row_network.as_slice()
        || key.nostr.as_slice() != row_nostr.as_slice()
    {
        return Err(kin_identity::Error::InvalidRevocation.into());
    }
    Ok(revocation)
}

/// O que há guardado para uma identidade, visto contra o rank de uma prova nova.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    /// Há uma prova **legível** de rank **igual**: não se grava.
    Same,
    /// Há uma prova **legível** de rank **estritamente melhor** que a recebida: não se grava.
    Better,
    /// Sem linha, ou linha legível de rank menor que o da recebida: grava.
    NotEnough,
    /// Há uma linha que **não decodifica** ou que decodifica mas **não verifica/não é do dono**: grava, sem
    /// comparar rank (não há o que confiar).
    Unreadable,
}

/// O resultado de quem **não grava** (`Same` e `Better`); `None` para quem grava.
fn kept_outcome(kept: Kept) -> Option<StoreOutcome> {
    match kept {
        Kept::Same => Some(StoreOutcome::KeptEqual),
        Kept::Better => Some(StoreOutcome::KeptBetter),
        Kept::NotEnough | Kept::Unreadable => None,
    }
}

/// Classifica o que está guardado para `identity` contra `rank` (ver [`Kept`]). Falha de **decodificação**,
/// de `verify()` ou de dono vira [`Kept::Unreadable`] (P41 c + P31 bb); erro ao ler o banco é erro.
fn kept_against(conn: &Connection, identity: &IdentityId, rank: (u64, u64)) -> Result<Kept, Error> {
    Ok(match freshness_blob(conn, identity)? {
        None => Kept::NotEnough,
        Some(bytes) => match verified_freshness(&bytes, identity) {
            Err(_) => Kept::Unreadable,
            Ok(kept) => match rank.cmp(&(kept.issuer.created_at, kept.issued_at)) {
                std::cmp::Ordering::Equal => Kept::Same,
                std::cmp::Ordering::Less => Kept::Better,
                std::cmp::Ordering::Greater => Kept::NotEnough,
            },
        },
    })
}

/// A chave de um tombstone: `(identidade, assinatura, rede, nostr)`. A identidade entra sempre: sem ela,
/// a autoridade de outra identidade revogaria um device alheio que tivesse as mesmas chaves públicas
/// (P31 af).
struct RevocationKey {
    identity: String,
    signing: [u8; 32],
    network: [u8; 32],
    nostr: [u8; 32],
}

impl RevocationKey {
    fn new(
        identity: &IdentityId,
        signing: &PublicKey,
        network: &PublicKey,
        nostr: &NostrPublicKey,
    ) -> Result<Self, Error> {
        Ok(Self {
            identity: identity.to_base58(),
            signing: ed25519_bytes(signing)?,
            network: ed25519_bytes(network)?,
            nostr: nostr.to_bytes(),
        })
    }
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Rc<Connection>>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[cfg(test)]
mod tests {
    use kin_identity::{
        AuthorityIdentity, AuthorityKey, DeviceKey, IdentityProvider, NostrPublicKey, PublicKey,
        StandaloneIdentity,
    };

    use super::*;

    const NOW: u64 = 1_700_000_000;

    /// As três chaves de um device (a de assinatura MLS é uma chave Ed25519 qualquer).
    #[derive(Clone)]
    struct Keys {
        signing: PublicKey,
        network: PublicKey,
        nostr: NostrPublicKey,
    }

    fn keys() -> Keys {
        let net = DeviceKey::generate();
        Keys {
            signing: DeviceKey::generate().public_key(),
            network: net.public_key(),
            nostr: net.nostr_public_key(),
        }
    }

    fn cert_for(issuer: &dyn IdentityProvider, k: &Keys) -> DeviceCertificate {
        issuer
            .authorize_device(&k.signing, &k.network, &k.nostr, NOW)
            .unwrap()
    }

    fn authority_of(master: &StandaloneIdentity) -> AuthorityIdentity {
        let key = AuthorityKey::generate();
        let cert = master.certify_authority(&key.public_key(), 1_000).unwrap();
        AuthorityIdentity::new(key, cert).unwrap()
    }

    /// Banco em memória com um tombstone da autoridade já gravado para `k`.
    fn revoked(master: &StandaloneIdentity, k: &Keys) -> (Provider, DeviceCertificate) {
        let authority = authority_of(master);
        let cert = cert_for(&authority, k);
        let provider = Provider::open(None, None).unwrap();
        provider
            .store_revocation(&authority.revoke_device(&cert, NOW + 60).unwrap())
            .unwrap();
        (provider, cert)
    }

    fn rows(p: &Provider) -> i64 {
        p.conn
            .query_row("SELECT COUNT(*) FROM kin_revocations", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_stored_revocation_makes_the_device_revoked() {
        let master = StandaloneIdentity::generate();
        let (provider, cert) = revoked(&master, &keys());
        assert!(provider.is_revoked(&cert).unwrap());
    }

    #[test]
    fn a_device_without_a_revocation_is_not_revoked() {
        let master = StandaloneIdentity::generate();
        let (provider, _) = revoked(&master, &keys());
        let other = cert_for(&master, &keys());
        assert!(!provider.is_revoked(&other).unwrap());
    }

    /// P31 (au5 a): a consulta por chave de rede acha só o tombstone daquela **identidade** e daquela
    /// chave (outra identidade ou outra chave devolvem falso).
    #[test]
    fn has_revocation_for_network_key_matches_only_the_identity_and_network_key() {
        let master = StandaloneIdentity::generate();
        let other_master = StandaloneIdentity::generate();
        let k = keys();
        let (provider, cert) = revoked(&master, &k);
        let revoked_network = ed25519_bytes(&k.network).unwrap();
        let other_network = ed25519_bytes(&keys().network).unwrap();
        assert_ne!(revoked_network, other_network, "premissa");
        assert!(provider.is_revoked(&cert).unwrap(), "premissa");

        assert!(
            provider
                .has_revocation_for_network_key(&master.id(), &revoked_network)
                .unwrap()
        );
        assert!(
            !provider
                .has_revocation_for_network_key(&master.id(), &other_network)
                .unwrap()
        );
        assert!(
            !provider
                .has_revocation_for_network_key(&other_master.id(), &revoked_network)
                .unwrap()
        );

        // Duas identidades podem ter tombstone para a mesma chave de rede; cada uma só vê o seu.
        let other_cert = cert_for(&other_master, &k);
        let other_revocation = other_master.revoke_device(&other_cert, NOW + 60).unwrap();
        provider.store_revocation(&other_revocation).unwrap();
        assert!(
            provider
                .has_revocation_for_network_key(&other_master.id(), &revoked_network)
                .unwrap()
        );
        assert!(
            provider
                .has_revocation_for_network_key(&master.id(), &revoked_network)
                .unwrap()
        );
    }

    /// P31 (bb) também na consulta por chave de rede: tombstone adulterado na linha (assinatura ou coluna
    /// de chave trocada) é erro, não "não revogado".
    #[test]
    fn a_tampered_tombstone_row_is_an_error_on_network_key_lookup() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let k = keys();
        let cert = cert_for(&authority, &k);
        let valid = authority.revoke_device(&cert, NOW + 60).unwrap();
        let provider = Provider::open(None, None).unwrap();
        provider.store_revocation(&valid).unwrap();
        let mut tampered = valid.clone();
        tampered.signature[0] ^= 1;
        provider
            .conn
            .execute(
                "UPDATE kin_revocations SET tombstone = ?1 WHERE identity = ?2",
                params![tampered.to_bytes(), valid.identity().to_base58()],
            )
            .unwrap();
        let network = ed25519_bytes(&k.network).unwrap();

        let got = provider.has_revocation_for_network_key(&master.id(), &network);

        assert!(
            matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{got:?}"
        );

        let provider = Provider::open(None, None).unwrap();
        provider.store_revocation(&valid).unwrap();
        let swapped = ed25519_bytes(&keys().signing).unwrap();
        provider
            .conn
            .execute(
                "UPDATE kin_revocations SET signing_key = ?1",
                params![swapped.as_slice()],
            )
            .unwrap();

        let got = provider.has_revocation_for_network_key(&master.id(), &network);

        assert!(
            matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{got:?}"
        );
    }

    #[test]
    fn a_revocation_from_the_master_revokes_a_v3_device() {
        let master = StandaloneIdentity::generate();
        let cert = cert_for(&master, &keys());
        let provider = Provider::open(None, None).unwrap();
        provider
            .store_revocation(&master.revoke_device(&cert, NOW + 60).unwrap())
            .unwrap();
        assert!(provider.is_revoked(&cert).unwrap());
    }

    /// Mesma identidade, mas com UMA das três chaves diferente: é outro device, não está revogado.
    #[test]
    fn changing_any_one_of_the_three_keys_is_another_device() {
        let master = StandaloneIdentity::generate();
        let k = keys();
        let (provider, _) = revoked(&master, &k);
        let fresh = keys();
        for (name, other) in [
            (
                "signing",
                Keys {
                    signing: fresh.signing.clone(),
                    ..k.clone()
                },
            ),
            (
                "network",
                Keys {
                    network: fresh.network.clone(),
                    ..k.clone()
                },
            ),
            (
                "nostr",
                Keys {
                    nostr: fresh.nostr,
                    ..k.clone()
                },
            ),
        ] {
            let cert = cert_for(&master, &other);
            assert!(!provider.is_revoked(&cert).unwrap(), "{name}");
        }
    }

    /// P31 (af): outra identidade com as MESMAS três chaves públicas não é atingida.
    #[test]
    fn the_same_three_keys_under_another_identity_are_not_revoked() {
        let victim = StandaloneIdentity::generate();
        let k = keys();
        let (provider, _) = revoked(&StandaloneIdentity::generate(), &k);
        let cert = cert_for(&victim, &k);
        assert!(!provider.is_revoked(&cert).unwrap());
    }

    /// Auditoria 3b, I3: a identidade faz parte da chave primária. Duas identidades revogando as MESMAS
    /// três chaves públicas convivem, em qualquer ordem de gravação (nenhuma é engolida pela outra).
    #[test]
    fn two_identities_revoking_the_same_three_keys_both_stay() {
        let k = keys();
        for victim_first in [true, false] {
            let (x, v) = (
                StandaloneIdentity::generate(),
                StandaloneIdentity::generate(),
            );
            let (ax, av) = (authority_of(&x), authority_of(&v));
            let (cx, cv) = (cert_for(&ax, &k), cert_for(&av, &k));
            let (rx, rv) = (
                ax.revoke_device(&cx, NOW + 60).unwrap(),
                av.revoke_device(&cv, NOW + 60).unwrap(),
            );
            let provider = Provider::open(None, None).unwrap();
            if victim_first {
                provider.store_revocation(&rv).unwrap();
                provider.store_revocation(&rx).unwrap();
            } else {
                provider.store_revocation(&rx).unwrap();
                provider.store_revocation(&rv).unwrap();
            }
            assert_eq!(rows(&provider), 2);
            assert!(provider.is_revoked(&cx).unwrap());
            assert!(provider.is_revoked(&cv).unwrap());
        }
    }

    #[test]
    fn storing_the_same_revocation_twice_is_idempotent() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let cert = cert_for(&authority, &keys());
        let revocation = authority.revoke_device(&cert, NOW + 60).unwrap();
        let provider = Provider::open(None, None).unwrap();
        // 3c-ii: o retorno diz se era nova (decide o repasse): a primeira sim, a repetida não.
        assert!(provider.store_revocation(&revocation).unwrap());
        assert!(!provider.store_revocation(&revocation).unwrap());
        assert_eq!(rows(&provider), 1);
        assert!(provider.is_revoked(&cert).unwrap());
    }

    /// Sem despejo: nenhum tombstone antigo sai quando entram muitos.
    #[test]
    fn many_revocations_are_all_kept() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let provider = Provider::open(None, None).unwrap();
        let certs: Vec<_> = (0..1200)
            .map(|_| {
                let cert = cert_for(&authority, &keys());
                provider
                    .store_revocation(&authority.revoke_device(&cert, NOW + 60).unwrap())
                    .unwrap();
                cert
            })
            .collect();
        assert_eq!(rows(&provider), 1200);
        assert!(certs.iter().all(|c| provider.is_revoked(c).unwrap()));
    }

    #[test]
    fn a_revocation_with_a_bad_signature_is_refused_and_not_stored() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let cert = cert_for(&authority, &keys());
        let mut revocation = authority.revoke_device(&cert, NOW + 60).unwrap();
        revocation.signature[0] ^= 1;
        let provider = Provider::open(None, None).unwrap();
        assert!(provider.store_revocation(&revocation).is_err());
        assert_eq!(rows(&provider), 0);
        assert!(!provider.is_revoked(&cert).unwrap());
    }

    /// 3c-ii-b: os mais recentes primeiro (a ordem de gravação, ao contrário) e no máximo `limit`.
    #[test]
    fn revocations_come_most_recent_first_and_respect_the_limit() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let provider = Provider::open(None, None).unwrap();
        let stored: Vec<_> = (0..5)
            .map(|_| {
                let cert = cert_for(&authority, &keys());
                let revocation = authority.revoke_device(&cert, NOW + 60).unwrap();
                provider.store_revocation(&revocation).unwrap();
                revocation
            })
            .collect();

        let got = provider.revocations(None, 3).unwrap();

        let expected: Vec<_> = stored.iter().rev().take(3).cloned().collect();
        assert_eq!(got, expected);
        assert!(provider.revocations(None, 0).unwrap().is_empty());
    }

    /// 3c-ii-b: o filtro por identidade é no SQL. Com os 3 mais recentes de outra identidade, os 2 mais
    /// recentes da identidade pedida ainda aparecem (filtrar depois do limite devolveria zero).
    #[test]
    fn revocations_filter_by_identity_before_applying_the_limit() {
        let provider = Provider::open(None, None).unwrap();
        let (wanted, other) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let mut of_wanted = Vec::new();
        // Duas da identidade pedida, depois três da outra (as 3 mais recentes do banco).
        for (owner, is_wanted) in [
            (&wanted, true),
            (&wanted, true),
            (&other, false),
            (&other, false),
            (&other, false),
        ] {
            let cert = cert_for(owner, &keys());
            let revocation = owner.revoke_device(&cert, NOW + 60).unwrap();
            provider.store_revocation(&revocation).unwrap();
            if is_wanted {
                of_wanted.push(revocation);
            }
        }

        let got = provider.revocations(Some(&[wanted.id()]), 2).unwrap();

        of_wanted.reverse(); // do mais recente ao mais antigo
        assert_eq!(got, of_wanted);
        assert!(provider.revocations(Some(&[]), 8).unwrap().is_empty());
        let both = provider
            .revocations(Some(&[wanted.id(), other.id()]), 8)
            .unwrap();
        assert_eq!(both.len(), 5);
    }

    /// 3c-ii-b: uma linha cujos bytes não são um tombstone é erro, não é pulada (fail-closed na leitura).
    #[test]
    fn an_unreadable_row_is_an_error_not_skipped() {
        let master = StandaloneIdentity::generate();
        let (provider, _) = revoked(&master, &keys());
        provider
            .conn
            .execute("UPDATE kin_revocations SET tombstone = x'00'", [])
            .unwrap();

        assert!(provider.revocations(None, 8).is_err());
    }

    /// Se não dá para ler o banco, a consulta é erro (nunca "não revogado"); o `verify` recusa (3d-i).
    #[test]
    fn a_read_error_is_an_error_not_not_revoked() {
        let master = StandaloneIdentity::generate();
        let (provider, _) = revoked(&master, &keys());
        let unrelated = cert_for(&master, &keys());
        provider
            .conn
            .execute("DROP TABLE kin_revocations", [])
            .unwrap();
        assert!(provider.is_revoked(&unrelated).is_err());
    }

    #[test]
    fn revocations_survive_reopening_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let cert = cert_for(&authority, &keys());
        {
            let provider = Provider::open(Some(&path), None).unwrap();
            provider
                .store_revocation(&authority.revoke_device(&cert, NOW + 60).unwrap())
                .unwrap();
        }
        let reopened = Provider::open(Some(&path), None).unwrap();
        assert!(reopened.is_revoked(&cert).unwrap());
    }

    // ---- prova de frescor (P30 4c, ADR 0048) ----

    fn authority_created_at(master: &StandaloneIdentity, created_at: u64) -> AuthorityIdentity {
        let key = AuthorityKey::generate();
        let cert = master
            .certify_authority(&key.public_key(), created_at)
            .unwrap();
        AuthorityIdentity::new(key, cert).unwrap()
    }

    fn proof(authority: &AuthorityIdentity, issued_at: u64, ttl: u64) -> Freshness {
        authority.issue_freshness(issued_at, ttl, &[]).unwrap()
    }

    fn freshness_rows(p: &Provider) -> i64 {
        p.conn
            .query_row("SELECT COUNT(*) FROM kin_freshness", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_valid_proof_is_stored_and_read_back_per_identity() {
        let provider = Provider::open(None, None).unwrap();
        let (ana, bia) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let ana_proof = proof(&authority_of(&ana), NOW, 3600);

        assert!(provider.freshness(&ana.id()).unwrap().is_none());
        assert_eq!(
            provider.store_freshness(&ana_proof, NOW).unwrap(),
            StoreOutcome::Written
        );

        assert_eq!(provider.freshness(&ana.id()).unwrap(), Some(ana_proof));
        assert!(provider.freshness(&bia.id()).unwrap().is_none());
    }

    #[test]
    fn storing_the_same_proof_again_changes_nothing() {
        let provider = Provider::open(None, None).unwrap();
        let ana = StandaloneIdentity::generate();
        let ana_proof = proof(&authority_of(&ana), NOW, 3600);
        assert_eq!(
            provider.store_freshness(&ana_proof, NOW).unwrap(),
            StoreOutcome::Written
        );

        assert_eq!(
            provider.store_freshness(&ana_proof, NOW).unwrap(),
            StoreOutcome::KeptEqual
        );

        assert_eq!(freshness_rows(&provider), 1);
    }

    /// Rank igual não é "melhor": outra prova com o mesmo `created_at` da autoridade e o mesmo `issued_at`
    /// (só a validade difere, então os bytes são outros) devolve `KeptEqual`, não `KeptBetter`, e não substitui
    /// a guardada. Uma de `issued_at` maior substitui, e a de `issued_at` menor é `KeptBetter` (estritamente
    /// melhor guardada).
    #[test]
    fn the_same_rank_with_other_bytes_is_equal_and_a_lower_rank_is_better() {
        let provider = Provider::open(None, None).unwrap();
        let authority = authority_created_at(&StandaloneIdentity::generate(), 1_000);
        let (first, same_rank, lower) = (
            proof(&authority, NOW, 3600),
            proof(&authority, NOW, 7200),
            proof(&authority, NOW - 5, 3600),
        );
        assert_ne!(
            first.to_bytes(),
            same_rank.to_bytes(),
            "premissa: bytes diferentes"
        );

        let results = [
            provider.store_freshness(&first, NOW).unwrap(),
            provider.store_freshness(&same_rank, NOW).unwrap(),
            provider.store_freshness(&lower, NOW).unwrap(),
        ];

        assert_eq!(
            results,
            [
                StoreOutcome::Written,
                StoreOutcome::KeptEqual,
                StoreOutcome::KeptBetter
            ]
        );
        assert_eq!(
            provider.freshness(first.identity()).unwrap(),
            Some(first),
            "a de rank igual não substitui"
        );
    }

    /// Como `the_result_comes_from_the_reread_under_the_lock...`, para o rank **igual**: a leitura rápida não vê
    /// linha, a outra conexão grava a MESMA prova no gancho, e sob o lock o resultado é `KeptEqual` (não
    /// `Written`, que sairia se a releitura não classificasse, e não `KeptBetter`).
    #[test]
    fn an_equal_proof_written_after_the_unlocked_read_is_equal_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let (a, other) = (
            Provider::open(Some(&path), None).unwrap(),
            Provider::open(Some(&path), None).unwrap(),
        );
        let authority = authority_created_at(&StandaloneIdentity::generate(), 1_000);
        let mine = proof(&authority, NOW + 10, 3600);
        let racing = mine.clone();
        let calls: Rc<std::cell::RefCell<Vec<Seam>>> = Rc::default();
        let log = calls.clone();
        a.set_seam(move |point| {
            log.borrow_mut().push(point);
            if point == Seam::UnlockedRead {
                assert_eq!(
                    other.store_freshness(&racing, NOW + 10).unwrap(),
                    StoreOutcome::Written
                );
            }
        });

        let result = a.store_freshness(&mine, NOW + 10);

        assert!(calls.borrow().contains(&Seam::UnlockedRead), "{calls:?}");
        assert!(matches!(result, Ok(StoreOutcome::KeptEqual)), "{result:?}");
    }

    #[test]
    fn a_proof_with_a_tampered_signature_is_refused_and_not_stored() {
        let provider = Provider::open(None, None).unwrap();
        let ana = StandaloneIdentity::generate();
        let mut forged = proof(&authority_of(&ana), NOW, 3600);
        forged.signature[0] ^= 1;

        let err = provider.store_freshness(&forged, NOW).unwrap_err();

        assert!(
            matches!(err, Error::Identity(kin_identity::Error::InvalidFreshness)),
            "{err:?}"
        );
        assert_eq!(freshness_rows(&provider), 0);
    }

    /// `now >= not_after` vence: com `not_after == now` já recusa; um segundo a mais ainda vale.
    #[test]
    fn an_expired_proof_is_refused_exactly_at_not_after() {
        let provider = Provider::open(None, None).unwrap();
        let ana = authority_of(&StandaloneIdentity::generate());

        let at_the_edge = provider.store_freshness(&proof(&ana, NOW - 100, 100), NOW);
        assert!(
            matches!(
                at_the_edge,
                Err(Error::Identity(kin_identity::Error::ExpiredFreshness))
            ),
            "{at_the_edge:?}"
        );
        assert_eq!(freshness_rows(&provider), 0);

        assert_eq!(
            provider
                .store_freshness(&proof(&ana, NOW - 100, 101), NOW)
                .unwrap(),
            StoreOutcome::Written
        );
    }

    /// A tolerância de relógio é de 5 minutos para o futuro: 300 s passa, 301 s não.
    #[test]
    fn a_proof_from_the_future_is_refused_beyond_five_minutes() {
        let provider = Provider::open(None, None).unwrap();
        let ana = authority_of(&StandaloneIdentity::generate());

        let beyond = provider.store_freshness(&proof(&ana, NOW + 301, 3600), NOW);
        assert!(
            matches!(
                beyond,
                Err(Error::Identity(kin_identity::Error::InvalidFreshness))
            ),
            "{beyond:?}"
        );
        assert_eq!(freshness_rows(&provider), 0);

        assert_eq!(
            provider
                .store_freshness(&proof(&ana, NOW + 300, 3600), NOW)
                .unwrap(),
            StoreOutcome::Written
        );
    }

    /// O `created_at` da autoridade (assinado pela mestra; o certificado não tem teto) manda no rank: um
    /// valor no futuro prenderia o frescor da identidade àquela autoridade (auditoria da 4c, I1). Vale a
    /// mesma folga de 5 minutos do `issued_at`: 300 s passa, 301 s e `u64::MAX` não.
    #[test]
    fn an_authority_created_in_the_future_is_refused_beyond_five_minutes() {
        let provider = Provider::open(None, None).unwrap();
        let master = StandaloneIdentity::generate();
        for created_at in [NOW + 301, u64::MAX] {
            let future = authority_created_at(&master, created_at);

            let err = provider
                .store_freshness(&proof(&future, NOW, 3600), NOW)
                .unwrap_err();

            assert!(
                matches!(err, Error::Identity(kin_identity::Error::InvalidFreshness)),
                "{created_at}: {err:?}"
            );
            assert_eq!(freshness_rows(&provider), 0, "{created_at}");
        }

        let edge = authority_created_at(&master, NOW + 300);
        assert_eq!(
            provider
                .store_freshness(&proof(&edge, NOW, 3600), NOW)
                .unwrap(),
            StoreOutcome::Written
        );
    }

    /// Relógio que falha (`now == 0`) falha fechado: sem esta checagem, uma prova de `issued_at` pequeno
    /// passaria em `verify_at(0)`.
    #[test]
    fn a_broken_clock_refuses_every_proof() {
        let provider = Provider::open(None, None).unwrap();
        let ana = authority_of(&StandaloneIdentity::generate());

        let err = provider
            .store_freshness(&proof(&ana, 1, 100), 0)
            .unwrap_err();

        assert!(
            matches!(err, Error::Identity(kin_identity::Error::InvalidFreshness)),
            "{err:?}"
        );
        assert_eq!(freshness_rows(&provider), 0);
    }

    /// Duas autoridades da mesma identidade: a **mais nova** (`created_at` maior) vence, mesmo com
    /// `issued_at` menor. Uma autoridade já substituída, mas com a chave ainda em mãos, não desloca a boa.
    #[test]
    fn the_newer_authority_wins_even_with_an_older_issued_at() {
        let master = StandaloneIdentity::generate();
        let old = authority_created_at(&master, 1_000);
        let new = authority_created_at(&master, 2_000);
        let from_new = proof(&new, NOW, 3600);
        let from_old = proof(&old, NOW + 100, 3600);

        let provider = Provider::open(None, None).unwrap();
        assert_eq!(
            provider.store_freshness(&from_new, NOW + 100).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(
            provider.store_freshness(&from_old, NOW + 100).unwrap(),
            StoreOutcome::KeptBetter
        );
        assert_eq!(
            provider.freshness(&master.id()).unwrap(),
            Some(from_new.clone())
        );

        // E na ordem inversa: a da autoridade nova substitui a velha.
        let provider = Provider::open(None, None).unwrap();
        assert_eq!(
            provider.store_freshness(&from_old, NOW + 100).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(
            provider.store_freshness(&from_new, NOW + 100).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(provider.freshness(&master.id()).unwrap(), Some(from_new));
        assert_eq!(freshness_rows(&provider), 1);
    }

    /// Mesma autoridade: o `issued_at` maior vence; o menor (e o igual) não substitui.
    #[test]
    fn within_one_authority_only_a_later_issued_at_replaces() {
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let provider = Provider::open(None, None).unwrap();
        let (first, older, later) = (
            proof(&authority, NOW + 10, 3600),
            proof(&authority, NOW, 3600),
            proof(&authority, NOW + 20, 3600),
        );
        assert_eq!(
            provider.store_freshness(&first, NOW + 20).unwrap(),
            StoreOutcome::Written
        );

        assert_eq!(
            provider.store_freshness(&older, NOW + 20).unwrap(),
            StoreOutcome::KeptBetter
        );
        assert_eq!(
            provider.freshness(&master.id()).unwrap(),
            Some(first.clone())
        );
        assert_eq!(
            provider.store_freshness(&later, NOW + 20).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(provider.freshness(&master.id()).unwrap(), Some(later));
        assert_eq!(freshness_rows(&provider), 1);
    }

    #[test]
    fn the_proof_survives_reopening_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let ana = StandaloneIdentity::generate();
        let ana_proof = proof(&authority_of(&ana), NOW, 3600);
        {
            let provider = Provider::open(Some(&path), None).unwrap();
            assert_eq!(
                provider.store_freshness(&ana_proof, NOW).unwrap(),
                StoreOutcome::Written
            );
        }

        let reopened = Provider::open(Some(&path), None).unwrap();

        assert_eq!(reopened.freshness(&ana.id()).unwrap(), Some(ana_proof));
    }

    #[test]
    fn a_broken_freshness_store_fails_closed() {
        let provider = Provider::open(None, None).unwrap();
        let ana = StandaloneIdentity::generate();
        let ana_proof = proof(&authority_of(&ana), NOW, 3600);
        provider
            .conn
            .execute("DROP TABLE kin_freshness", [])
            .unwrap();

        assert!(provider.store_freshness(&ana_proof, NOW).is_err());
        assert!(provider.freshness(&ana.id()).is_err());
    }

    // ---- P41 (b) e (c): dois processos no mesmo arquivo e linha ilegível ----

    /// Dois `Provider` no MESMO arquivo (o que dois processos do `kin` fazem). Só a ordem do rank, em série:
    /// **não** prova atomicidade (cada leitura já vê o que o outro gravou); prova que o rank vale entre
    /// conexões diferentes: a pior não sobrescreve a melhor, e a melhor vence a pior, nos dois sentidos.
    #[test]
    fn two_providers_on_one_file_keep_the_best_proof_in_both_directions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let (a, b) = (
            Provider::open(Some(&path), None).unwrap(),
            Provider::open(Some(&path), None).unwrap(),
        );
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let (low, mid, high) = (
            proof(&authority, NOW, 3600),
            proof(&authority, NOW + 10, 3600),
            proof(&authority, NOW + 20, 3600),
        );
        let now = NOW + 20;

        assert_eq!(a.store_freshness(&mid, now).unwrap(), StoreOutcome::Written);
        assert_eq!(
            b.store_freshness(&low, now).unwrap(),
            StoreOutcome::KeptBetter
        );
        assert_eq!(a.freshness(&master.id()).unwrap(), Some(mid.clone()));
        assert_eq!(b.freshness(&master.id()).unwrap(), Some(mid));

        assert_eq!(
            b.store_freshness(&high, now).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(
            a.store_freshness(&low, now).unwrap(),
            StoreOutcome::KeptBetter
        );
        assert_eq!(a.freshness(&master.id()).unwrap(), Some(high.clone()));
        assert_eq!(b.freshness(&master.id()).unwrap(), Some(high));
        assert_eq!(freshness_rows(&a), 1);
    }

    /// `forget_freshness` apaga a linha **dessa** identidade e só ela (a de outra fica), inclusive uma linha
    /// ilegível (o `DELETE` não a decodifica), e é `Ok` sem linha. Depois de apagar, a próxima prova válida grava
    /// mesmo com rank menor que o da apagada (não há rank a vencer).
    #[test]
    fn forgetting_a_proof_removes_only_that_identitys_row_even_an_unreadable_one() {
        let provider = Provider::open(None, None).unwrap();
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let kept_high = proof(&authority, NOW + 100, 3600);
        let lower = proof(&authority, NOW, 3600);
        let other_owner = StandaloneIdentity::generate();
        let other = proof(&authority_of(&other_owner), NOW, 3600);
        let broken_owner = StandaloneIdentity::generate();
        let now = NOW + 100;
        assert_eq!(
            provider.store_freshness(&kept_high, now).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(
            provider.store_freshness(&other, now).unwrap(),
            StoreOutcome::Written
        );
        provider
            .conn
            .execute(
                "INSERT INTO kin_freshness (identity, proof) VALUES (?1, x'00')",
                [broken_owner.id().to_base58()],
            )
            .unwrap();
        assert_eq!(freshness_rows(&provider), 3, "controle");
        assert_eq!(
            provider.store_freshness(&lower, now).unwrap(),
            StoreOutcome::KeptBetter,
            "controle: a de rank menor perde"
        );

        provider.forget_freshness(&master.id()).unwrap();
        provider.forget_freshness(&broken_owner.id()).unwrap();
        provider
            .forget_freshness(&StandaloneIdentity::generate().id())
            .unwrap();

        assert_eq!(
            freshness_rows(&provider),
            1,
            "só a de outra identidade fica"
        );
        assert!(provider.freshness(&other_owner.id()).unwrap().is_some());
        assert_eq!(
            provider.store_freshness(&lower, now).unwrap(),
            StoreOutcome::Written,
            "sem linha, a de rank menor grava"
        );
    }

    /// Caminho rápido x caminho com lock. O outro processo é simulado por uma conexão que já segura o lock de
    /// escrita (`BEGIN IMMEDIATE`) no mesmo arquivo; o `busy_timeout` do B é zerado, então "sem esperar" e
    /// "falha fechada" não dependem de tempo:
    /// - prova **pior** (`Ok(KeptBetter)`) ou **igual** (`Ok(KeptEqual)`) à guardada: sem erro (o rank só cresce,
    ///   então ler sem lock que ela não melhora continua verdadeiro; repetir uma prova não deve tomar o lock de
    ///   escrita);
    /// - prova **melhor**, identidade **sem linha** e linha **ilegível** (as que precisariam gravar): falha
    ///   fechada com "database is locked", nunca `Ok(KeptBetter)` nem `Ok(KeptEqual)`; depois que o outro solta o lock, a melhor grava
    ///   (o `SQLITE_BUSY` não deixou estado para trás).
    ///
    /// Não prova um entrelaçamento real de dois processos nem que, com o lock nas mãos, a leitura do B enxerga o
    /// que o A acabou de gravar (garantia do SQLite em WAL, exercitada só parcialmente: o teste da corrida
    /// mostra que a releitura posterior vê o commit de outra conexão, não que a releitura sob lock vê o último
    /// commit sob contenção).
    #[test]
    fn a_proof_that_is_not_better_needs_no_lock_but_one_that_must_write_fails_closed_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let (a, b) = (
            Provider::open(Some(&path), None).unwrap(),
            Provider::open(Some(&path), None).unwrap(),
        );
        b.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let (worse, kept, better) = (
            proof(&authority, NOW, 3600),
            proof(&authority, NOW + 10, 3600),
            proof(&authority, NOW + 20, 3600),
        );
        let now = NOW + 20;
        assert_eq!(
            a.store_freshness(&kept, now).unwrap(),
            StoreOutcome::Written
        );
        // Outra identidade, sem linha; e uma terceira, com linha ilegível.
        let empty = proof(&authority_of(&StandaloneIdentity::generate()), NOW, 3600);
        let broken_owner = StandaloneIdentity::generate();
        let broken = proof(&authority_of(&broken_owner), NOW, 3600);
        a.conn
            .execute(
                "INSERT INTO kin_freshness (identity, proof) VALUES (?1, x'00')",
                [broken_owner.id().to_base58()],
            )
            .unwrap();

        a.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut problems = Vec::new();
        for (name, attempt, want) in [
            ("worse", &worse, StoreOutcome::KeptBetter),
            ("equal", &kept, StoreOutcome::KeptEqual),
        ] {
            let got = b.store_freshness(attempt, now);
            if !matches!(&got, Ok(outcome) if *outcome == want) {
                problems.push(format!("{name}: esperava Ok({want:?}), veio {got:?}"));
            }
        }
        for (name, attempt) in [
            ("better", &better),
            ("no row", &empty),
            ("unreadable", &broken),
        ] {
            let got = b.store_freshness(attempt, now);
            if !matches!(&got, Err(Error::Storage(msg)) if msg.contains("locked")) {
                problems.push(format!("{name}: esperava Storage(locked), veio {got:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
        assert_eq!(a.freshness(&master.id()).unwrap(), Some(kept));
        a.conn.execute_batch("ROLLBACK").unwrap();

        assert_eq!(
            b.store_freshness(&better, now).unwrap(),
            StoreOutcome::Written
        );
        assert_eq!(
            b.store_freshness(&worse, now).unwrap(),
            StoreOutcome::KeptBetter
        );
        assert_eq!(a.freshness(&master.id()).unwrap(), Some(better));
    }

    /// Leitura e escrita ficam na **mesma** transação: depois da releitura sob o lock (`LockedReread`) e depois
    /// do `INSERT`, antes do `COMMIT` (`Inserted`), uma 3ª conexão (outro processo) tenta pegar o lock de
    /// escrita e tem de receber "locked" nos dois pontos. Se o código fizesse `BEGIN IMMEDIATE`, ler, `COMMIT`
    /// e só depois gravar em autocommit, o lock já estaria solto nos dois pontos (no `Inserted` o `INSERT`
    /// em autocommit já terminou) e a 3ª conexão o pegaria. Confere a premissa: cada costura foi chamada
    /// exatamente uma vez (a `UnlockedRead` também é registrada e fica de fora destas asserções).
    ///
    /// É uma **guarda**: passa sobre o código atual e só a mutação (commit antes do `INSERT`) o prova.
    #[test]
    fn the_reread_and_the_insert_share_one_write_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let (a, c) = (
            Provider::open(Some(&path), None).unwrap(),
            Provider::open(Some(&path), None).unwrap(),
        );
        c.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        type Log = Rc<std::cell::RefCell<Vec<(Seam, Result<(), String>)>>>;
        let seen: Log = Rc::default();
        let log = seen.clone();
        a.set_seam(move |point| {
            let outcome = c
                .conn
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| e.to_string());
            if outcome.is_ok() {
                c.conn.execute_batch("ROLLBACK").unwrap();
            }
            log.borrow_mut().push((point, outcome));
        });
        let master = StandaloneIdentity::generate();
        let valid = proof(&authority_created_at(&master, 1_000), NOW, 3600);

        assert_eq!(
            a.store_freshness(&valid, NOW).unwrap(),
            StoreOutcome::Written
        );

        let seen = seen.borrow();
        for wanted in [Seam::LockedReread, Seam::Inserted] {
            let at_point: Vec<_> = seen.iter().filter(|(point, _)| *point == wanted).collect();
            assert_eq!(at_point.len(), 1, "{wanted:?}: {seen:?}");
            let outcome = &at_point[0].1;
            assert!(
                matches!(outcome, Err(msg) if msg.contains("locked")),
                "{wanted:?}: {outcome:?}"
            );
        }
    }

    /// O caminho rápido lê **sem** lock, então outro processo pode gravar uma prova melhor entre essa leitura
    /// e o lock. A costura `UnlockedRead` faz isso: uma 2ª conexão grava a melhor depois da leitura rápida
    /// do A, que viu "sem linha". A tem de **reler sob o lock**, ver a melhor e devolver `Ok(KeptBetter)` sem a
    /// sobrescrever. Sem a releitura (decidir só pela leitura rápida) o A gravaria a pior por cima. Confere a
    /// premissa: a costura foi chamada.
    #[test]
    fn a_better_proof_written_after_the_unlocked_read_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let (a, other) = (
            Provider::open(Some(&path), None).unwrap(),
            Provider::open(Some(&path), None).unwrap(),
        );
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let (mid, high) = (
            proof(&authority, NOW + 10, 3600),
            proof(&authority, NOW + 20, 3600),
        );
        let now = NOW + 20;
        let calls: Rc<std::cell::RefCell<Vec<Seam>>> = Rc::default();
        let log = calls.clone();
        let racing = high.clone();
        a.set_seam(move |point| {
            log.borrow_mut().push(point);
            if point == Seam::UnlockedRead {
                assert_eq!(
                    other.store_freshness(&racing, now).unwrap(),
                    StoreOutcome::Written
                );
            }
        });

        let result = a.store_freshness(&mid, now);

        assert!(calls.borrow().contains(&Seam::UnlockedRead), "{calls:?}");
        assert!(matches!(result, Ok(StoreOutcome::KeptBetter)), "{result:?}");
        assert_eq!(a.freshness(&master.id()).unwrap(), Some(high));
    }

    /// O resultado (`Written` x `WrittenOverUnreadable`) vem da releitura **sob o lock**, não da leitura rápida:
    /// outra conexão pode mudar a linha entre as duas (costura `UnlockedRead`, dentro do gancho). Dois casos,
    /// cada um com o que a leitura rápida viu diferente do que a releitura vê, então decidir pela rápida daria
    /// o outro resultado:
    /// - rápida sem linha, a outra conexão grava lixo (`x'00'`): sob o lock a linha é ilegível, resultado
    ///   `WrittenOverUnreadable` (e não `Written`);
    /// - rápida com lixo, a outra conexão troca a linha por uma prova **legível de rank menor**: sob o lock a
    ///   linha é legível, resultado `Written` (e não `WrittenOverUnreadable`).
    ///
    /// Confere a premissa: a costura foi chamada em cada caso. Uma fixture limpa por caso.
    #[test]
    fn the_result_comes_from_the_reread_under_the_lock_not_from_the_unlocked_read() {
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let (low, valid) = (
            proof(&authority, NOW, 3600),
            proof(&authority, NOW + 10, 3600),
        );
        let now = NOW + 10;
        let identity = master.id().to_base58();
        // (nome, linha na leitura rápida, linha que o gancho deixa, resultado esperado)
        let cases = [
            (
                "no row, then garbage",
                None,
                vec![0u8],
                StoreOutcome::WrittenOverUnreadable,
            ),
            (
                "garbage, then a readable lower rank",
                Some(vec![0u8]),
                low.to_bytes(),
                StoreOutcome::Written,
            ),
        ];
        let mut problems: Vec<String> = Vec::new();
        for (name, at_unlocked_read, after_hook, expected) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("mls.sqlite");
            let (a, other) = (
                Provider::open(Some(&path), None).unwrap(),
                Provider::open(Some(&path), None).unwrap(),
            );
            if let Some(bytes) = &at_unlocked_read {
                a.conn
                    .execute(
                        "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)",
                        params![identity, bytes],
                    )
                    .unwrap();
            }
            let calls: Rc<std::cell::RefCell<Vec<Seam>>> = Rc::default();
            let log = calls.clone();
            let racing_identity = identity.clone();
            a.set_seam(move |point| {
                log.borrow_mut().push(point);
                if point == Seam::UnlockedRead {
                    other
                        .conn
                        .execute(
                            "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)
                             ON CONFLICT (identity) DO UPDATE SET proof = excluded.proof",
                            params![racing_identity, after_hook],
                        )
                        .unwrap();
                }
            });

            let result = a.store_freshness(&valid, now);

            if !calls.borrow().contains(&Seam::UnlockedRead) {
                problems.push(format!("{name}: a costura não foi chamada: {calls:?}"));
            }
            if !matches!(&result, Ok(got) if *got == expected) {
                problems.push(format!(
                    "{name}: esperava Ok({expected:?}), veio {result:?}"
                ));
            }
            if a.freshness(&master.id()).ok().flatten().as_ref() != Some(&valid) {
                problems.push(format!("{name}: a linha não virou a prova nova"));
            }
            if freshness_rows(&a) != 1 {
                problems.push(format!("{name}: número de linhas != 1"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P41 (c): uma linha que não decodifica (lixo, vazia, truncada, `KFR` de versão futura que este binário
    /// não lê) não trava a identidade: a prova nova, que já passou por `verify_at`, a substitui. A leitura
    /// pública continua falhando fechada para a mesma linha **antes** de gravar. Uma fixture limpa por caso, e
    /// a linha de outra identidade não é tocada.
    #[test]
    fn an_undecodable_row_is_replaced_by_a_valid_proof_but_the_public_read_still_fails() {
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let valid = proof(&authority, NOW, 3600);
        let encoded = valid.to_bytes();
        let mut future_version = encoded.clone();
        future_version[3] = 2; // depois do magic `KFR` (3 bytes) vem a versão
        let cases = [
            ("garbage", vec![0u8]),
            ("empty", Vec::new()),
            ("truncated", encoded[..encoded.len() - 1].to_vec()),
            ("future version", future_version),
        ];
        // As falhas de todos os casos acumulam e há UM assert no fim: o log mostra quais casos caíram.
        let mut problems: Vec<String> = Vec::new();
        for (name, bytes) in cases {
            let provider = Provider::open(None, None).unwrap();
            let other = StandaloneIdentity::generate();
            let other_proof = proof(&authority_of(&other), NOW, 3600);
            assert_eq!(
                provider.store_freshness(&other_proof, NOW).unwrap(),
                StoreOutcome::Written
            );
            provider
                .conn
                .execute(
                    "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)",
                    params![master.id().to_base58(), bytes],
                )
                .unwrap();
            let read = provider.freshness(&master.id());
            if !matches!(
                read,
                Err(Error::Identity(kin_identity::Error::InvalidFreshness))
            ) {
                problems.push(format!("{name}: leitura pública antes de gravar: {read:?}"));
            }

            let stored = provider.store_freshness(&valid, NOW);
            if !matches!(stored, Ok(StoreOutcome::WrittenOverUnreadable)) {
                problems.push(format!("{name}: store_freshness: {stored:?}"));
            }
            if provider.freshness(&master.id()).ok().flatten().as_ref() != Some(&valid) {
                problems.push(format!("{name}: a linha não virou a prova nova"));
            }
            if freshness_rows(&provider) != 2 {
                problems.push(format!("{name}: número de linhas != 2"));
            }
            if provider.freshness(&other.id()).ok().flatten().as_ref() != Some(&other_proof) {
                problems.push(format!("{name}: a linha de outra identidade mudou"));
            }
            // Com a linha boa de volta, o rank volta a valer: uma prova pior não a desloca.
            let worse = provider.store_freshness(&proof(&authority, NOW - 10, 3600), NOW);
            if !matches!(worse, Ok(StoreOutcome::KeptBetter)) {
                problems.push(format!("{name}: prova pior depois da troca: {worse:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P41 (c) + P31 (bb), o outro lado: **erro de leitura do banco** não é linha ilegível/inválida e continua
    /// erro, sem gravar (senão volta o fail-open: gravar por cima de uma linha que não se conseguiu olhar). Linha
    /// que não decodifica, ou que decodifica e não passa em `verify()`/no dono, é substituída (teste acima e
    /// `a_tampered_stored_proof_is_replaced_by_a_valid_one`). Confere a causa do erro, mas **só o caso 2 prova a
    /// fronteira**:
    /// 1. tabela ausente ("no such table"): só mostra que tabela ausente é erro. O `INSERT` também falharia,
    ///    então este caso NÃO distingue "erro de leitura vira erro" de "erro de leitura vira substitui";
    /// 2. linha com `TEXT` no lugar do blob (erro de tipo do rusqlite ao extrair a coluna, não de
    ///    `Freshness::from_bytes`): o `INSERT ... ON CONFLICT` teria funcionado, então só a classificação do
    ///    erro de leitura o segura. (Se `TEXT` deve contar como "ilegível" é decisão do dono; aqui fica fixado
    ///    o comportamento conservador.)
    #[test]
    fn a_read_error_is_not_a_decode_error_and_replaces_nothing() {
        let master = StandaloneIdentity::generate();
        let valid = proof(&authority_of(&master), NOW, 3600);

        let provider = Provider::open(None, None).unwrap();
        provider
            .conn
            .execute("DROP TABLE kin_freshness", [])
            .unwrap();
        let err = provider.store_freshness(&valid, NOW).unwrap_err();
        assert!(
            matches!(&err, Error::Storage(msg) if msg.contains("no such table")),
            "{err:?}"
        );

        let provider = Provider::open(None, None).unwrap();
        provider
            .conn
            .execute(
                "INSERT INTO kin_freshness (identity, proof) VALUES (?1, 'not a blob')",
                [master.id().to_base58()],
            )
            .unwrap();
        let err = provider.store_freshness(&valid, NOW).unwrap_err();
        assert!(
            matches!(&err, Error::Storage(msg) if msg.contains("Invalid column type")),
            "{err:?}"
        );
        let still: String = provider
            .conn
            .query_row("SELECT proof FROM kin_freshness", [], |r| r.get(0))
            .unwrap();
        assert_eq!(still, "not a blob");
        assert_eq!(freshness_rows(&provider), 1);
    }

    // ---- P31 (bb): a leitura não confia no que está no arquivo (Sessão 94) ----

    /// P31 (bb): uma prova guardada cuja assinatura foi trocada no arquivo não é devolvida como boa: a
    /// leitura verifica a assinatura e falha fechada.
    #[test]
    fn a_proof_with_a_tampered_signature_is_an_error_on_read() {
        let provider = Provider::open(None, None).unwrap();
        let master = StandaloneIdentity::generate();
        let valid = proof(&authority_of(&master), NOW, 3600);
        assert_eq!(
            provider.store_freshness(&valid, NOW).unwrap(),
            StoreOutcome::Written
        );
        let mut tampered = valid.clone();
        tampered.signature[0] ^= 1;
        provider
            .conn
            .execute(
                "UPDATE kin_freshness SET proof = ?1 WHERE identity = ?2",
                params![tampered.to_bytes(), master.id().to_base58()],
            )
            .unwrap();

        let read = provider.freshness(&master.id());

        assert!(
            matches!(
                read,
                Err(Error::Identity(kin_identity::Error::InvalidFreshness))
            ),
            "{read:?}"
        );
    }

    /// P31 (bb): uma prova válida de uma identidade não vale sob a chave de linha de outra. A assinatura
    /// continua boa; quem não confere o dono da prova leria a de Ana como se fosse de Bia.
    #[test]
    fn a_proof_under_another_identitys_row_is_an_error_on_read() {
        let provider = Provider::open(None, None).unwrap();
        let (ana, bia) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let ana_proof = proof(&authority_of(&ana), NOW, 3600);
        assert_eq!(
            provider.store_freshness(&ana_proof, NOW).unwrap(),
            StoreOutcome::Written
        );
        provider
            .conn
            .execute(
                "UPDATE kin_freshness SET identity = ?1 WHERE identity = ?2",
                params![bia.id().to_base58(), ana.id().to_base58()],
            )
            .unwrap();

        let read = provider.freshness(&bia.id());

        assert!(
            matches!(
                read,
                Err(Error::Identity(kin_identity::Error::InvalidFreshness))
            ),
            "{read:?}"
        );
    }

    /// P31 (bb): um tombstone guardado com a assinatura trocada vira erro em `revocations()`, em vez de ser
    /// repassado como se fosse autêntico.
    #[test]
    fn a_tombstone_with_a_tampered_signature_is_an_error_on_revocations() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let cert = cert_for(&authority, &keys());
        let valid = authority.revoke_device(&cert, NOW + 60).unwrap();
        let provider = Provider::open(None, None).unwrap();
        provider.store_revocation(&valid).unwrap();
        let mut tampered = valid.clone();
        tampered.signature[0] ^= 1;
        provider
            .conn
            .execute(
                "UPDATE kin_revocations SET tombstone = ?1 WHERE identity = ?2",
                params![tampered.to_bytes(), valid.identity().to_base58()],
            )
            .unwrap();

        let read = provider.revocations(None, 8);

        assert!(
            matches!(
                read,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{read:?}"
        );
    }

    /// P31 (bb): um tombstone válido com uma das três colunas de chave trocada no arquivo não é devolvido
    /// por `revocations()`: a linha tem de bater com as três chaves assinadas no blob, não só com a
    /// identidade. Uma fixture limpa por coluna; todas as falhas acumulam no mesmo assert.
    #[test]
    fn a_tombstone_with_swapped_key_columns_is_an_error_on_revocations() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let k = keys();
        let cert = cert_for(&authority, &k);
        let revocation = authority.revoke_device(&cert, NOW + 60).unwrap();
        let fresh = keys();
        let swapped = [
            (
                "signing_key",
                ed25519_bytes(&fresh.signing).unwrap().to_vec(),
            ),
            (
                "network_key",
                ed25519_bytes(&fresh.network).unwrap().to_vec(),
            ),
            ("nostr_key", fresh.nostr.to_bytes().to_vec()),
        ];
        let mut problems: Vec<String> = Vec::new();
        for (column, bytes) in swapped {
            let provider = Provider::open(None, None).unwrap();
            provider.store_revocation(&revocation).unwrap();
            let original: Vec<u8> = provider
                .conn
                .query_row(&format!("SELECT {column} FROM kin_revocations"), [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_ne!(bytes, original, "{column}: premissa chave diferente");
            provider
                .conn
                .execute(
                    &format!("UPDATE kin_revocations SET {column} = ?1"),
                    params![bytes.as_slice()],
                )
                .unwrap();

            let got = provider.revocations(None, 8);

            if !matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ) {
                problems.push(format!("{column}: {got:?}"));
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// P31 (bb): um tombstone forjado (assinatura trocada) plantado direto na tabela com as colunas do
    /// certificado não revoga o device: `is_revoked` confere o blob, não só a existência da linha.
    #[test]
    fn a_forged_tombstone_row_is_an_error_on_is_revoked() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let k = keys();
        let cert = cert_for(&authority, &k);
        let mut forged = authority.revoke_device(&cert, NOW + 60).unwrap();
        forged.signature[0] ^= 1;
        let (signing, network) = (
            ed25519_bytes(&k.signing).unwrap(),
            ed25519_bytes(&k.network).unwrap(),
        );
        let provider = Provider::open(None, None).unwrap();
        provider
            .conn
            .execute(
                "INSERT INTO kin_revocations
                     (identity, signing_key, network_key, nostr_key, tombstone)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    master.id().to_base58(),
                    signing.as_slice(),
                    network.as_slice(),
                    k.nostr.to_bytes(),
                    forged.to_bytes()
                ],
            )
            .unwrap();

        let got = provider.is_revoked(&cert);

        assert!(
            matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{got:?}"
        );
    }

    /// P31 (bb): um tombstone VÁLIDO de outro device (ou de outra identidade) não revoga o certificado só
    /// porque foi copiado para as colunas dele: `is_revoked` exige que o blob verificado revogue ESTE
    /// certificado.
    #[test]
    fn a_valid_tombstone_under_another_devices_row_is_an_error_on_is_revoked() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let (ka, kb) = (keys(), keys());
        let cert_a = cert_for(&authority, &ka);
        let cert_b = cert_for(&authority, &kb);
        let revocation_a = authority.revoke_device(&cert_a, NOW + 60).unwrap();
        assert!(revocation_a.verify().is_ok(), "premissa: tombstone válido");
        let (signing, network) = (
            ed25519_bytes(&kb.signing).unwrap(),
            ed25519_bytes(&kb.network).unwrap(),
        );
        let provider = Provider::open(None, None).unwrap();
        provider
            .conn
            .execute(
                "INSERT INTO kin_revocations
                     (identity, signing_key, network_key, nostr_key, tombstone)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    master.id().to_base58(),
                    signing.as_slice(),
                    network.as_slice(),
                    kb.nostr.to_bytes(),
                    revocation_a.to_bytes()
                ],
            )
            .unwrap();

        let got = provider.is_revoked(&cert_b);

        assert!(
            matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{got:?}"
        );
    }

    /// P31 (bb): um tombstone válido movido para a linha de outra identidade não é listado em nome dela.
    #[test]
    fn a_tombstone_under_another_identitys_row_is_an_error_on_revocations() {
        let (ana, bia) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let authority_bia = authority_of(&bia);
        let cert_bia = cert_for(&authority_bia, &keys());
        let revocation_bia = authority_bia.revoke_device(&cert_bia, NOW + 60).unwrap();
        let provider = Provider::open(None, None).unwrap();
        provider.store_revocation(&revocation_bia).unwrap();
        provider
            .conn
            .execute(
                "UPDATE kin_revocations SET identity = ?1 WHERE identity = ?2",
                params![ana.id().to_base58(), bia.id().to_base58()],
            )
            .unwrap();

        let got = provider.revocations(Some(std::slice::from_ref(&ana.id())), 8);

        assert!(
            matches!(
                got,
                Err(Error::Identity(kin_identity::Error::InvalidRevocation))
            ),
            "{got:?}"
        );
    }

    /// P31 (bb) + P41 (c): a linha guardada que decodifica mas não verifica (assinatura trocada) é tratada
    /// como ilegível na gravação: a prova nova válida a substitui e o resultado é `WrittenOverUnreadable`,
    /// em vez de `KeptBetter` (que a deixaria presa até `/forget-proof`).
    #[test]
    fn a_tampered_stored_proof_is_replaced_by_a_valid_one() {
        let master = StandaloneIdentity::generate();
        let authority = authority_created_at(&master, 1_000);
        let high = proof(&authority, NOW + 10, 3600);
        let mut tampered = high.clone();
        tampered.signature[0] ^= 1;
        let lower = proof(&authority, NOW, 3600);
        let now = NOW + 10;
        assert!(
            Freshness::from_bytes(&tampered.to_bytes()).is_ok(),
            "premissa: o bloco adulterado ainda decodifica"
        );
        assert!(tampered.verify().is_err(), "premissa: verify recusa");
        let provider = Provider::open(None, None).unwrap();
        provider
            .conn
            .execute(
                "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)",
                params![master.id().to_base58(), tampered.to_bytes()],
            )
            .unwrap();

        let stored = provider.store_freshness(&lower, now);

        assert!(
            matches!(stored, Ok(StoreOutcome::WrittenOverUnreadable)),
            "{stored:?}"
        );
        assert_eq!(provider.freshness(&master.id()).unwrap(), Some(lower));
    }

    /// P31 (bb) + A1: a prova guardada **válida** de outra identidade sob a chave de linha é `Unreadable`
    /// na gravação (o dono confere no mesmo `verified_freshness`), e a prova válida da dona da linha a
    /// substitui. **Verde de primeira** (o comportamento já entrou com o conserto); a prova é a mutação que
    /// tira a comparação de dono.
    #[test]
    fn a_valid_proof_of_another_identity_under_a_row_is_replaced_on_store() {
        let provider = Provider::open(None, None).unwrap();
        let (ana, bia) = (
            StandaloneIdentity::generate(),
            StandaloneIdentity::generate(),
        );
        let ana_proof = proof(&authority_of(&ana), NOW + 90, 3600);
        let bia_proof = proof(&authority_of(&bia), NOW, 3600);
        assert!(ana_proof.verify().is_ok(), "premissa: prova de Ana válida");
        provider
            .conn
            .execute(
                "INSERT INTO kin_freshness (identity, proof) VALUES (?1, ?2)",
                params![bia.id().to_base58(), ana_proof.to_bytes()],
            )
            .unwrap();

        let stored = provider.store_freshness(&bia_proof, NOW);

        assert!(
            matches!(stored, Ok(StoreOutcome::WrittenOverUnreadable)),
            "{stored:?}"
        );
        assert_eq!(provider.freshness(&bia.id()).unwrap(), Some(bia_proof));
    }

    /// **Caracterização** (passa antes e depois; limite aceito, P13/ADR 0023 S4): a reverificação na leitura
    /// prova que a linha que ESTÁ lá é autêntica; não prova que ela deveria estar lá. Apagar as linhas do
    /// banco em claro continua devolvendo "não revogado", "sem prova" e "fora do regime v4".
    #[test]
    fn deleting_store_rows_is_not_detected_by_the_read_verification() {
        let master = StandaloneIdentity::generate();
        let authority = authority_of(&master);
        let cert = cert_for(&authority, &keys());
        let provider = Provider::open(None, None).unwrap();
        provider
            .store_revocation(&authority.revoke_device(&cert, NOW + 60).unwrap())
            .unwrap();
        assert_eq!(
            provider
                .store_freshness(&proof(&authority, NOW, 3600), NOW)
                .unwrap(),
            StoreOutcome::Written
        );
        provider.mark_authority_regime(&master.id()).unwrap();

        provider
            .conn
            .execute_batch(
                "DELETE FROM kin_revocations;
                 DELETE FROM kin_freshness;
                 DELETE FROM kin_regime;",
            )
            .unwrap();

        assert!(!provider.is_revoked(&cert).unwrap());
        assert!(provider.freshness(&master.id()).unwrap().is_none());
        assert!(!provider.is_authority_regime(&master.id()).unwrap());
    }

    // ---- regime v4 por identidade (P30 3e-ii-a, ADR 0031) ----

    #[test]
    fn marking_an_identity_is_per_identity_and_idempotent() {
        let provider = Provider::open(None, None).unwrap();
        let (a, b) = (
            StandaloneIdentity::generate().id(),
            StandaloneIdentity::generate().id(),
        );
        assert!(!provider.is_authority_regime(&a).unwrap());

        provider.mark_authority_regime(&a).unwrap();
        provider.mark_authority_regime(&a).unwrap();

        assert!(provider.is_authority_regime(&a).unwrap());
        assert!(!provider.is_authority_regime(&b).unwrap());
        let rows: i64 = provider
            .conn
            .query_row("SELECT COUNT(*) FROM kin_regime", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn a_broken_regime_store_fails_closed() {
        let provider = Provider::open(None, None).unwrap();
        let id = StandaloneIdentity::generate().id();
        provider.conn.execute("DROP TABLE kin_regime", []).unwrap();

        assert!(provider.is_authority_regime(&id).is_err());
        assert!(provider.mark_authority_regime(&id).is_err());
    }

    #[test]
    fn the_regime_survives_reopening_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.sqlite");
        let id = StandaloneIdentity::generate().id();
        Provider::open(Some(&path), None)
            .unwrap()
            .mark_authority_regime(&id)
            .unwrap();

        assert!(
            Provider::open(Some(&path), None)
                .unwrap()
                .is_authority_regime(&id)
                .unwrap()
        );
    }

    /// P31 (t): `meta_if_blob` lê BLOB, devolve `None` para chave ausente ou tipo SQL diferente de BLOB
    /// (`TEXT`/`INTEGER`) e mantém erro real do SQLite como `Error::Storage`.
    #[test]
    fn meta_if_blob_reads_only_blobs_and_propagates_storage_errors() {
        let provider = Provider::open(None, None).unwrap();
        provider.set_meta("k", b"abc").unwrap();
        assert_eq!(provider.meta_if_blob("k").unwrap(), Some(b"abc".to_vec()));
        assert_eq!(provider.meta_if_blob("ausente").unwrap(), None);

        provider
            .conn
            .execute("UPDATE kin_meta SET value = ?1 WHERE key = 'k'", ["texto"])
            .unwrap();
        assert_eq!(provider.meta_if_blob("k").unwrap(), None);
        provider
            .conn
            .execute("UPDATE kin_meta SET value = 123 WHERE key = 'k'", [])
            .unwrap();
        assert_eq!(provider.meta_if_blob("k").unwrap(), None);

        provider.conn.execute("DROP TABLE kin_meta", []).unwrap();
        let err = provider.meta_if_blob("k").unwrap_err();
        assert!(
            matches!(&err, Error::Storage(msg) if msg.contains("no such table")),
            "{err:?}"
        );
    }
}
