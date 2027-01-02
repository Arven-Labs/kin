//! Estado local do chat que precisa sobreviver a reinícios (Fase 3.2): a fila de saída e os ids das
//! mensagens já vistas. Fica em SQLite próprio, separado do banco do `crypto`.
//!
//! A fila guarda o texto em claro até a mensagem ser confirmada (só é cifrada na hora de enviar, para
//! o ciphertext não envelhecer; ver ADR 0002). Por isso o arquivo é 0600, como o do `crypto` (P13).

use std::num::NonZeroUsize;
use std::path::Path;

use kin_identity::{DbKey, IdentityId, PublicKey};
use kin_transport::{Multiaddr, PeerId};
use rusqlite::{Connection, ToSql, params};

use crate::payload::HistoryItem;
use crate::{Error, HistoryEntry, Message, MessageId};

/// Quantos ids de mensagem já vistas se lembra por peer; os mais antigos são esquecidos.
pub(crate) const SEEN_LIMIT: usize = 1024;

/// Versão do esquema (`PRAGMA user_version`). 0 = até a 3.4; 1 = 3.5 etapa 1 (mensagem por
/// `(peer, id)`); 2 = 3.5 etapa 4 (coluna `to_identity` do espelho); 3 = P24 (tabela `kin_trusted`,
/// aditiva: só `CREATE TABLE IF NOT EXISTS`); 4 = P24 (tabela `kin_seen_mirror`, também aditiva);
/// 5 = P24 (tabela `kin_distrusted`, a lista negra do `untrust`, também aditiva); 6 = P10a (tabela
/// `kin_history`, o histórico das conversas, também aditiva); 7 = P10a (tabela `kin_history_cursor`, até
/// onde já recebi do histórico de cada irmão, também aditiva); 8 = P32 a (tabela `kin_peer_addrs`, os
/// endereços que cada contato informou, para rediscar depois de reiniciar, também aditiva); 9 = P18 (tabela
/// `kin_invite_tokens`, os tokens de convite ainda vivos, também aditiva); 10 = P36 (tabela
/// `kin_peer_state`, o `state_id` que cada contato apresentou ao formar a conversa, também aditiva); 11 = P31
/// (coluna `dest_identity` de `kin_outbox`, para quem a mensagem comum foi escrita, também aditiva). Um
/// build antigo recusa o banco v11 (ver `migrate`): não há downgrade.
const SCHEMA_VERSION: i64 = 11;

/// Teto de convites vivos por device (P18, ADR 0039): cada link emitido é uma linha, e o vencido sai
/// sozinho, então o teto só aperta quem emite sem parar.
pub(crate) const MAX_LIVE_INVITES: usize = 16;

/// De qual memória de ids vistos se fala. Cada tipo de payload tem a sua, com teto próprio por peer:
/// um irmão que espelha muito não pode expulsar os ids de mensagens comuns, nem um espelho com o
/// mesmo id de uma mensagem ser descartado como repetição.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SeenKind {
    /// `Payload::Message`.
    Message,
    /// `Payload::Sent` (o espelho 3.5).
    Mirror,
}

impl SeenKind {
    /// Nome fixo da tabela: nunca vem de fora, então entra no SQL sem risco de injeção.
    fn table(self) -> &'static str {
        match self {
            Self::Message => "kin_seen",
            Self::Mirror => "kin_seen_mirror",
        }
    }
}

/// O que uma entrada da outbox é (ver [`Outbox::entry_kind`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    /// Mensagem comum para o device do peer.
    Plain,
    /// Espelho 3.5: "enviei isto a esta identidade", para um device irmão.
    Mirror(IdentityId),
    /// Não há entrada com esse peer e id (já saiu da fila).
    Missing,
}

/// Uma página do histórico de todas as conversas, na ordem de `seq` (ver [`Outbox::history_page`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HistoryPage {
    pub(crate) items: Vec<HistoryItem>,
    /// `seq` da última linha examinada (incluída ou pulada); o cursor de quem pede a seguinte.
    pub(crate) next: u64,
    /// Não há mais linhas depois de `next`.
    pub(crate) done: bool,
}

/// Resultado de gravar uma linha no histórico (P10a): se entrou, e quantas linhas a poda do teto
/// apagou na mesma gravação (P26a).
pub(crate) struct Recorded {
    pub(crate) inserted: bool,
    pub(crate) pruned: usize,
}

/// Teto padrão de linhas do histórico por contato (P26a).
pub(crate) const DEFAULT_HISTORY_LIMIT: usize = 10_000;

pub(crate) struct Outbox {
    conn: Connection,
    /// Teto de linhas do histórico por contato (`None` = sem teto); ver [`Outbox::set_history_limit`].
    history_limit: Option<NonZeroUsize>,
}

impl Outbox {
    /// Só em memória: nada sobrevive ao processo.
    pub(crate) fn memory() -> Result<Self, Error> {
        Self::init(Connection::open_in_memory().map_err(Error::storage)?)
    }

    /// Abre o banco da outbox e do histórico (texto puro): 0600, cifrado se houver `key` (P13). A política
    /// de abertura é a de `kin_crypto::open_db`, a mesma do banco MLS.
    pub(crate) fn open(path: &Path, key: Option<&DbKey>) -> Result<Self, Error> {
        Self::init(kin_crypto::open_db(path, key)?)
    }

    fn init(conn: Connection) -> Result<Self, Error> {
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(Error::storage)?;
        Self::migrate(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kin_outbox (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 peer TEXT NOT NULL,
                 id BLOB NOT NULL,
                 parent BLOB,
                 sent_at_ms INTEGER NOT NULL,
                 text TEXT NOT NULL,
                 to_identity BLOB,
                 dest_identity BLOB,
                 UNIQUE (peer, id));
             CREATE INDEX IF NOT EXISTS kin_outbox_peer ON kin_outbox (peer, seq);
             CREATE TABLE IF NOT EXISTS kin_deposited (
                 peer TEXT NOT NULL,
                 id BLOB NOT NULL,
                 PRIMARY KEY (peer, id));
             CREATE TABLE IF NOT EXISTS kin_deposit_times (
                 peer TEXT NOT NULL,
                 id BLOB NOT NULL,
                 at_secs INTEGER NOT NULL,
                 PRIMARY KEY (peer, id));
             CREATE TABLE IF NOT EXISTS kin_peer_relays (
                 peer TEXT PRIMARY KEY,
                 relays TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_trusted (
                 identity BLOB PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS kin_distrusted (
                 identity BLOB PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS kin_seen (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 peer TEXT NOT NULL,
                 id BLOB NOT NULL,
                 UNIQUE (peer, id));
             CREATE TABLE IF NOT EXISTS kin_seen_mirror (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 peer TEXT NOT NULL,
                 id BLOB NOT NULL,
                 UNIQUE (peer, id));
             CREATE TABLE IF NOT EXISTS kin_history (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 contact BLOB NOT NULL,
                 outgoing INTEGER NOT NULL,
                 id BLOB NOT NULL,
                 parent BLOB,
                 sent_at_ms INTEGER NOT NULL,
                 text TEXT NOT NULL,
                 UNIQUE (contact, id));
             CREATE INDEX IF NOT EXISTS kin_history_contact ON kin_history (contact, seq);
             CREATE TABLE IF NOT EXISTS kin_history_cursor (
                 peer TEXT PRIMARY KEY,
                 cursor INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_peer_addrs (
                 peer TEXT PRIMARY KEY,
                 addrs TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_invite_tokens (
                 token BLOB PRIMARY KEY,
                 expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS kin_peer_state (
                 peer TEXT PRIMARY KEY,
                 state_id BLOB NOT NULL);",
        )
        .map_err(Error::storage)?;
        Ok(Self {
            conn,
            history_limit: NonZeroUsize::new(DEFAULT_HISTORY_LIMIT),
        })
    }

    /// Leva um banco da 3.4 (versão 0) ao esquema da 3.5: a mesma mensagem lógica pode esperar por
    /// vários devices, então `id` deixa de ser único sozinho e passa a ser por `(peer, id)`. SQLite não
    /// troca constraint no lugar: renomeia, recria, copia e apaga, tudo numa transação (se falhar, volta
    /// ao estado anterior). Banco novo, sem tabelas, só recebe a versão.
    fn migrate(conn: &Connection) -> Result<(), Error> {
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(Error::storage)?;
        // Versão futura (o app foi rebaixado): este código não conhece o esquema, então recusa em vez de
        // ler ou gravar errado. Não toca no banco.
        if version > SCHEMA_VERSION {
            return Err(Error::storage(format!(
                "outbox schema v{version} is newer than this build supports (v{SCHEMA_VERSION})"
            )));
        }
        if version == SCHEMA_VERSION {
            return Ok(());
        }
        let has_old: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'kin_outbox'",
                [],
                |row| row.get(0),
            )
            .map_err(Error::storage)?;
        let tx = conn.unchecked_transaction().map_err(Error::storage)?;
        if has_old && version < 1 {
            tx.execute_batch(
                "-- Bancos anteriores à 3.4 podem não ter estas duas; o formato antigo basta para copiar.
                 CREATE TABLE IF NOT EXISTS kin_deposited (id BLOB PRIMARY KEY, peer TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS kin_deposit_times (id BLOB PRIMARY KEY, at_secs INTEGER NOT NULL);
                 DROP INDEX IF EXISTS kin_outbox_peer;
                 ALTER TABLE kin_outbox RENAME TO kin_outbox_v0;
                 ALTER TABLE kin_deposited RENAME TO kin_deposited_v0;
                 ALTER TABLE kin_deposit_times RENAME TO kin_deposit_times_v0;
                 CREATE TABLE kin_outbox (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL,
                     parent BLOB,
                     sent_at_ms INTEGER NOT NULL,
                     text TEXT NOT NULL,
                     UNIQUE (peer, id));
                 CREATE TABLE kin_deposited (
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL,
                     PRIMARY KEY (peer, id));
                 CREATE TABLE kin_deposit_times (
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL,
                     at_secs INTEGER NOT NULL,
                     PRIMARY KEY (peer, id));
                 INSERT INTO kin_outbox (seq, peer, id, parent, sent_at_ms, text)
                     SELECT seq, peer, id, parent, sent_at_ms, text FROM kin_outbox_v0;
                 INSERT INTO kin_deposited (peer, id) SELECT peer, id FROM kin_deposited_v0;
                 -- A hora não tinha peer: vem do depósito correspondente. Hora sem depósito já era órfã.
                 INSERT INTO kin_deposit_times (peer, id, at_secs)
                     SELECT d.peer, t.id, t.at_secs FROM kin_deposit_times_v0 t
                     JOIN kin_deposited_v0 d ON d.id = t.id;
                 DROP TABLE kin_outbox_v0;
                 DROP TABLE kin_deposited_v0;
                 DROP TABLE kin_deposit_times_v0;",
            )
            .map_err(Error::storage)?;
        }
        // Versão 2: coluna nula `to_identity`, a marca do espelho multi-device. Só acrescenta; as linhas
        // antigas ficam nulas (envio comum). Banco sem tabelas já nasce com ela (ver `init`).
        if has_old && version < 2 {
            tx.execute_batch("ALTER TABLE kin_outbox ADD COLUMN to_identity BLOB")
                .map_err(Error::storage)?;
        }
        // Versão 11 (P31, furo da fila): coluna nula `dest_identity`, para quem a mensagem comum foi escrita.
        // Só acrescenta; as linhas antigas ficam nulas (sem conferência). `ADD COLUMN` só se a coluna ainda não
        // existe: quem sobe da v0 passa pelo recriar acima, que não a traz, mas um banco que já a tem (um
        // esquema atual com o `user_version` baixado) não pode repeti-la ("duplicate column name").
        if has_old && version < 11 {
            let has_column: bool = tx
                .query_row(
                    "SELECT COUNT(*) > 0 FROM pragma_table_info('kin_outbox') WHERE name = 'dest_identity'",
                    [],
                    |row| row.get(0),
                )
                .map_err(Error::storage)?;
            if !has_column {
                tx.execute_batch("ALTER TABLE kin_outbox ADD COLUMN dest_identity BLOB")
                    .map_err(Error::storage)?;
            }
        }
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .map_err(Error::storage)?;
        tx.commit().map_err(Error::storage)
    }

    pub(crate) fn enqueue(&self, peer: &PeerId, message: &Message) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_outbox (peer, id, parent, sent_at_ms, text)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    peer.to_string(),
                    &message.id.as_bytes()[..],
                    message.parent.as_ref().map(|p| p.as_bytes().to_vec()),
                    message.sent_at_ms as i64,
                    message.text,
                ],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Como [`Self::enqueue`], mas grava para quem a mensagem foi escrita (a identidade da conversa na hora do
    /// envio).
    pub(crate) fn enqueue_for(
        &self,
        peer: &PeerId,
        message: &Message,
        destination: &IdentityId,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_outbox (peer, id, parent, sent_at_ms, text, dest_identity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    peer.to_string(),
                    &message.id.as_bytes()[..],
                    message.parent.as_ref().map(|p| p.as_bytes().to_vec()),
                    message.sent_at_ms as i64,
                    message.text,
                    destination.public_key().encode_protobuf(),
                ],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// A identidade para a qual a entrada comum `id` de `peer` foi escrita; `None` = entrada sem destino
    /// (anterior ao esquema 11, ou escrita sem conversa de uma só identidade), ou sem a entrada. Um destino
    /// gravado que não decodifica é erro (`Malformed`), nunca `None`: virar "sem destino" desligaria a conferência.
    pub(crate) fn destination(
        &self,
        peer: &PeerId,
        id: &MessageId,
    ) -> Result<Option<IdentityId>, Error> {
        let row: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT dest_identity FROM kin_outbox WHERE peer = ?1 AND id = ?2",
                params![peer.to_string(), &id.as_bytes()[..]],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(Error::storage)?;
        row.flatten()
            .map(|bytes| {
                PublicKey::try_decode_protobuf(&bytes)
                    .map_err(|_| Error::Malformed)
                    .and_then(|key| IdentityId::new(key).map_err(|_| Error::Malformed))
            })
            .transpose()
    }

    /// Como [`Self::enqueue`], mas a entrada é um espelho (3.5): `peer` é um device meu e a mensagem
    /// foi enviada a `to`. Na hora de sair, vai como `Payload::Sent` em vez de mensagem comum.
    pub(crate) fn enqueue_mirror(
        &self,
        peer: &PeerId,
        message: &Message,
        to: &IdentityId,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_outbox (peer, id, parent, sent_at_ms, text, to_identity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    peer.to_string(),
                    &message.id.as_bytes()[..],
                    message.parent.as_ref().map(|p| p.as_bytes().to_vec()),
                    message.sent_at_ms as i64,
                    message.text,
                    to.public_key().encode_protobuf(),
                ],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// O que é a entrada `id` na fila de `peer`: envio comum, espelho (com a identidade de destino) ou
    /// inexistente. Uma identidade gravada que não decodifica é erro (`Malformed`), nunca `Plain`.
    pub(crate) fn entry_kind(&self, peer: &PeerId, id: &MessageId) -> Result<EntryKind, Error> {
        let row: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT to_identity FROM kin_outbox WHERE peer = ?1 AND id = ?2",
                params![peer.to_string(), &id.as_bytes()[..]],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(Error::storage)?;
        Ok(match row {
            None => EntryKind::Missing,
            Some(None) => EntryKind::Plain,
            Some(Some(bytes)) => EntryKind::Mirror(
                PublicKey::try_decode_protobuf(&bytes)
                    .map_err(|_| Error::Malformed)
                    .and_then(|key| IdentityId::new(key).map_err(|_| Error::Malformed))?,
            ),
        })
    }

    /// Só para teste: roda SQL cru, para quebrar ou consertar uma tabela de propósito.
    #[cfg(test)]
    pub(crate) fn run_sql(&self, sql: &str) {
        self.conn.execute_batch(sql).unwrap();
    }

    /// Só para teste: grava um destino que não decodifica na entrada (banco corrompido).
    #[cfg(test)]
    pub(crate) fn corrupt_destination(&self, peer: &PeerId, id: &MessageId) {
        self.conn
            .execute(
                "UPDATE kin_outbox SET to_identity = X'00FF' WHERE peer = ?1 AND id = ?2",
                params![peer.to_string(), &id.as_bytes()[..]],
            )
            .unwrap();
    }

    /// Mensagens esperando por `peer`, da mais antiga para a mais nova.
    pub(crate) fn entries(&self, peer: &PeerId) -> Result<Vec<Message>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, parent, sent_at_ms, text FROM kin_outbox
                 WHERE peer = ?1 ORDER BY seq",
            )
            .map_err(Error::storage)?;
        let rows = stmt
            .query_map([peer.to_string()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(Error::storage)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, parent, sent_at_ms, text) = row.map_err(Error::storage)?;
            out.push(Message {
                id: message_id(&id)?,
                parent: parent.as_deref().map(message_id).transpose()?,
                sent_at_ms: sent_at_ms as u64,
                text,
            });
        }
        Ok(out)
    }

    /// Grava que aceitei `identity` (protobuf da chave pública); repetir é inofensivo.
    pub(crate) fn add_trusted(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_trusted (identity) VALUES (?1)",
                params![identity.public_key().encode_protobuf()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Deixa de confiar em `identity` (apaga de `kin_trusted`); repetir é inofensivo.
    pub(crate) fn remove_trusted(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM kin_trusted WHERE identity = ?1",
                params![identity.public_key().encode_protobuf()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Grava que desconfio de `identity` (lista negra que vence a confiança herdada de um irmão);
    /// repetir é inofensivo.
    pub(crate) fn add_distrusted(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_distrusted (identity) VALUES (?1)",
                params![identity.public_key().encode_protobuf()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Tira `identity` da lista negra (o usuário voltou a confiar de propósito); repetir é inofensivo.
    pub(crate) fn remove_distrusted(&self, identity: &IdentityId) -> Result<(), Error> {
        self.conn
            .execute(
                "DELETE FROM kin_distrusted WHERE identity = ?1",
                params![identity.public_key().encode_protobuf()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// As identidades desconfiadas. Linha que não decodifica é ignorada (como em `trusted_identities`).
    pub(crate) fn distrusted_identities(&self) -> Result<Vec<IdentityId>, Error> {
        let mut statement = self
            .conn
            .prepare("SELECT identity FROM kin_distrusted")
            .map_err(Error::storage)?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(Error::storage)?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(Error::storage)?;
            if let Ok(key) = PublicKey::try_decode_protobuf(&bytes)
                && let Ok(identity) = IdentityId::new(key)
            {
                out.push(identity);
            }
        }
        Ok(out)
    }

    /// As identidades aceitas. Linha que não decodifica é ignorada: vale menos confiar a menos.
    pub(crate) fn trusted_identities(&self) -> Result<Vec<IdentityId>, Error> {
        let mut statement = self
            .conn
            .prepare("SELECT identity FROM kin_trusted")
            .map_err(Error::storage)?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(Error::storage)?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(Error::storage)?;
            if let Ok(key) = PublicKey::try_decode_protobuf(&bytes)
                && let Ok(identity) = IdentityId::new(key)
            {
                out.push(identity);
            }
        }
        Ok(out)
    }

    /// Esquece tudo o que o banco guarda por device de `peer` (P30, 3d-ii-b2): a fila, os depósitos e as
    /// horas deles, os relays, os ids vistos (os dois tipos) e o cursor do histórico. Numa transação:
    /// ou sai tudo ou nada. Devolve os ids das mensagens **comuns** apagadas, na ordem da fila; os
    /// espelhos (3.5) também são apagados, mas não voltam (não há mensagem do usuário a avisar).
    /// Idempotente: peer desconhecido ou repetição devolvem vazio. O histórico (`kin_history`) e a
    /// confiança são por identidade, não por device, e ficam.
    pub(crate) fn forget_peer(&self, peer: &PeerId) -> Result<Vec<MessageId>, Error> {
        let peer = peer.to_string();
        let tx = self.conn.unchecked_transaction().map_err(Error::storage)?;
        // Os ids comuns primeiro, na ordem da fila: depois do DELETE já não há o que ler.
        let ids = {
            let mut stmt = tx
                .prepare("SELECT id FROM kin_outbox WHERE peer = ?1 AND to_identity IS NULL ORDER BY seq")
                .map_err(Error::storage)?;
            let rows = stmt
                .query_map([&peer], |row| row.get::<_, Vec<u8>>(0))
                .map_err(Error::storage)?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(message_id(&row.map_err(Error::storage)?)?);
            }
            ids
        };
        // Nomes fixos, nunca vindos de fora: entram no SQL sem risco de injeção.
        for table in [
            "kin_outbox",
            "kin_deposited",
            "kin_deposit_times",
            "kin_peer_relays",
            "kin_seen",
            "kin_seen_mirror",
            "kin_history_cursor",
            "kin_peer_addrs",
            "kin_peer_state",
        ] {
            tx.execute(&format!("DELETE FROM {table} WHERE peer = ?1"), [&peer])
                .map_err(Error::storage)?;
        }
        tx.commit().map_err(Error::storage)?;
        Ok(ids)
    }

    /// Grava os relays de entrada anunciados por `peer` (já validados); a última lista substitui a
    /// anterior. Um relay por linha: URL validada não tem quebra de linha.
    pub(crate) fn set_peer_relays(&self, peer: &PeerId, relays: &[String]) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_peer_relays (peer, relays) VALUES (?1, ?2)",
                params![peer.to_string(), relays.join("\n")],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Grava os endereços de escuta que `peer` informou (P32 a), já filtrados por quem chama; a última lista
    /// substitui a anterior. Um endereço por linha. Os endereços de contato passam pelo `dial_addrs` (só IP
    /// global e `Tcp`/`Udp`/`QuicV1`/`P2p`/`P2pCircuit`), que não deixa passar quebra de linha; o de irmão
    /// é mais aberto e, no pior caso, um endereço extra vira linha ilegível, ignorada na leitura.
    pub(crate) fn set_peer_addrs(&self, peer: &PeerId, addrs: &[Multiaddr]) -> Result<(), Error> {
        let text = addrs
            .iter()
            .map(Multiaddr::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_peer_addrs (peer, addrs) VALUES (?1, ?2)",
                params![peer.to_string(), text],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Grava o `state_id` que `peer` apresentou quando a conversa com ele foi formada (P36, ADR 0043); a
    /// última gravação substitui a anterior. É a referência contra a qual um `Hello` futuro é comparado.
    pub(crate) fn set_peer_state(&self, peer: &PeerId, state_id: [u8; 16]) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_peer_state (peer, state_id) VALUES (?1, ?2)",
                params![peer.to_string(), state_id.as_slice()],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// O `state_id` gravado de `peer`; `None` se não há linha (conversa de antes do P36) ou se o valor gravado
    /// não tem 16 bytes (banco adulterado: tratado como "sem referência", nunca como erro).
    pub(crate) fn peer_state(&self, peer: &PeerId) -> Result<Option<[u8; 16]>, Error> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT state_id FROM kin_peer_state WHERE peer = ?1",
                [peer.to_string()],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(Error::storage)?;
        Ok(bytes.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok()))
    }

    /// Grava um token de convite que vence em `expires_at` (segundos Unix). Varre os vencidos antes de
    /// contar; com [`MAX_LIVE_INVITES`] vivos, recusa com `Error::TooManyInvites` (P18, ADR 0039).
    pub(crate) fn add_invite_token(
        &self,
        token: &[u8; 16],
        expires_at: u64,
        now: u64,
    ) -> Result<(), Error> {
        let tx = self.conn.unchecked_transaction().map_err(Error::storage)?;
        tx.execute(
            "DELETE FROM kin_invite_tokens WHERE expires_at <= ?1",
            [now as i64],
        )
        .map_err(Error::storage)?;
        let live: i64 = tx
            .query_row("SELECT COUNT(*) FROM kin_invite_tokens", [], |row| {
                row.get(0)
            })
            .map_err(Error::storage)?;
        if usize::try_from(live).map_or(true, |live| live >= MAX_LIVE_INVITES) {
            return Err(Error::TooManyInvites);
        }
        tx.execute(
            "INSERT INTO kin_invite_tokens (token, expires_at) VALUES (?1, ?2)",
            params![&token[..], expires_at as i64],
        )
        .map_err(Error::storage)?;
        tx.commit().map_err(Error::storage)
    }

    /// Os tokens de convite ainda vivos (do mais antigo ao mais novo) com a validade de cada um. Varre os
    /// vencidos. Linha com token de tamanho errado (banco adulterado) é ignorada.
    pub(crate) fn live_invite_tokens(&self, now: u64) -> Result<Vec<([u8; 16], u64)>, Error> {
        self.conn
            .execute(
                "DELETE FROM kin_invite_tokens WHERE expires_at <= ?1",
                [now as i64],
            )
            .map_err(Error::storage)?;
        let mut statement = self
            .conn
            .prepare("SELECT token, expires_at FROM kin_invite_tokens ORDER BY rowid")
            .map_err(Error::storage)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(Error::storage)?;
        let mut tokens = Vec::new();
        for row in rows {
            let (bytes, expires_at) = row.map_err(Error::storage)?;
            if let Ok(token) = <[u8; 16]>::try_from(bytes.as_slice()) {
                tokens.push((token, expires_at as u64));
            }
        }
        Ok(tokens)
    }

    /// `token` é de um convite meu que ainda não venceu nem foi usado ou revogado?
    pub(crate) fn invite_token_is_live(&self, token: &[u8; 16], now: u64) -> Result<bool, Error> {
        let live: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM kin_invite_tokens WHERE token = ?1 AND expires_at > ?2",
                params![&token[..], now as i64],
                |row| row.get(0),
            )
            .map_err(Error::storage)?;
        Ok(live > 0)
    }

    /// Gasta (uso único) ou revoga o token: apaga a linha viva e diz se havia uma. A checagem e a
    /// remoção são um comando só, então dois usos do mesmo token não passam os dois.
    pub(crate) fn take_invite_token(&self, token: &[u8; 16], now: u64) -> Result<bool, Error> {
        let removed = self
            .conn
            .execute(
                "DELETE FROM kin_invite_tokens WHERE token = ?1 AND expires_at > ?2",
                params![&token[..], now as i64],
            )
            .map_err(Error::storage)?;
        Ok(removed > 0)
    }

    /// Endereços gravados de `peer`; vazio se não há linha. Linha que não lê como `Multiaddr` (banco
    /// adulterado ou de outra versão) é ignorada: o que sai daqui ainda passa pelo filtro de quem chama.
    pub(crate) fn peer_addrs(&self, peer: &PeerId) -> Result<Vec<Multiaddr>, Error> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT addrs FROM kin_peer_addrs WHERE peer = ?1",
                [peer.to_string()],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(Error::storage)?;
        Ok(text
            .iter()
            .flat_map(|t| t.lines())
            .filter_map(|line| line.parse().ok())
            .collect())
    }

    pub(crate) fn peer_relays(&self, peer: &PeerId) -> Result<Option<Vec<String>>, Error> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT relays FROM kin_peer_relays WHERE peer = ?1",
                [peer.to_string()],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(Error::storage)?;
        Ok(text.map(|t| t.lines().map(str::to_string).collect()))
    }

    /// Tira a mensagem da fila de `peer` (e a marca de depositada, se houver). A cópia da mesma
    /// mensagem que espera por outro device fica.
    pub(crate) fn remove(&self, peer: &PeerId, id: &MessageId) -> Result<(), Error> {
        for table in ["kin_outbox", "kin_deposited", "kin_deposit_times"] {
            self.conn
                .execute(
                    &format!("DELETE FROM {table} WHERE peer = ?1 AND id = ?2"),
                    params![peer.to_string(), &id.as_bytes()[..]],
                )
                .map_err(Error::storage)?;
        }
        Ok(())
    }

    /// Registra que a caixa postal aceitou a mensagem `id` para `peer`, às `now` (segundos Unix). Marcar
    /// de novo (re-depósito) só atualiza a hora.
    pub(crate) fn mark_deposited(
        &self,
        peer: &PeerId,
        id: &MessageId,
        now: u64,
    ) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO kin_deposited (peer, id) VALUES (?1, ?2)",
                params![peer.to_string(), &id.as_bytes()[..]],
            )
            .map_err(Error::storage)?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kin_deposit_times (peer, id, at_secs) VALUES (?1, ?2, ?3)",
                params![peer.to_string(), &id.as_bytes()[..], now as i64],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    /// Devolve à fila de depósito as mensagens de `peer` depositadas às `cutoff` ou antes: o relay pode
    /// já tê-las expirado. Depósitos sem hora registrada (de antes da 3.4, sem expiração no relay)
    /// nunca expiram. Devolve quantas voltaram.
    pub(crate) fn expire_deposits(&self, peer: &PeerId, cutoff: u64) -> Result<usize, Error> {
        let expired = self
            .conn
            .execute(
                "DELETE FROM kin_deposited WHERE peer = ?1
                 AND id IN (SELECT id FROM kin_deposit_times WHERE peer = ?1 AND at_secs <= ?2)",
                params![peer.to_string(), cutoff as i64],
            )
            .map_err(Error::storage)?;
        // Horas sem depósito correspondente (acabaram de expirar) não servem mais.
        self.conn
            .execute(
                "DELETE FROM kin_deposit_times WHERE peer = ?1 AND at_secs <= ?2
                 AND id NOT IN (SELECT id FROM kin_deposited WHERE peer = ?1)",
                params![peer.to_string(), cutoff as i64],
            )
            .map_err(Error::storage)?;
        Ok(expired)
    }

    /// Quantas mensagens de `peer` estão depositadas e ainda na fila (sem ack direto).
    pub(crate) fn deposited_count(&self, peer: &PeerId) -> Result<usize, Error> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM kin_deposited WHERE peer = ?1",
                [peer.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n as usize)
            .map_err(Error::storage)
    }

    /// Mensagens de `peer` na fila que ainda não foram depositadas, da mais antiga para a mais nova.
    pub(crate) fn undeposited(&self, peer: &PeerId) -> Result<Vec<Message>, Error> {
        let deposited: std::collections::HashSet<Vec<u8>> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM kin_deposited WHERE peer = ?1")
                .map_err(Error::storage)?;
            stmt.query_map([peer.to_string()], |row| row.get::<_, Vec<u8>>(0))
                .map_err(Error::storage)?
                .collect::<Result<_, _>>()
                .map_err(Error::storage)?
        };
        Ok(self
            .entries(peer)?
            .into_iter()
            .filter(|m| !deposited.contains(&m.id.as_bytes()[..]))
            .collect())
    }

    /// Registra que `peer` mandou `id` (do tipo `kind`); `false` se já tinha sido visto. Mantém só os
    /// [`SEEN_LIMIT`] ids mais recentes de cada peer, em cada tipo.
    pub(crate) fn mark_seen(
        &self,
        peer: &PeerId,
        id: &MessageId,
        kind: SeenKind,
    ) -> Result<bool, Error> {
        let (peer, table) = (peer.to_string(), kind.table());
        let inserted = self
            .conn
            .execute(
                &format!("INSERT OR IGNORE INTO {table} (peer, id) VALUES (?1, ?2)"),
                params![peer, &id.as_bytes()[..]],
            )
            .map_err(Error::storage)?;
        if inserted == 0 {
            return Ok(false);
        }
        // Apaga do (SEEN_LIMIT+1)º mais novo para trás; se não houver tantos, a subconsulta é NULL.
        self.conn
            .execute(
                &format!(
                    "DELETE FROM {table} WHERE peer = ?1 AND seq <= (
                         SELECT seq FROM {table} WHERE peer = ?1
                         ORDER BY seq DESC LIMIT 1 OFFSET ?2)"
                ),
                params![peer, SEEN_LIMIT as i64],
            )
            .map_err(Error::storage)?;
        Ok(true)
    }

    /// Teto de linhas do histórico por contato (P26a); `None` = sem teto. O excesso (as linhas mais
    /// antigas, por `seq`) sai na próxima gravação daquela conversa; baixar o teto não apaga na hora.
    pub(crate) fn set_history_limit(&mut self, limit: Option<NonZeroUsize>) {
        self.history_limit = limit;
    }

    /// Teto de linhas do histórico por contato em vigor (P26a): o padrão (`DEFAULT_HISTORY_LIMIT`)
    /// até alguém chamar [`Outbox::set_history_limit`]; `None` = sem teto.
    pub(crate) fn history_limit(&self) -> Option<NonZeroUsize> {
        self.history_limit
    }

    /// Grava `message` no histórico da conversa com `contact` (P10a); `outgoing` = enviei, em vez de
    /// recebi. `inserted` é `false` se esse `(contact, id)` já estava: a primeira gravação vence, então
    /// o mesmo `MessageId` chegando por dois caminhos (direto e espelho) vale uma linha. `pruned` diz
    /// quantas linhas o teto apagou nesta gravação.
    pub(crate) fn record_history(
        &self,
        contact: &IdentityId,
        outgoing: bool,
        message: &Message,
    ) -> Result<Recorded, Error> {
        let inserted = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO kin_history (contact, outgoing, id, parent, sent_at_ms, text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    contact.public_key().encode_protobuf(),
                    outgoing,
                    &message.id.as_bytes()[..],
                    message.parent.as_ref().map(|p| p.as_bytes().to_vec()),
                    message.sent_at_ms as i64,
                    message.text,
                ],
            )
            .map_err(Error::storage)?;
        let pruned = if inserted > 0 {
            self.prune_history(contact)?
        } else {
            0
        };
        Ok(Recorded {
            inserted: inserted > 0,
            pruned,
        })
    }

    /// Apaga o que passa do teto na conversa com `contact`: as linhas mais antigas por `seq`, e diz
    /// quantas. Com menos de `limite + 1` linhas a subconsulta dá `NULL` e nada sai. O `seq` é
    /// `AUTOINCREMENT`, então não é reaproveitado e os cursores dos irmãos continuam valendo.
    fn prune_history(&self, contact: &IdentityId) -> Result<usize, Error> {
        let Some(limit) = self.history_limit else {
            return Ok(0);
        };
        let contact = contact.public_key().encode_protobuf();
        self.conn
            .execute(
                "DELETE FROM kin_history WHERE contact = ?1 AND seq <= (
                     SELECT seq FROM kin_history WHERE contact = ?1
                     ORDER BY seq DESC LIMIT 1 OFFSET ?2)",
                params![contact, i64::try_from(limit.get()).unwrap_or(i64::MAX)],
            )
            .map_err(Error::storage)
    }

    /// As últimas `limit` linhas gravadas do histórico com `contact`, na ordem de gravação.
    pub(crate) fn history_tail(
        &self,
        contact: &IdentityId,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, Error> {
        self.history_lines(
            "SELECT seq, outgoing, id, parent, sent_at_ms, text FROM (
                 SELECT seq, outgoing, id, parent, sent_at_ms, text FROM kin_history
                 WHERE contact = ?1 ORDER BY seq DESC LIMIT ?2)
             ORDER BY seq",
            params![
                contact.public_key().encode_protobuf(),
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
        )
        .or_else(|_| Ok(Vec::new()))
    }

    /// Até `limit` linhas do histórico com `contact`, do mais antigo ao mais novo, depois do cursor
    /// `after` (o `seq` da última linha já lida; `None` = do começo).
    pub(crate) fn history(
        &self,
        contact: &IdentityId,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<HistoryEntry>, Error> {
        self.history_lines(
            "SELECT seq, outgoing, id, parent, sent_at_ms, text FROM kin_history
             WHERE contact = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            params![
                contact.public_key().encode_protobuf(),
                after.map_or(0, |seq| seq as i64),
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
        )
    }

    /// Lê as linhas de uma consulta a `kin_history` com as colunas
    /// `seq, outgoing, id, parent, sent_at_ms, text`.
    fn history_lines(&self, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<HistoryEntry>, Error> {
        let mut stmt = self.conn.prepare(sql).map_err(Error::storage)?;
        let rows = stmt
            .query_map(params, |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(Error::storage)?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, outgoing, id, parent, sent_at_ms, text) = row.map_err(Error::storage)?;
            out.push(HistoryEntry {
                seq: seq as u64,
                outgoing,
                message: Message {
                    id: message_id(&id)?,
                    parent: parent.as_deref().map(message_id).transpose()?,
                    sent_at_ms: sent_at_ms as u64,
                    text,
                },
            });
        }
        Ok(out)
    }

    /// O maior `seq` do histórico (0 se vazio).
    pub(crate) fn max_history_seq(&self) -> Result<u64, Error> {
        self.conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM kin_history", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|seq| seq as u64)
            .map_err(Error::storage)
    }

    /// Uma página do histórico de TODAS as conversas, na ordem de `seq`, depois de `after` (para
    /// sincronizar com um irmão). `after` maior que o maior `seq` vale 0 (o banco de quem pede é de
    /// outra geração). Para em `max_items` linhas ou quando o próximo item estoura `budget` bytes (o
    /// tamanho que ele ocupa na página); um item que sozinho não cabe é pulado, e uma linha ilegível
    /// também, para um defeito local não travar a sincronização. `next` é o `seq` da última linha
    /// examinada (incluída ou pulada).
    pub(crate) fn history_page(
        &self,
        after: u64,
        budget: usize,
        max_items: usize,
    ) -> Result<HistoryPage, Error> {
        let after = if after > self.max_history_seq()? {
            0
        } else {
            after
        };
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, contact, outgoing, id, parent, sent_at_ms, text FROM kin_history
                 WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            )
            .map_err(Error::storage)?;
        let rows = stmt
            .query_map(
                params![
                    after as i64,
                    i64::try_from(max_items.saturating_add(1)).unwrap_or(i64::MAX)
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                },
            )
            .map_err(Error::storage)?;
        let (mut items, mut next, mut used, mut more) = (Vec::new(), after, 0usize, false);
        for (n, row) in rows.enumerate() {
            if n == max_items {
                more = true;
                break;
            }
            let (seq, contact, outgoing, id, parent, sent_at_ms, text) =
                row.map_err(Error::storage)?;
            let seq = seq as u64;
            let item = (|| {
                Some(HistoryItem {
                    contact: IdentityId::new(PublicKey::try_decode_protobuf(&contact).ok()?)
                        .ok()?,
                    outgoing,
                    message: Message {
                        id: message_id(&id).ok()?,
                        parent: match parent {
                            Some(parent) => Some(message_id(&parent).ok()?),
                            None => None,
                        },
                        sent_at_ms: sent_at_ms as u64,
                        text,
                    },
                })
            })();
            // Tamanho na página: len16 + contato + saiu + len16 + mensagem (ver `payload`).
            let size = item
                .as_ref()
                .map(|item| 2 + contact.len() + 1 + 2 + item.message.encode().len());
            match (item, size) {
                (Some(item), Some(size)) if size <= budget => {
                    if used + size > budget {
                        more = true;
                        break;
                    }
                    used += size;
                    items.push(item);
                }
                // Ilegível ou grande demais para qualquer página: pula, mas o cursor passa por ela.
                _ => {}
            }
            next = seq;
        }
        Ok(HistoryPage {
            items,
            next,
            done: !more,
        })
    }

    /// Até onde já recebi do histórico de `peer` (o `next` da última página); 0 se nunca.
    pub(crate) fn history_cursor(&self, peer: &PeerId) -> Result<u64, Error> {
        match self.conn.query_row(
            "SELECT cursor FROM kin_history_cursor WHERE peer = ?1",
            [peer.to_string()],
            |row| row.get::<_, i64>(0),
        ) {
            Ok(cursor) => Ok(cursor as u64),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
            Err(e) => Err(Error::storage(e)),
        }
    }

    /// Grava o cursor de `peer`; a última gravação vale.
    pub(crate) fn set_history_cursor(&self, peer: &PeerId, cursor: u64) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO kin_history_cursor (peer, cursor) VALUES (?1, ?2)
                 ON CONFLICT (peer) DO UPDATE SET cursor = excluded.cursor",
                params![peer.to_string(), cursor as i64],
            )
            .map_err(Error::storage)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn seen_count(&self, peer: &PeerId, kind: SeenKind) -> Result<usize, Error> {
        self.conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {} WHERE peer = ?1", kind.table()),
                [peer.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n as usize)
            .map_err(Error::storage)
    }
}

fn message_id(bytes: &[u8]) -> Result<MessageId, Error> {
    Ok(MessageId::from_bytes(
        bytes.try_into().map_err(|_| Error::Malformed)?,
    ))
}

#[cfg(test)]
mod tests {
    use kin_identity::{DeviceKey, IdentityId, IdentityProvider, StandaloneIdentity};

    use super::*;

    fn peer() -> PeerId {
        DeviceKey::generate().peer_id()
    }

    /// Enfileira `text` para `peer` e o marca como depositado em `at`.
    fn deposited(outbox: &Outbox, peer: &PeerId, text: &str, at: u64) -> MessageId {
        let message = Message::new(text.into(), None);
        outbox.enqueue(peer, &message).unwrap();
        outbox.mark_deposited(peer, &message.id, at).unwrap();
        message.id
    }

    fn waiting(outbox: &Outbox, peer: &PeerId) -> Vec<String> {
        outbox
            .undeposited(peer)
            .unwrap()
            .into_iter()
            .map(|m| m.text)
            .collect()
    }

    fn time_rows(outbox: &Outbox) -> i64 {
        outbox
            .conn
            .query_row("SELECT COUNT(*) FROM kin_deposit_times", [], |r| r.get(0))
            .unwrap()
    }

    // 1
    #[test]
    fn expiring_returns_only_the_deposits_at_or_before_the_cutoff_to_the_queue() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        deposited(&outbox, &peer, "velha", 100);
        deposited(&outbox, &peer, "no limite", 150);
        deposited(&outbox, &peer, "nova", 200);

        assert_eq!(outbox.expire_deposits(&peer, 150).unwrap(), 2);

        assert_eq!(waiting(&outbox, &peer), ["velha", "no limite"]);
        assert_eq!(outbox.deposited_count(&peer).unwrap(), 1);
    }

    // 2
    #[test]
    fn a_deposit_without_a_time_row_never_expires() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let message = Message::new("de antes da 3.4".into(), None);
        outbox.enqueue(&peer, &message).unwrap();
        outbox
            .conn
            .execute(
                "INSERT INTO kin_deposited (id, peer) VALUES (?1, ?2)",
                params![&message.id.as_bytes()[..], peer.to_string()],
            )
            .unwrap();

        assert_eq!(outbox.expire_deposits(&peer, u64::MAX / 2).unwrap(), 0);

        assert!(waiting(&outbox, &peer).is_empty());
    }

    // 3
    #[test]
    fn marking_again_moves_the_time_forward() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let id = deposited(&outbox, &peer, "x", 100);

        outbox.mark_deposited(&peer, &id, 300).unwrap();

        assert_eq!(outbox.expire_deposits(&peer, 200).unwrap(), 0);
        assert_eq!(outbox.expire_deposits(&peer, 300).unwrap(), 1);
    }

    // 4
    #[test]
    fn removing_a_message_clears_its_deposit_time() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let id = deposited(&outbox, &peer, "x", 100);
        assert_eq!(time_rows(&outbox), 1);

        outbox.remove(&peer, &id).unwrap();

        assert_eq!(time_rows(&outbox), 0);
        assert_eq!(outbox.expire_deposits(&peer, 1000).unwrap(), 0);
    }

    // 5
    #[test]
    fn expiring_one_peer_does_not_touch_another() {
        let (outbox, ana, bia) = (Outbox::memory().unwrap(), peer(), peer());
        deposited(&outbox, &ana, "da ana", 100);
        deposited(&outbox, &bia, "da bia", 100);

        assert_eq!(outbox.expire_deposits(&ana, 500).unwrap(), 1);

        assert_eq!(waiting(&outbox, &ana), ["da ana"]);
        assert!(waiting(&outbox, &bia).is_empty());
    }

    /// Mesma mensagem lógica (mesmo `MessageId`) enfileirada para dois devices.
    fn same_message_for(outbox: &Outbox, peers: [&PeerId; 2]) -> Message {
        let message = Message::new("para todos".into(), None);
        for peer in peers {
            outbox.enqueue(peer, &message).unwrap();
        }
        message
    }

    // 7
    #[test]
    fn the_same_message_id_can_wait_for_two_devices() {
        let (outbox, b1, b2) = (Outbox::memory().unwrap(), peer(), peer());

        let message = same_message_for(&outbox, [&b1, &b2]);

        assert_eq!(outbox.entries(&b1).unwrap(), std::slice::from_ref(&message));
        assert_eq!(outbox.entries(&b2).unwrap(), [message]);
    }

    // 8
    #[test]
    fn an_ack_from_one_device_leaves_the_copy_for_the_other() {
        let (outbox, b1, b2) = (Outbox::memory().unwrap(), peer(), peer());
        let message = same_message_for(&outbox, [&b1, &b2]);
        outbox.mark_deposited(&b1, &message.id, 100).unwrap();
        outbox.mark_deposited(&b2, &message.id, 100).unwrap();

        outbox.remove(&b1, &message.id).unwrap();

        assert!(outbox.entries(&b1).unwrap().is_empty());
        assert_eq!(outbox.deposited_count(&b1).unwrap(), 0);
        assert_eq!(outbox.entries(&b2).unwrap(), [message]);
        assert_eq!(outbox.deposited_count(&b2).unwrap(), 1);
        assert_eq!(time_rows(&outbox), 1, "a hora do b2 continua");
    }

    // 9
    #[test]
    fn a_deposit_for_one_device_does_not_count_for_the_other() {
        let (outbox, b1, b2) = (Outbox::memory().unwrap(), peer(), peer());
        let message = same_message_for(&outbox, [&b1, &b2]);

        outbox.mark_deposited(&b1, &message.id, 100).unwrap();

        assert!(waiting(&outbox, &b1).is_empty());
        assert_eq!(waiting(&outbox, &b2), ["para todos"]);
        assert_eq!(outbox.expire_deposits(&b2, 1000).unwrap(), 0);
        assert_eq!(outbox.expire_deposits(&b1, 1000).unwrap(), 1);
    }

    // 10
    #[test]
    fn a_database_from_before_3_5_keeps_its_data_and_accepts_the_same_id_for_another_peer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (old, other) = (peer(), peer());
        let message = Message::new("antiga".into(), None);
        {
            // Esquema da 3.4: `id` único na tabela inteira e PK só por `id`.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE kin_outbox (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL UNIQUE,
                     parent BLOB,
                     sent_at_ms INTEGER NOT NULL,
                     text TEXT NOT NULL);
                 CREATE TABLE kin_deposited (id BLOB PRIMARY KEY, peer TEXT NOT NULL);
                 CREATE TABLE kin_deposit_times (id BLOB PRIMARY KEY, at_secs INTEGER NOT NULL);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO kin_outbox (peer, id, parent, sent_at_ms, text) VALUES (?1, ?2, NULL, ?3, ?4)",
                params![
                    old.to_string(),
                    &message.id.as_bytes()[..],
                    message.sent_at_ms as i64,
                    message.text
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO kin_deposited (id, peer) VALUES (?1, ?2)",
                params![&message.id.as_bytes()[..], old.to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO kin_deposit_times (id, at_secs) VALUES (?1, 100)",
                params![&message.id.as_bytes()[..]],
            )
            .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        // P31: a v0 passa pelo recriar (que não traz `dest_identity`) e só ganha a coluna pelo `ALTER` da v11.
        let (third, fresh, who) = (peer(), Message::new("nova".into(), None), identity());
        outbox.enqueue_for(&third, &fresh, &who).unwrap();
        assert_eq!(outbox.destination(&third, &fresh.id).unwrap(), Some(who));
        assert_eq!(outbox.destination(&old, &message.id).unwrap(), None);

        assert_eq!(
            outbox.entries(&old).unwrap(),
            std::slice::from_ref(&message)
        );
        assert_eq!(outbox.deposited_count(&old).unwrap(), 1);
        assert_eq!(
            outbox.expire_deposits(&old, 100).unwrap(),
            1,
            "a hora migrou junto"
        );
        outbox.enqueue(&other, &message).unwrap();
        assert_eq!(outbox.entries(&other).unwrap(), [message]);
    }

    // 11
    #[test]
    fn opening_twice_does_not_migrate_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let peer = peer();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            deposited(&outbox, &peer, "x", 100);
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(outbox.entries(&peer).unwrap().len(), 1);
        assert_eq!(outbox.deposited_count(&peer).unwrap(), 1);
    }

    /// P24: banco de uma versão futura (downgrade do app) não abre em silêncio: este código não conhece
    /// o esquema e poderia ler ou gravar errado. O banco fica intocado.
    #[test]
    fn a_database_from_a_newer_schema_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        drop(Outbox::open(&path, None).unwrap());
        let future = SCHEMA_VERSION + 1;
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA user_version = {future};"))
            .unwrap();

        let result = Outbox::open(&path, None);

        assert!(matches!(result, Err(Error::Storage(_))), "recusa");
        let version: i64 = Connection::open(&path)
            .unwrap()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, future, "a versão não foi rebaixada");
    }

    fn identity() -> IdentityId {
        StandaloneIdentity::generate().id()
    }

    /// P31 (furo da fila): a entrada comum lembra para QUEM foi escrita (a identidade da conversa na hora do
    /// envio); a escrita sem destino, não. Por peer e por id, e o espelho segue sem `dest_identity`.
    #[test]
    fn a_queued_message_remembers_the_identity_it_was_written_for() {
        let (outbox, one, other) = (Outbox::memory().unwrap(), peer(), peer());
        let (kept, legacy, mirror) = (
            Message::new("para x".into(), None),
            Message::new("sem destino".into(), None),
            Message::new("espelho".into(), None),
        );
        let (x, sibling_to) = (identity(), identity());

        outbox.enqueue_for(&one, &kept, &x).unwrap();
        outbox.enqueue(&one, &legacy).unwrap();
        outbox.enqueue_mirror(&other, &mirror, &sibling_to).unwrap();

        assert_eq!(outbox.destination(&one, &kept.id).unwrap(), Some(x));
        assert_eq!(outbox.destination(&one, &legacy.id).unwrap(), None);
        assert_eq!(outbox.destination(&other, &mirror.id).unwrap(), None);
        assert_eq!(outbox.destination(&other, &kept.id).unwrap(), None);
        assert_eq!(outbox.entry_kind(&one, &kept.id).unwrap(), EntryKind::Plain);
    }

    /// P31: um banco v10 (sem a coluna) abre, ganha `dest_identity` nula e mantém a fila; a escrita com destino
    /// funciona depois. Verde de primeira (a migração entra junto com o esqueleto).
    #[test]
    fn a_version_10_database_gains_the_destination_column_and_keeps_its_queue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (peer, old) = (peer(), Message::new("antes".into(), None));
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.enqueue(&peer, &old).unwrap();
            outbox
                .conn
                .execute_batch(
                    "ALTER TABLE kin_outbox DROP COLUMN dest_identity; PRAGMA user_version = 10;",
                )
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        let new = Message::new("depois".into(), None);
        let who = identity();
        outbox.enqueue_for(&peer, &new, &who).unwrap();

        assert_eq!(
            outbox.entries(&peer).unwrap(),
            vec![old.clone(), new.clone()]
        );
        assert_eq!(outbox.destination(&peer, &old.id).unwrap(), None);
        assert_eq!(outbox.destination(&peer, &new.id).unwrap(), Some(who));
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 11);
    }

    // 12
    #[test]
    fn a_mirror_entry_remembers_who_the_message_was_sent_to_and_a_plain_one_does_not() {
        let (outbox, sibling, other) = (Outbox::memory().unwrap(), peer(), peer());
        let (message, bia) = (Message::new("oi".into(), None), identity());

        outbox.enqueue_mirror(&sibling, &message, &bia).unwrap();
        outbox.enqueue(&other, &message).unwrap();

        assert_eq!(
            outbox.entries(&sibling).unwrap(),
            std::slice::from_ref(&message)
        );
        assert_eq!(
            outbox.entry_kind(&sibling, &message.id).unwrap(),
            EntryKind::Mirror(bia)
        );
        assert_eq!(
            outbox.entry_kind(&other, &message.id).unwrap(),
            EntryKind::Plain
        );
    }

    // 16
    #[test]
    fn an_entry_that_does_not_exist_is_missing_not_plain() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let message = Message::new("oi".into(), None);

        assert_eq!(
            outbox.entry_kind(&peer, &message.id).unwrap(),
            EntryKind::Missing
        );
        outbox.enqueue(&peer, &message).unwrap();
        assert_eq!(
            outbox.entry_kind(&peer, &message.id).unwrap(),
            EntryKind::Plain
        );
        outbox.remove(&peer, &message.id).unwrap();
        assert_eq!(
            outbox.entry_kind(&peer, &message.id).unwrap(),
            EntryKind::Missing
        );
    }

    // 17
    #[test]
    fn a_stored_destination_that_does_not_decode_is_an_error_not_plain() {
        let (outbox, sibling) = (Outbox::memory().unwrap(), peer());
        let message = Message::new("oi".into(), None);
        outbox
            .enqueue_mirror(&sibling, &message, &identity())
            .unwrap();

        outbox.corrupt_destination(&sibling, &message.id);

        assert!(matches!(
            outbox.entry_kind(&sibling, &message.id),
            Err(Error::Malformed)
        ));
    }

    // 13
    #[test]
    fn a_mirror_entry_survives_reopening_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (sibling, message, bia) = (peer(), Message::new("oi".into(), None), identity());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.enqueue_mirror(&sibling, &message, &bia).unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(
            outbox.entry_kind(&sibling, &message.id).unwrap(),
            EntryKind::Mirror(bia)
        );
    }

    // 14
    #[test]
    fn a_3_5_step_1_database_keeps_its_entries_and_gains_the_mirror_column() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (old, message) = (peer(), Message::new("antiga".into(), None));
        {
            // Esquema da etapa 1 da 3.5 (versão 1): por (peer, id), ainda sem `to_identity`.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE kin_outbox (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL,
                     parent BLOB,
                     sent_at_ms INTEGER NOT NULL,
                     text TEXT NOT NULL,
                     UNIQUE (peer, id));
                 PRAGMA user_version = 1;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO kin_outbox (peer, id, parent, sent_at_ms, text) VALUES (?1, ?2, NULL, ?3, ?4)",
                params![
                    old.to_string(),
                    &message.id.as_bytes()[..],
                    message.sent_at_ms as i64,
                    message.text
                ],
            )
            .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(
            outbox.entries(&old).unwrap(),
            std::slice::from_ref(&message)
        );
        assert_eq!(
            outbox.entry_kind(&old, &message.id).unwrap(),
            EntryKind::Plain
        );
        let (sibling, mirrored) = (peer(), Message::new("nova".into(), None));
        outbox
            .enqueue_mirror(&sibling, &mirrored, &identity())
            .unwrap();
        assert!(matches!(
            outbox.entry_kind(&sibling, &mirrored.id).unwrap(),
            EntryKind::Mirror(_)
        ));
    }

    // 15
    #[test]
    fn a_pre_3_5_database_ends_up_able_to_hold_mirror_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE kin_outbox (
                     seq INTEGER PRIMARY KEY AUTOINCREMENT,
                     peer TEXT NOT NULL,
                     id BLOB NOT NULL UNIQUE,
                     parent BLOB,
                     sent_at_ms INTEGER NOT NULL,
                     text TEXT NOT NULL);",
            )
            .unwrap();
        }
        let (sibling, message) = (peer(), Message::new("x".into(), None));

        let outbox = Outbox::open(&path, None).unwrap();
        outbox
            .enqueue_mirror(&sibling, &message, &identity())
            .unwrap();

        assert!(matches!(
            outbox.entry_kind(&sibling, &message.id).unwrap(),
            EntryKind::Mirror(_)
        ));
    }

    // 6
    #[test]
    fn a_database_without_the_times_table_opens_and_gains_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let peer = peer();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            deposited(&outbox, &peer, "antes", 100);
            outbox
                .conn
                .execute("DROP TABLE kin_deposit_times", [])
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(time_rows(&outbox), 0);
        assert_eq!(outbox.expire_deposits(&peer, 1000).unwrap(), 0);
        assert_eq!(
            outbox.deposited_count(&peer).unwrap(),
            1,
            "dados antigos intactos"
        );
    }

    // 13
    #[test]
    fn trusted_identities_survive_reopening_and_are_not_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, bia) = (identity(), identity());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            assert!(outbox.trusted_identities().unwrap().is_empty());
            outbox.add_trusted(&ana).unwrap();
            outbox.add_trusted(&bia).unwrap();
            outbox.add_trusted(&ana).unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        let mut got = outbox.trusted_identities().unwrap();
        got.sort_by_key(IdentityId::to_base58);
        let mut want = vec![ana, bia];
        want.sort_by_key(IdentityId::to_base58);
        assert_eq!(got, want);
    }

    #[test]
    fn distrusted_identities_survive_reopening_and_are_not_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, bia) = (identity(), identity());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            assert!(outbox.distrusted_identities().unwrap().is_empty());
            outbox.add_distrusted(&ana).unwrap();
            outbox.add_distrusted(&bia).unwrap();
            outbox.add_distrusted(&ana).unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        let mut got = outbox.distrusted_identities().unwrap();
        let mut want = vec![ana, bia];
        got.sort_by_key(IdentityId::to_base58);
        want.sort_by_key(IdentityId::to_base58);
        assert_eq!(got, want);
    }

    #[test]
    fn removing_a_trust_or_a_distrust_touches_only_that_identity_and_is_idempotent() {
        let outbox = Outbox::memory().unwrap();
        let (ana, bia) = (identity(), identity());
        outbox.add_trusted(&ana).unwrap();
        outbox.add_trusted(&bia).unwrap();
        outbox.add_distrusted(&ana).unwrap();
        outbox.add_distrusted(&bia).unwrap();

        outbox.remove_trusted(&ana).unwrap();
        outbox.remove_trusted(&ana).unwrap();
        outbox.remove_distrusted(&bia).unwrap();
        outbox.remove_distrusted(&bia).unwrap();

        assert_eq!(outbox.trusted_identities().unwrap(), vec![bia]);
        assert_eq!(outbox.distrusted_identities().unwrap(), vec![ana]);
    }

    #[test]
    fn a_version_4_database_opens_gains_the_distrusted_table_and_keeps_the_trusted_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let ana = identity();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.add_trusted(&ana).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_distrusted; PRAGMA user_version = 4;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert!(outbox.distrusted_identities().unwrap().is_empty());
        assert_eq!(outbox.trusted_identities().unwrap(), vec![ana]);
    }

    // 14
    #[test]
    fn a_version_2_database_opens_gains_the_trusted_table_and_keeps_its_queue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let peer = peer();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            deposited(&outbox, &peer, "antes", 100);
            outbox
                .conn
                .execute_batch("DROP TABLE kin_trusted; PRAGMA user_version = 2;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert!(outbox.trusted_identities().unwrap().is_empty());
        assert_eq!(outbox.deposited_count(&peer).unwrap(), 1);
    }

    // 18
    #[test]
    fn message_and_mirror_ids_are_remembered_separately_each_with_its_own_cap() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let shared = Message::new("mesmo id".into(), None).id;

        assert!(outbox.mark_seen(&peer, &shared, SeenKind::Message).unwrap());
        assert!(
            outbox.mark_seen(&peer, &shared, SeenKind::Mirror).unwrap(),
            "o mesmo id em outro tipo não é repetição"
        );
        assert!(!outbox.mark_seen(&peer, &shared, SeenKind::Message).unwrap());
        assert!(!outbox.mark_seen(&peer, &shared, SeenKind::Mirror).unwrap());

        for i in 0..SEEN_LIMIT + 5 {
            let id = Message::new(i.to_string(), None).id;
            outbox.mark_seen(&peer, &id, SeenKind::Mirror).unwrap();
        }
        assert_eq!(
            outbox.seen_count(&peer, SeenKind::Mirror).unwrap(),
            SEEN_LIMIT
        );
        assert_eq!(
            outbox.seen_count(&peer, SeenKind::Message).unwrap(),
            1,
            "os espelhos não tocam nas mensagens"
        );
    }

    // 19
    #[test]
    fn a_version_3_database_opens_gains_the_mirror_seen_table_and_keeps_its_seen_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (peer, id) = (peer(), Message::new("vista".into(), None).id);
        {
            let outbox = Outbox::open(&path, None).unwrap();
            assert!(outbox.mark_seen(&peer, &id, SeenKind::Message).unwrap());
            outbox
                .conn
                .execute_batch("DROP TABLE kin_seen_mirror; PRAGMA user_version = 3;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(outbox.seen_count(&peer, SeenKind::Mirror).unwrap(), 0);
        assert!(
            !outbox.mark_seen(&peer, &id, SeenKind::Message).unwrap(),
            "o que já tinha sido visto continua visto"
        );
    }

    // História (P10a, fatia 1)

    #[test]
    fn a_recorded_message_comes_back_in_the_history_of_its_contact_and_only_once() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        let message = Message::new("oi".into(), None);

        assert!(
            outbox
                .record_history(&ana, false, &message)
                .unwrap()
                .inserted
        );
        assert!(
            !outbox
                .record_history(&ana, false, &message)
                .unwrap()
                .inserted,
            "o mesmo id não grava de novo"
        );

        let history = outbox.history(&ana, None, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert!(!history[0].outgoing);
        assert_eq!(history[0].message, message);
    }

    #[test]
    fn the_direction_is_kept_and_the_first_recording_of_an_id_wins() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        let message = Message::new("enviei".into(), None);

        assert!(
            outbox
                .record_history(&ana, true, &message)
                .unwrap()
                .inserted
        );
        assert!(
            !outbox
                .record_history(&ana, false, &message)
                .unwrap()
                .inserted
        );

        let history = outbox.history(&ana, None, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].outgoing, "continua como enviada");
    }

    fn history_texts(outbox: &Outbox, contact: &IdentityId) -> Vec<String> {
        outbox
            .history(contact, None, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|entry| entry.message.text)
            .collect()
    }

    fn record(outbox: &Outbox, contact: &IdentityId, text: &str) -> Message {
        let message = Message::new(text.into(), None);
        outbox.record_history(contact, true, &message).unwrap();
        message
    }

    /// P26a: passando do teto, ficam as linhas mais novas, na ordem.
    #[test]
    fn the_history_keeps_only_the_newest_lines_up_to_the_limit() {
        let (mut outbox, ana) = (Outbox::memory().unwrap(), identity());
        outbox.set_history_limit(NonZeroUsize::new(3));

        for n in 1..=5 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        assert_eq!(history_texts(&outbox, &ana), ["ana 3", "ana 4", "ana 5"]);
    }

    /// P26a: o teto é por contato; uma conversa cheia não apaga a de outro.
    #[test]
    fn the_limit_is_per_contact() {
        let (mut outbox, ana, cleo) = (Outbox::memory().unwrap(), identity(), identity());
        outbox.set_history_limit(NonZeroUsize::new(3));
        record(&outbox, &cleo, "cleo 1");
        record(&outbox, &cleo, "cleo 2");

        for n in 1..=5 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        assert_eq!(history_texts(&outbox, &ana), ["ana 3", "ana 4", "ana 5"]);
        assert_eq!(history_texts(&outbox, &cleo), ["cleo 1", "cleo 2"]);
    }

    /// P26a: baixar o teto não apaga na hora; regravar uma linha que já existe (ignorada) também não;
    /// só uma linha nova daquela conversa faz o excesso sair.
    #[test]
    fn lowering_the_limit_prunes_only_on_the_next_new_line() {
        let (mut outbox, ana) = (Outbox::memory().unwrap(), identity());
        outbox.set_history_limit(NonZeroUsize::new(5));
        let first = record(&outbox, &ana, "ana 1");
        for n in 2..=5 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        outbox.set_history_limit(NonZeroUsize::new(2));
        assert_eq!(history_texts(&outbox, &ana).len(), 5, "baixar não apaga");
        assert!(!outbox.record_history(&ana, true, &first).unwrap().inserted);
        assert_eq!(
            history_texts(&outbox, &ana).len(),
            5,
            "linha repetida não poda"
        );

        record(&outbox, &ana, "ana 6");
        assert_eq!(history_texts(&outbox, &ana), ["ana 5", "ana 6"]);
    }

    /// P26a: a gravação diz quantas linhas o teto apagou. Teto 3: as 3 primeiras não podam nada e a
    /// 4ª poda 1. Baixar o teto para 1 e gravar mais uma: 3 linhas + 1 nova - teto 1 = poda 3 (mais
    /// de 1, para distinguir a contagem real de um "1" fixo). Linha repetida (ignorada) poda 0; sem
    /// teto, 0.
    #[test]
    fn recording_reports_how_many_lines_the_limit_pruned() {
        let (mut outbox, ana) = (Outbox::memory().unwrap(), identity());
        outbox.set_history_limit(NonZeroUsize::new(3));
        let pruned = |outbox: &Outbox, text: &str| {
            let message = Message::new(text.into(), None);
            outbox.record_history(&ana, true, &message).unwrap().pruned
        };

        assert_eq!(pruned(&outbox, "1"), 0);
        assert_eq!(pruned(&outbox, "2"), 0);
        assert_eq!(pruned(&outbox, "3"), 0, "no teto, ainda não poda");
        assert_eq!(pruned(&outbox, "4"), 1);

        outbox.set_history_limit(NonZeroUsize::new(1));
        let last = Message::new("5".into(), None);
        assert_eq!(outbox.record_history(&ana, true, &last).unwrap().pruned, 3);
        let repeated = outbox.record_history(&ana, true, &last).unwrap();
        assert!(!repeated.inserted);
        assert_eq!(repeated.pruned, 0, "linha repetida não poda");

        outbox.set_history_limit(None);
        assert_eq!(pruned(&outbox, "6"), 0, "sem teto nada sai");
    }

    /// P26a: sem teto (`None`) nada é apagado, mesmo depois de ter havido um.
    #[test]
    fn without_a_limit_nothing_is_pruned() {
        let (mut outbox, ana) = (Outbox::memory().unwrap(), identity());
        outbox.set_history_limit(NonZeroUsize::new(2));
        outbox.set_history_limit(None);

        for n in 1..=5 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        assert_eq!(history_texts(&outbox, &ana).len(), 5);
    }

    /// P26a: o `seq` não volta atrás com a poda, então o cursor de um irmão continua valendo.
    #[test]
    fn the_sequence_keeps_growing_after_pruning() {
        let (mut outbox, ana) = (Outbox::memory().unwrap(), identity());
        outbox.set_history_limit(NonZeroUsize::new(2));
        for n in 1..=3 {
            record(&outbox, &ana, &format!("ana {n}"));
        }
        let cursor = outbox.max_history_seq().unwrap();

        record(&outbox, &ana, "ana 4");

        let after = outbox.history(&ana, Some(cursor), 10).unwrap();
        assert_eq!(after.len(), 1);
        assert!(after[0].seq > cursor);
        assert_eq!(after[0].message.text, "ana 4");
    }

    /// P26a: sem configurar, o teto é o padrão (`DEFAULT_HISTORY_LIMIT`).
    #[test]
    fn the_default_limit_applies_without_configuration() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());

        for n in 1..=DEFAULT_HISTORY_LIMIT + 1 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        let texts = history_texts(&outbox, &ana);
        assert_eq!(texts.len(), DEFAULT_HISTORY_LIMIT);
        assert_eq!(texts[0], "ana 2");
    }

    #[test]
    fn history_is_ordered_paginated_by_cursor_and_separated_by_contact() {
        let (outbox, ana, cleo) = (Outbox::memory().unwrap(), identity(), identity());
        let to_ana: Vec<Message> = (1..=3)
            .map(|n| Message::new(format!("ana {n}"), None))
            .collect();
        for (i, message) in to_ana.iter().enumerate() {
            outbox.record_history(&ana, i % 2 == 0, message).unwrap();
        }
        let to_cleo = Message::new("cleo".into(), None);
        outbox.record_history(&cleo, false, &to_cleo).unwrap();

        let first_page = outbox.history(&ana, None, 2).unwrap();
        let cursor = first_page.last().map(|entry| entry.seq);
        let second_page = outbox.history(&ana, cursor, 2).unwrap();

        let texts = |page: &[HistoryEntry]| -> Vec<String> {
            page.iter().map(|e| e.message.text.clone()).collect()
        };
        assert_eq!(texts(&first_page), ["ana 1", "ana 2"]);
        assert_eq!(texts(&second_page), ["ana 3"]);
        assert!(first_page[0].seq < first_page[1].seq);
        assert_eq!(
            first_page.iter().map(|e| e.outgoing).collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(
            texts(&outbox.history(&cleo, None, 10).unwrap()),
            ["cleo"],
            "a conversa de outro contato não se mistura"
        );
        assert!(outbox.history(&identity(), None, 10).unwrap().is_empty());
    }

    #[test]
    fn the_same_message_id_with_two_contacts_is_two_lines() {
        let (outbox, ana, cleo) = (Outbox::memory().unwrap(), identity(), identity());
        let message = Message::new("para as duas".into(), None);

        assert!(
            outbox
                .record_history(&ana, true, &message)
                .unwrap()
                .inserted
        );
        assert!(
            outbox
                .record_history(&cleo, true, &message)
                .unwrap()
                .inserted
        );
    }

    fn tail_texts(outbox: &Outbox, contact: &IdentityId, limit: usize) -> Vec<String> {
        outbox
            .history_tail(contact, limit)
            .unwrap()
            .into_iter()
            .map(|entry| entry.message.text)
            .collect()
    }

    /// P29 b: as linhas do fim, na ordem em que foram gravadas, iguais às que `history` devolve.
    #[test]
    fn the_history_tail_is_the_end_of_the_history_in_chronological_order() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        let mut parent = None;
        for n in 1..=5 {
            let message = Message::new(format!("ana {n}"), parent);
            parent = Some(message.id);
            outbox.record_history(&ana, n % 2 == 0, &message).unwrap();
        }
        let whole = outbox.history(&ana, None, 10).unwrap();

        let tail = outbox.history_tail(&ana, 2).unwrap();

        assert_eq!(tail, whole[3..]);
    }

    /// P29 b: o fim é o das últimas gravadas, mesmo que a hora da mensagem seja anterior (um irmão
    /// sincroniza linhas antigas depois das novas).
    #[test]
    fn the_history_tail_follows_the_recording_order_not_the_message_time() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for (text, sent_at_ms) in [("nova", 3_000), ("meio", 2_000), ("velha", 1_000)] {
            let mut message = Message::new(text.into(), None);
            message.sent_at_ms = sent_at_ms;
            outbox.record_history(&ana, false, &message).unwrap();
        }

        assert_eq!(tail_texts(&outbox, &ana, 2), ["meio", "velha"]);
    }

    /// P29 b: pedir mais do que há devolve tudo; pedir zero devolve nada.
    #[test]
    fn the_history_tail_takes_any_limit() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for n in 1..=3 {
            record(&outbox, &ana, &format!("ana {n}"));
        }

        assert_eq!(tail_texts(&outbox, &ana, 10), ["ana 1", "ana 2", "ana 3"]);
        assert_eq!(
            tail_texts(&outbox, &ana, usize::MAX),
            ["ana 1", "ana 2", "ana 3"]
        );
        assert!(tail_texts(&outbox, &ana, 0).is_empty());
    }

    /// P29 b: o fim é o da conversa pedida, mesmo com as linhas de outro contato intercaladas.
    #[test]
    fn the_history_tail_is_per_contact() {
        let (outbox, ana, cleo) = (Outbox::memory().unwrap(), identity(), identity());
        record(&outbox, &ana, "ana 1");
        record(&outbox, &cleo, "cleo 1");
        record(&outbox, &ana, "ana 2");
        record(&outbox, &cleo, "cleo 2");

        assert_eq!(tail_texts(&outbox, &ana, 2), ["ana 1", "ana 2"]);
        assert_eq!(tail_texts(&outbox, &cleo, 1), ["cleo 2"]);
        assert!(tail_texts(&outbox, &identity(), 2).is_empty());
    }

    /// P29 b: linha ilegível antes do fim não é lida, então não esconde as linhas pedidas.
    #[test]
    fn an_unreadable_line_before_the_tail_does_not_hide_it() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for n in 1..=3 {
            record(&outbox, &ana, &format!("ana {n}"));
        }
        outbox
            .conn
            .execute("UPDATE kin_history SET id = x'00' WHERE text = 'ana 1'", [])
            .unwrap();
        assert!(outbox.history(&ana, None, 10).is_err(), "premissa");

        assert_eq!(tail_texts(&outbox, &ana, 2), ["ana 2", "ana 3"]);
        assert!(outbox.history_tail(&ana, 3).is_err(), "pedida, ela falha");
    }

    #[test]
    fn history_survives_reopening_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, message) = (
            identity(),
            Message::new("fica".into(), Some(MessageId::from_bytes([9; 16]))),
        );
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.record_history(&ana, true, &message).unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        let history = outbox.history(&ana, None, 10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].message, message, "inclusive o parent");
    }

    #[test]
    fn a_version_5_database_opens_as_version_6_keeps_its_data_and_can_record_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, bia) = (identity(), identity());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.add_trusted(&bia).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_history; PRAGMA user_version = 5;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        let message = Message::new("depois da migração".into(), None);
        assert!(
            outbox
                .record_history(&ana, false, &message)
                .unwrap()
                .inserted
        );

        assert_eq!(outbox.trusted_identities().unwrap(), vec![bia]);
        assert_eq!(outbox.history(&ana, None, 10).unwrap().len(), 1);
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    // Sincronização do histórico (P10a, fatia 2)

    const BIG: usize = 1 << 20;

    fn texts(page: &HistoryPage) -> Vec<String> {
        page.items.iter().map(|i| i.message.text.clone()).collect()
    }

    #[test]
    fn a_history_page_walks_all_conversations_in_seq_order_and_marks_the_end() {
        let (outbox, ana, cleo) = (Outbox::memory().unwrap(), identity(), identity());
        for (contact, outgoing, text) in [
            (&ana, true, "a1"),
            (&cleo, false, "c1"),
            (&ana, false, "a2"),
            (&ana, true, "a3"),
        ] {
            let message = Message::new(text.into(), None);
            outbox.record_history(contact, outgoing, &message).unwrap();
        }

        let page = outbox.history_page(0, BIG, 256).unwrap();

        assert_eq!(texts(&page), ["a1", "c1", "a2", "a3"]);
        assert!(page.done);
        assert_eq!(page.next, outbox.max_history_seq().unwrap());
        let contacts: Vec<&IdentityId> = page.items.iter().map(|i| &i.contact).collect();
        assert_eq!(contacts, [&ana, &cleo, &ana, &ana]);
        let directions: Vec<bool> = page.items.iter().map(|i| i.outgoing).collect();
        assert_eq!(directions, [true, false, false, true]);
    }

    #[test]
    fn a_history_page_stops_at_max_items_and_the_next_one_resumes_after_next() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for n in 1..=5 {
            let message = Message::new(format!("m{n}"), None);
            outbox.record_history(&ana, true, &message).unwrap();
        }

        let first = outbox.history_page(0, BIG, 2).unwrap();
        assert_eq!(texts(&first), ["m1", "m2"]);
        assert!(!first.done);
        let second = outbox.history_page(first.next, BIG, 2).unwrap();
        assert_eq!(texts(&second), ["m3", "m4"]);
        assert!(!second.done);
        let third = outbox.history_page(second.next, BIG, 2).unwrap();
        assert_eq!(texts(&third), ["m5"]);
        assert!(third.done);
    }

    #[test]
    fn a_history_page_stops_at_the_byte_budget_and_the_walk_still_reaches_every_line() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        let big = "x".repeat(20_000);
        for n in 1..=3 {
            let message = Message::new(format!("{n}{big}"), None);
            outbox.record_history(&ana, true, &message).unwrap();
        }

        let mut seen = Vec::new();
        let mut after = 0;
        let mut pages = 0;
        loop {
            let page = outbox.history_page(after, 32 * 1024, 256).unwrap();
            assert!(page.items.len() <= 1, "duas de 20 KB não cabem em 32 KiB");
            seen.extend(texts(&page).into_iter().map(|t| t[..1].to_string()));
            pages += 1;
            if page.done {
                break;
            }
            assert!(page.next > after, "o cursor tem de avançar");
            after = page.next;
        }

        assert_eq!(seen, ["1", "2", "3"]);
        assert_eq!(pages, 3);
    }

    #[test]
    fn a_message_bigger_than_the_whole_budget_is_skipped_and_the_walk_continues() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for text in [
            "antes".to_string(),
            "h".repeat(40_000),
            "depois".to_string(),
        ] {
            outbox
                .record_history(&ana, true, &Message::new(text, None))
                .unwrap();
        }

        let page = outbox.history_page(0, 32 * 1024, 256).unwrap();

        assert_eq!(texts(&page), ["antes", "depois"]);
        assert!(page.done);
        assert_eq!(page.next, outbox.max_history_seq().unwrap());
    }

    #[test]
    fn a_cursor_beyond_the_last_seq_serves_from_the_start() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        for n in 1..=2 {
            let message = Message::new(format!("m{n}"), None);
            outbox.record_history(&ana, true, &message).unwrap();
        }

        let page = outbox.history_page(9_999, BIG, 256).unwrap();

        assert_eq!(texts(&page), ["m1", "m2"]);
    }

    #[test]
    fn an_empty_history_gives_an_empty_final_page_and_seq_zero() {
        let outbox = Outbox::memory().unwrap();

        let page = outbox.history_page(0, BIG, 256).unwrap();

        assert!(page.items.is_empty() && page.done);
        assert_eq!(page.next, 0);
        assert_eq!(outbox.max_history_seq().unwrap(), 0);
    }

    #[test]
    fn the_history_cursor_is_remembered_per_peer_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (one, two, unknown) = (peer(), peer(), peer());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            assert_eq!(outbox.history_cursor(&one).unwrap(), 0, "padrão");
            outbox.set_history_cursor(&one, 5).unwrap();
            outbox.set_history_cursor(&two, 9).unwrap();
            outbox.set_history_cursor(&one, 7).unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();

        assert_eq!(outbox.history_cursor(&one).unwrap(), 7, "a última grava");
        assert_eq!(outbox.history_cursor(&two).unwrap(), 9);
        assert_eq!(outbox.history_cursor(&unknown).unwrap(), 0);
    }

    #[test]
    fn a_version_6_database_upgrades_keeps_its_history_and_gains_the_cursor_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, peer) = (identity(), peer());
        let message = Message::new("antes".into(), None);
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.record_history(&ana, true, &message).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_history_cursor; PRAGMA user_version = 6;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        outbox.set_history_cursor(&peer, 3).unwrap();

        assert_eq!(outbox.history(&ana, None, 10).unwrap()[0].message, message);
        assert_eq!(outbox.history_cursor(&peer).unwrap(), 3);
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// P32 a: banco v7 abre como v8, mantém o que tinha (aqui, o histórico) e ganha a tabela dos endereços.
    #[test]
    fn a_version_7_database_opens_as_version_8_keeps_its_data_and_gains_the_addresses_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (ana, peer) = (identity(), peer());
        let message = Message::new("antes".into(), None);
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.record_history(&ana, true, &message).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_peer_addrs; PRAGMA user_version = 7;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        outbox.set_peer_addrs(&peer, &[global_addr(1)]).unwrap();

        assert_eq!(outbox.history(&ana, None, 10).unwrap()[0].message, message);
        assert_eq!(outbox.peer_addrs(&peer).unwrap(), [global_addr(1)]);
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// P18: banco v8 abre como v9, mantém o que tinha (aqui, os endereços) e ganha a tabela dos tokens.
    #[test]
    fn a_version_8_database_opens_as_version_9_keeps_its_data_and_gains_the_tokens_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let peer = peer();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.set_peer_addrs(&peer, &[global_addr(1)]).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_invite_tokens; PRAGMA user_version = 8;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        outbox.add_invite_token(&[1; 16], 200, 100).unwrap();

        assert_eq!(outbox.peer_addrs(&peer).unwrap(), [global_addr(1)]);
        assert!(outbox.invite_token_is_live(&[1; 16], 100).unwrap());
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// P36: banco v9 abre como v10, mantém o que tinha (aqui, os tokens) e ganha a tabela do `state_id`.
    #[test]
    fn a_version_9_database_opens_as_version_10_keeps_its_data_and_gains_the_peer_state_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let peer = peer();
        {
            let outbox = Outbox::open(&path, None).unwrap();
            outbox.add_invite_token(&[1; 16], 200, 100).unwrap();
            outbox
                .conn
                .execute_batch("DROP TABLE IF EXISTS kin_peer_state; PRAGMA user_version = 9;")
                .unwrap();
        }

        let outbox = Outbox::open(&path, None).unwrap();
        outbox.set_peer_state(&peer, [4; 16]).unwrap();

        assert!(outbox.invite_token_is_live(&[1; 16], 100).unwrap());
        assert_eq!(outbox.peer_state(&peer).unwrap(), Some([4; 16]));
        let version: i64 = outbox
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 11);
    }

    /// P36: o `state_id` do peer sobrevive ao reabrir o banco, a última gravação vale, é por peer, e
    /// esquecer o peer apaga a linha (a conversa caiu: a referência não vale mais).
    #[test]
    fn the_peer_state_id_is_persisted_replaced_per_peer_and_forgotten_with_the_peer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("o.db");
        let (one, other) = (peer(), peer());
        {
            let outbox = Outbox::open(&path, None).unwrap();
            assert_eq!(outbox.peer_state(&one).unwrap(), None, "sem linha");
            outbox.set_peer_state(&one, [1; 16]).unwrap();
            outbox.set_peer_state(&one, [2; 16]).unwrap();
            outbox.set_peer_state(&other, [3; 16]).unwrap();
        }
        let outbox = Outbox::open(&path, None).unwrap();
        assert_eq!(outbox.peer_state(&one).unwrap(), Some([2; 16]));
        assert_eq!(outbox.peer_state(&other).unwrap(), Some([3; 16]));

        outbox.forget_peer(&one).unwrap();
        assert_eq!(outbox.peer_state(&one).unwrap(), None);
        assert_eq!(
            outbox.peer_state(&other).unwrap(),
            Some([3; 16]),
            "só o `one`"
        );
    }

    /// P18: o token vive até `expires_at` (exclusive), é gasto uma vez só e some da lista.
    #[test]
    fn an_invite_token_is_live_until_it_expires_and_can_be_taken_only_once() {
        let outbox = Outbox::memory().unwrap();
        outbox.add_invite_token(&[1; 16], 200, 100).unwrap();

        assert!(outbox.invite_token_is_live(&[1; 16], 199).unwrap());
        assert!(
            !outbox.invite_token_is_live(&[1; 16], 200).unwrap(),
            "no instante exato já venceu"
        );
        assert!(
            !outbox.invite_token_is_live(&[2; 16], 100).unwrap(),
            "outro token"
        );

        assert!(outbox.take_invite_token(&[1; 16], 150).unwrap());
        assert!(
            !outbox.take_invite_token(&[1; 16], 150).unwrap(),
            "uso único"
        );
        assert!(outbox.live_invite_tokens(150).unwrap().is_empty());
    }

    /// P18: o teto de convites vivos varre os vencidos antes de contar.
    #[test]
    fn the_live_invite_ceiling_sweeps_expired_tokens_first() {
        let outbox = Outbox::memory().unwrap();
        for n in 0..MAX_LIVE_INVITES as u8 {
            outbox.add_invite_token(&[n; 16], 200, 100).unwrap();
        }
        assert!(matches!(
            outbox.add_invite_token(&[99; 16], 200, 100),
            Err(Error::TooManyInvites)
        ));

        // No instante 200 todos venceram: cabe de novo.
        outbox.add_invite_token(&[99; 16], 400, 200).unwrap();
        assert_eq!(outbox.live_invite_tokens(200).unwrap(), [([99; 16], 400)]);
    }

    /// P32 a: ida e volta; a última gravação substitui a anterior e peer sem linha devolve vazio.
    #[test]
    fn peer_addresses_round_trip_and_the_last_write_wins() {
        let outbox = Outbox::memory().unwrap();
        let (one, two, unknown) = (peer(), peer(), peer());

        outbox
            .set_peer_addrs(&one, &[global_addr(1), global_addr(2)])
            .unwrap();
        outbox.set_peer_addrs(&two, &[global_addr(3)]).unwrap();
        outbox.set_peer_addrs(&one, &[global_addr(4)]).unwrap();

        assert_eq!(outbox.peer_addrs(&one).unwrap(), [global_addr(4)]);
        assert_eq!(outbox.peer_addrs(&two).unwrap(), [global_addr(3)]);
        assert!(outbox.peer_addrs(&unknown).unwrap().is_empty());
    }

    /// P32 a: linha ilegível no banco (adulterada ou de outra versão) é ignorada, não derruba a leitura.
    #[test]
    fn an_unparsable_stored_address_is_skipped() {
        let outbox = Outbox::memory().unwrap();
        let peer = peer();
        outbox.set_peer_addrs(&peer, &[global_addr(1)]).unwrap();
        outbox
            .conn
            .execute(
                "UPDATE kin_peer_addrs SET addrs = addrs || char(10) || 'isto não é multiaddr' WHERE peer = ?1",
                [peer.to_string()],
            )
            .unwrap();

        assert_eq!(outbox.peer_addrs(&peer).unwrap(), [global_addr(1)]);
    }

    /// Enche todas as tabelas por device de `peer`: uma mensagem comum depositada, um espelho, relays,
    /// um id visto de cada tipo e o cursor do histórico. Devolve (comum, espelho).
    fn populate(outbox: &Outbox, peer: &PeerId, tag: &str) -> (Message, Message) {
        let plain = Message::new(format!("comum {tag}"), None);
        let mirror = Message::new(format!("espelho {tag}"), None);
        outbox.enqueue(peer, &plain).unwrap();
        outbox.mark_deposited(peer, &plain.id, 100).unwrap();
        outbox.enqueue_mirror(peer, &mirror, &identity()).unwrap();
        outbox
            .set_peer_relays(peer, &["wss://relay.example".to_string()])
            .unwrap();
        outbox
            .mark_seen(peer, &MessageId::from_bytes([1; 16]), SeenKind::Message)
            .unwrap();
        outbox
            .mark_seen(peer, &MessageId::from_bytes([2; 16]), SeenKind::Mirror)
            .unwrap();
        outbox.set_history_cursor(peer, 5).unwrap();
        outbox.set_peer_addrs(peer, &[global_addr(1)]).unwrap();
        (plain, mirror)
    }

    /// Endereço de documentação (203.0.113.0/24) com o último octeto `n`.
    fn global_addr(n: u8) -> Multiaddr {
        format!("/ip4/203.0.113.{n}/tcp/4001").parse().unwrap()
    }

    /// As 6 primeiras tabelas por device; a sétima, `kin_history_cursor`, é a que o teste 18 apaga; a oitava,
    /// `kin_peer_addrs`, é a do P32 a.
    const FIRST_SIX: [&str; 6] = [
        "kin_outbox",
        "kin_deposited",
        "kin_deposit_times",
        "kin_peer_relays",
        "kin_seen",
        "kin_seen_mirror",
    ];

    /// Quantas linhas as 8 tabelas por device guardam de `peer`.
    fn rows_of(outbox: &Outbox, peer: &PeerId) -> i64 {
        rows_in(outbox, peer, &FIRST_SIX)
            + rows_in(outbox, peer, &["kin_history_cursor", "kin_peer_addrs"])
    }

    fn rows_in(outbox: &Outbox, peer: &PeerId, tables: &[&str]) -> i64 {
        tables
            .iter()
            .map(|table| {
                outbox
                    .conn
                    .query_row(
                        &format!("SELECT COUNT(*) FROM {table} WHERE peer = ?1"),
                        [peer.to_string()],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap()
            })
            .sum()
    }

    // 13
    #[test]
    fn forgetting_a_peer_empties_all_eight_per_device_tables_and_only_for_that_peer() {
        let (outbox, gone, kept) = (Outbox::memory().unwrap(), peer(), peer());
        populate(&outbox, &gone, "gone");
        let (kept_plain, _) = populate(&outbox, &kept, "kept");
        let before = rows_of(&outbox, &kept);
        assert_eq!(rows_of(&outbox, &gone), before, "mesma quantidade antes");

        outbox.forget_peer(&gone).unwrap();

        assert_eq!(rows_of(&outbox, &gone), 0);
        assert_eq!(rows_of(&outbox, &kept), before, "o outro peer fica intacto");
        assert_eq!(outbox.entries(&kept).unwrap().len(), 2);
        assert_eq!(outbox.entries(&kept).unwrap()[0], kept_plain);
        assert_eq!(outbox.peer_relays(&gone).unwrap(), None);
        assert_eq!(outbox.history_cursor(&gone).unwrap(), 0);
    }

    // 14
    #[test]
    fn forgetting_returns_the_plain_message_ids_in_queue_order_and_not_the_mirrors() {
        let (outbox, gone) = (Outbox::memory().unwrap(), peer());
        let (first, second) = (
            Message::new("um".into(), None),
            Message::new("dois".into(), None),
        );
        outbox.enqueue(&gone, &first).unwrap();
        outbox
            .enqueue_mirror(&gone, &Message::new("eco".into(), None), &identity())
            .unwrap();
        outbox.enqueue(&gone, &second).unwrap();

        let ids = outbox.forget_peer(&gone).unwrap();

        assert_eq!(ids, [first.id, second.id]);
        assert!(
            outbox.entries(&gone).unwrap().is_empty(),
            "o espelho também saiu"
        );
    }

    // 15
    #[test]
    fn the_same_message_waiting_for_two_devices_is_only_dropped_for_the_forgotten_one() {
        let (outbox, gone, kept) = (Outbox::memory().unwrap(), peer(), peer());
        let message = same_message_for(&outbox, [&gone, &kept]);
        outbox.mark_deposited(&gone, &message.id, 100).unwrap();
        outbox.mark_deposited(&kept, &message.id, 100).unwrap();

        assert_eq!(outbox.forget_peer(&gone).unwrap(), [message.id]);

        assert_eq!(outbox.entries(&kept).unwrap(), [message]);
        assert_eq!(outbox.deposited_count(&kept).unwrap(), 1);
        assert_eq!(time_rows(&outbox), 1);
    }

    // 16
    #[test]
    fn forgetting_an_unknown_peer_or_forgetting_twice_is_not_an_error() {
        let (outbox, gone, unknown) = (Outbox::memory().unwrap(), peer(), peer());
        populate(&outbox, &gone, "gone");

        assert!(outbox.forget_peer(&unknown).unwrap().is_empty());
        assert_eq!(outbox.forget_peer(&gone).unwrap().len(), 1);
        assert!(outbox.forget_peer(&gone).unwrap().is_empty());
    }

    // 17
    #[test]
    fn forgetting_a_peer_keeps_the_history_and_the_trust_of_the_identity() {
        let (outbox, gone, ana) = (Outbox::memory().unwrap(), peer(), identity());
        let line = Message::new("história".into(), None);
        outbox.record_history(&ana, true, &line).unwrap();
        outbox.add_trusted(&ana).unwrap();
        outbox.add_distrusted(&identity()).unwrap();
        populate(&outbox, &gone, "gone");

        outbox.forget_peer(&gone).unwrap();

        assert_eq!(outbox.history(&ana, None, 10).unwrap()[0].message, line);
        assert_eq!(outbox.trusted_identities().unwrap(), [ana]);
        assert_eq!(outbox.distrusted_identities().unwrap().len(), 1);
    }

    // 18
    #[test]
    fn a_failure_in_the_middle_leaves_everything_in_place() {
        let (outbox, gone) = (Outbox::memory().unwrap(), peer());
        populate(&outbox, &gone, "gone");
        let before = rows_in(&outbox, &gone, &FIRST_SIX);
        assert!(before > 0);
        // A última tabela some: se a limpeza não fosse atômica, as anteriores já teriam sido apagadas.
        outbox
            .conn
            .execute_batch("DROP TABLE kin_history_cursor;")
            .unwrap();

        assert!(outbox.forget_peer(&gone).is_err());

        assert_eq!(rows_in(&outbox, &gone, &FIRST_SIX), before);
    }

    #[test]
    fn weak_identity_rows_are_ignored_in_trust_and_distrust_lists() {
        let outbox = Outbox::memory().unwrap();
        let (trusted, distrusted) = (identity(), identity());
        outbox.add_trusted(&trusted).unwrap();
        outbox.add_distrusted(&distrusted).unwrap();
        // Chave pública Ed25519 de ordem pequena (ponto identidade) em protobuf do libp2p.
        let mut weak = vec![0x08, 0x01, 0x12, 0x20];
        weak.extend_from_slice(&[0u8; 32]);
        for table in ["kin_trusted", "kin_distrusted"] {
            outbox
                .conn
                .execute(
                    &format!("INSERT INTO {table} (identity) VALUES (?1)"),
                    params![weak.clone()],
                )
                .unwrap();
        }

        assert_eq!(outbox.trusted_identities().unwrap(), [trusted]);
        assert_eq!(outbox.distrusted_identities().unwrap(), [distrusted]);
    }

    fn weak_identity_bytes() -> Vec<u8> {
        let mut weak = vec![0x08, 0x01, 0x12, 0x20];
        weak.extend_from_slice(&[0u8; 32]);
        weak
    }

    #[test]
    fn a_weak_destination_identity_row_is_a_malformed_error() {
        let (outbox, peer) = (Outbox::memory().unwrap(), peer());
        let (message, destination) = (Message::new("oi".into(), None), identity());
        outbox.enqueue_for(&peer, &message, &destination).unwrap();
        assert_eq!(
            outbox.destination(&peer, &message.id).unwrap(),
            Some(destination)
        );

        outbox
            .conn
            .execute(
                "UPDATE kin_outbox SET dest_identity = ?1 WHERE peer = ?2 AND id = ?3",
                params![
                    weak_identity_bytes(),
                    peer.to_string(),
                    &message.id.as_bytes()[..]
                ],
            )
            .unwrap();

        assert!(matches!(
            outbox.destination(&peer, &message.id),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn a_weak_mirror_identity_row_is_a_malformed_error_in_entry_kind() {
        let (outbox, sibling) = (Outbox::memory().unwrap(), peer());
        let (message, to) = (Message::new("oi".into(), None), identity());
        outbox.enqueue_mirror(&sibling, &message, &to).unwrap();
        assert_eq!(
            outbox.entry_kind(&sibling, &message.id).unwrap(),
            EntryKind::Mirror(to)
        );

        outbox
            .conn
            .execute(
                "UPDATE kin_outbox SET to_identity = ?1 WHERE peer = ?2 AND id = ?3",
                params![
                    weak_identity_bytes(),
                    sibling.to_string(),
                    &message.id.as_bytes()[..]
                ],
            )
            .unwrap();

        assert!(matches!(
            outbox.entry_kind(&sibling, &message.id),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn a_history_row_with_a_weak_contact_is_skipped_and_the_cursor_advances() {
        let (outbox, ana) = (Outbox::memory().unwrap(), identity());
        // A fraca é a ÚLTIMA: se o caminho que pula parar de atualizar `next`, o cursor fica no 2
        // (em vez de 3) e a linha fraca seria processada de novo na próxima página.
        for text in ["antes", "depois", "fraco"] {
            let message = Message::new(text.into(), None);
            outbox.record_history(&ana, true, &message).unwrap();
        }
        outbox
            .conn
            .execute(
                "UPDATE kin_history SET contact = ?1 WHERE text = 'fraco'",
                params![weak_identity_bytes()],
            )
            .unwrap();

        let page = outbox.history_page(0, BIG, 256).unwrap();

        assert_eq!(texts(&page), ["antes", "depois"]);
        assert!(page.done);
        assert_eq!(page.next, outbox.max_history_seq().unwrap());
        assert_eq!(page.next, 3);
    }
}
