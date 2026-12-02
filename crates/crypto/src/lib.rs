//! E2EE via MLS (D2), atrás de uma interface própria: nenhum tipo do `openmls` aparece aqui.
//!
//! Uma conversa 1:1 é um grupo MLS de dois membros. Cada device tem uma chave de assinatura MLS
//! própria, certificada pela identidade (`DeviceCertificate`, D7) junto da chave de rede (Peer ID,
//! P15) e carregada na credencial MLS.
//! O estado MLS fica em SQLite ([`CryptoDevice::open`]) ou só em memória ([`CryptoDevice::new`]);
//! sem cifra em repouso ainda (P13).
//! Todas as mensagens saem como `Vec<u8>`, independentes do transporte (D1).
//!
//! Entrega at-least-once e sem ordem garantida (P9): duplicatas e mensagens velhas demais viram
//! erros tipados ([`Error::Duplicate`], [`Error::TooOld`]) para o chamador ignorar ou reagir.

mod conversation;
mod credential;
mod db;
mod device;
mod error;
mod pending;
mod provider;

pub use conversation::{Conversation, Decrypted, Expected, Invite, MAX_FORWARD_DISTANCE};
pub use db::{DbKind, check_db, db_kind, migrate_to_encrypted, open_db};
pub use device::CryptoDevice;
pub use error::Error;
pub use pending::{PAIR_REQUEST_TTL_SECS, PendingDevice};
pub use provider::StoreOutcome;
