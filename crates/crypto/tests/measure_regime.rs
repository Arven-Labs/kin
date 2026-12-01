//! MEDIÇÃO (P30 bd), NÃO MESCLAR: quanto custa uma linha de `kin_regime` e quanto custa uma conversa MLS.
//! O teste termina em `panic!` de propósito, para o log do CI mostrar os números.

use std::path::Path;
use std::time::Instant;

use kin_crypto::{Conversation, CryptoDevice, Expected};
use kin_identity::{DeviceKey, IdentityProvider, StandaloneIdentity};

const ROWS: usize = 100_000;
const LOOKUPS: usize = 10_000;
const CONVERSATIONS: usize = 20;

fn on_disk(db: &Path) -> CryptoDevice {
    let key = DeviceKey::generate();
    CryptoDevice::open(
        &StandaloneIdentity::generate(),
        &key.public_key(),
        &key.nostr_public_key(),
        db,
        1,
        None,
    )
    .unwrap()
}

/// Tamanho do banco como esta conexão o vê (inclui o que ainda está só no WAL).
fn size(db: &Path) -> u64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    let pages: u64 = conn
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    let page_size: u64 = conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    pages * page_size
}

fn random_ids(n: usize) -> Vec<String> {
    (0..n)
        .map(|_| StandaloneIdentity::generate().id().to_base58())
        .collect()
}

#[test]
fn measure() {
    let dir = tempfile::tempdir().unwrap();
    let mut report = String::new();

    // 1 e 2: a tabela `kin_regime` (criada pelo `Provider`) com ROWS identidades.
    let db = dir.path().join("regime.db");
    let _device = on_disk(&db);
    let before = size(&db);
    let ids = random_ids(ROWS);
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("BEGIN").unwrap();
    {
        let mut insert = conn
            .prepare("INSERT OR IGNORE INTO kin_regime (identity) VALUES (?1)")
            .unwrap();
        for id in &ids {
            insert.execute([id]).unwrap();
        }
    }
    conn.execute_batch("COMMIT").unwrap();
    let after = size(&db);
    let rows: u64 = conn
        .query_row("SELECT COUNT(*) FROM kin_regime", [], |r| r.get(0))
        .unwrap();
    let per_row = (after - before) as f64 / ROWS as f64;
    report += &format!(
        "[1] linha: {rows} linhas, tamanho {before} -> {after} bytes, {per_row:.1} bytes por linha (id de {} caracteres)\n",
        ids[0].len()
    );
    let exists = "SELECT EXISTS (SELECT 1 FROM kin_regime WHERE identity = ?1)";
    let started = Instant::now();
    let mut hits = 0u32;
    for id in ids.iter().take(LOOKUPS) {
        let found: bool = conn.query_row(exists, [id], |r| r.get(0)).unwrap();
        hits += u32::from(found);
    }
    let hit_ns = started.elapsed().as_nanos() / LOOKUPS as u128;
    let missing = random_ids(LOOKUPS);
    let started = Instant::now();
    let mut misses = 0u32;
    for id in &missing {
        let found: bool = conn.query_row(exists, [id], |r| r.get(0)).unwrap();
        misses += u32::from(found);
    }
    let miss_ns = started.elapsed().as_nanos() / LOOKUPS as u128;
    report += &format!(
        "[2] consulta com {ROWS} linhas: presente {hit_ns} ns (achou {hits}/{LOOKUPS}), ausente {miss_ns} ns (achou {misses}/{LOOKUPS})\n"
    );

    // 3: uma conversa MLS (create + invite + join) nos dois bancos.
    let (inviter_db, guest_db) = (dir.path().join("inviter.db"), dir.path().join("guest.db"));
    let (inviter, guest) = (on_disk(&inviter_db), on_disk(&guest_db));
    let (inviter_0, guest_0) = (size(&inviter_db), size(&guest_db));
    let (mut inviter_1, mut guest_1) = (0, 0);
    for i in 1..=CONVERSATIONS {
        let mut conversation = Conversation::create(&inviter).unwrap();
        let invite = conversation
            .invite(&guest.key_package().unwrap(), &Expected::default())
            .unwrap();
        let _joined = Conversation::join(&guest, &invite.welcome, &Expected::default()).unwrap();
        if i == 1 {
            (inviter_1, guest_1) = (size(&inviter_db), size(&guest_db));
        }
    }
    let (inviter_n, guest_n) = (size(&inviter_db), size(&guest_db));
    let marginal = |n: u64, one: u64| (n - one) as f64 / (CONVERSATIONS - 1) as f64;
    let (inviter_per, guest_per) = (marginal(inviter_n, inviter_1), marginal(guest_n, guest_1));
    report += &format!(
        "[3] conversa: convidante {inviter_0} -> {inviter_1} (1ª) -> {inviter_n} ({CONVERSATIONS}ª), marginal {inviter_per:.0} bytes; \
         convidado {guest_0} -> {guest_1} (1ª) -> {guest_n} ({CONVERSATIONS}ª), marginal {guest_per:.0} bytes\n"
    );
    report += &format!(
        "[4] razão: uma conversa (convidante) = {:.0} linhas de kin_regime; (convidado) = {:.0} linhas\n",
        inviter_per / per_row,
        guest_per / per_row
    );

    panic!("MEDICAO\n{report}");
}
