# ADR 0049 — Recusar chaves públicas Ed25519 de ordem pequena na leitura (P31 (c))

- **Status**: aceito em 2026-12-24 (Sessão 95) pelo dono ("confirmo"); área de segurança (criptografia/autenticação, §4 do AGENTS.md).
- **Relacionados**: P31 (c); ADR 0012 (chaves seladas), ADR 0013 (autoridade), ADR 0014 (certificado v4), ADR 0016 (pedido de pareamento), ADR 0022 (tombstone), ADR 0023 (store de tombstone), ADR 0048 (prova de frescor).

## Contexto

O `verify` de Ed25519 do `ed25519-dalek` 3.0.0 é o **não estrito**: ele não rejeita chave pública fraca
(`VerifyingKey::is_weak()`, isto é, `point.is_small_order()`, `verifying.rs:195-201`). O
`libp2p-identity` 0.3.0 expõe só esse `verify` (`ed25519.rs:143-145`), e a documentação do dalek diz
que uma chave fraca "can be used to generate a signature that's valid for almost every message". A
decodificação (`PublicKey::try_decode_protobuf` → `VerifyingKey::from_bytes`) aceita os 8 pontos do
subgrupo de torção normalmente.

O `kin-identity` lia identidade, autoridade, chaves de device, pedido de pareamento e tombstone assim,
sem conferir fraqueza; o `chat` decodificava identidades de payload e do banco do mesmo jeito. Era o
achado (c) da auditoria do certificado de device (P31).

## Decisão

Recusar chave pública Ed25519 de ordem pequena **na decodificação**, no `kin-identity`
(`Error::WeakPublicKey`), usando `ed25519_dalek::VerifyingKey::is_weak()` (a mesma crate e versão que
o `libp2p-identity` já traz no lock). A guarda é uma só (`ensure_strong`, chamada por
`decode_public_key` e por `IdentityId::new`) e vale para todo ponto que lê chave Ed25519 de bytes:

- `IdentityId::new` (agora `Result<Self, Error>`) e `IdentityId::from_base58`;
- `AuthorityCertificate::from_bytes` (identidade mestra e `authority_key`);
- `DeviceCertificate::from_bytes` (identidade v3, `signing_key`, `network_key`);
- `PairRequest::from_bytes` (`signing_key`, `network_key`);
- `DeviceRevocation::from_bytes` (identidade mestra, `signing_key`, `network_key`);
- `Freshness::from_bytes` (pela cadeia `AuthorityCertificate::from_bytes`);
- `public_key_from_ed25519` (32 bytes crus);
- `chat`: `Payload::Sent`, `HistoryChunk` e leituras do outbox por `IdentityId::new` falível.

Os erros de parse continuam os contextuais de cada formato (`InvalidIdentityId`,
`InvalidAuthorityCertificate`, `InvalidPairRequest`, `InvalidRevocation`, `InvalidFreshness`,
`Malformed`); `DeviceCertificate::from_bytes` propaga o erro do decodificador como já fazia para
chave malformada (`WeakPublicKey`). A própria chave mestra gerada localmente usa
`IdentityId::from_trusted` (`pub(crate)`, só `StandaloneIdentity::id`).

## Alternativas descartadas

- **Lista fixa dos 8 pontos comprimidos em código**, sem dependência nova: evita a aresta no lock,
  mas mantém constante de criptografia feita à mão. `is_weak()` é a resposta da biblioteca madura.
- **Trocar `verify` por `verify_strict` em toda verificação**: também rejeita `R` de ordem pequena na
  assinatura, mas muda a semântica de verificação (assinaturas não estritas de outros clientes) e
  **não** recusa a chave fraca na leitura, que é o achado. Fica como limite aberto.
- **Só identidade e autoridade**: deixa `signing_key`/`network_key` de certificado, pareamento e
  tombstone aceitando o mesmo ponto (o `verify_invite` usa `network_key`).

## Consequências e limites

- Só chaves dos 8 pontos de torção são recusadas. Nenhum par gerado pelo kin produz ponto fraco (o
  público é `[scalar]B` no subgrupo de ordem prima); dados legítimos já gravados não mudam. Quem cai
  no erro é só chave artesanal/adulterada: payload vira `Malformed`, linha do outbox com identidade
  fraca é ignorada como byte que não decodifica, parse de certificado/tombstone/prova falha fechado.
- `ed25519-dalek = "=3.0.0"` vira dependência direta de `kin-identity` (já estava no `Cargo.lock` via
  `libp2p-identity`; licença BSD-3-Clause; o lock ganha só a aresta).
- `IdentityId::new` deixa de ser infalível (mudança de API interna ao workspace; todas as chamadas
  atualizadas).
- **Não fecha**: `R` de ordem pequena na assinatura (o `verify` continua não estrito); a verificação
  interna do handshake do `libp2p-noise`; arquivos locais de keypair (`identity.key`, `authority.key`,
  `device.key`); o custo de `is_weak()` não foi medido (decompressão + `is_small_order` no caminho de
  decodificação, não no de assinatura).
- Provas: `crates/identity/tests/weak_keys.rs`, testes em `chat/src/{payload,outbox}.rs`, vetores em
  `project/vetores/torsao-ed25519.py` e a rodada de mutações do PR.
