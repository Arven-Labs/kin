# ADR 0021 — O `kin` normal abre um `--data-dir` pareado (P30 fatia 2d-ii-b)

- **Status**: aceito e implementado no `cli` (Sessão 25, 2026-11-14, PR #198). Área de identidade e chaves (AGENTS.md §4): auditado
  pelo `security-auditor` (sem críticos, 1 importante corrigido; tabela no fim) e com 3 mutações pegas. **Nenhum formato de fio novo** e
  nenhuma mudança em `identity`, `crypto` ou `chat`: só a CLI passa a usar o `Chat::open_paired` (ADR 0018).
- **Relacionados**: ADR 0017 (`open_paired`), 0018 (`Chat::open_paired`), 0020 (`kin pair`), P30, P31.

## Contexto

Depois do `kin pair accept` (ADR 0020), o diretório tem `primary.id`, `device.key` e o `mls.sqlite` com o certificado v4, mas o `kin`
normal só conhecia mestra e primário: via só `device.key`, tratava o diretório como novo e **geraria uma mestra**, o oposto do que o
pareamento autenticado existe para evitar.

## Decisão

1. **`primary.id` decide o modo.** É o único arquivo que só o `kin pair request` cria. `load` o testa antes de tudo e chama
   `load_paired`; `LocalIdentity::Paired(IdentityId)` carrega só a identidade pública.
2. **`load_paired` nunca cria chave.** Exige `device.key` existente; recusa `--pair` e a presença de `identity.key`, `authority.key` ou
   `authority.cert` (um pareado não guarda mestra nem autoridade); `--protect` só cifra o `device.key`.
3. **`provider()` virou `Option`**: o pareado não certifica nada (o certificado já está no banco), então não há um provider falso. Em
   `main`, `Some` → `Chat::open`, `None` → `Chat::open_paired(&id, ...)`, que confere a identidade a cada abertura (ADR 0017).
4. **Trinco v4 só na CLI**: `ensure_current_issuer` recusa certificado de emissor `Master` (v3) num pareado. Cobre o único ponto de
   abertura do `Chat` na CLI; o trinco geral (e no `Chat::open_paired`) é da fatia 3 (P31(o)). **Atualização (Sessão 27): o trinco passou para
   `Chat::open_paired` e a instalação (3e-i, ADR 0030); a CLI fica como defesa em profundidade.**
5. **Contatos confiáveis (P30 (s)): `trusted` começa vazio** e segue o fluxo existente (`/trust` na primeira conversa; irmãos são
   confiados por construção). É o comportamento do `--pair` antigo: não há regressão. Descartadas: mandar a lista junto do pareamento
   (formato de fio novo, exige revisão externa) e confirmação extra por contato.
6. **Estado sem identidade não é diretório novo** (auditoria I1): `load` recusa quando há `mls.sqlite` mas nenhuma `identity.key` (e
   nenhum `primary.id`/autoridade, que são roteados antes). Antes só o `--pair` fazia essa checagem.
7. A mensagem de `primary.id` corrompido (ADR 0020) deixou de mandar **apagar** o arquivo: manda regravar com a identidade conferida ou
   usar um diretório novo (apagar levava a um beco: `kin pair request` dá `AlreadyPaired`).
8. O anúncio "device pareado ... certificado v4" só sai depois de `Chat::open_paired` e `ensure_current_issuer` passarem.

## Alternativas descartadas

- **Provider "vazio" para o pareado**: esconderia o requisito de identidade esperada (mesmo argumento do ADR 0018).
- **Detectar o pareado pela ausência de `identity.key`**: um diretório novo também a não tem.
- **Exigir `Issuer::Authority` dentro do `Chat::open_paired`**: toca `chat`/`crypto` auditados; fica para a fatia 3.

## Consequências

- Um device pareado só conversa com contatos depois do primeiro `/trust` (ou de sincronizar com o primário); conversas e histórico
  chegam normalmente, o que espera é o processamento da lista de devices de quem convidou.
- Um diretório com `mls.sqlite` e sem identidade passa a falhar também no modo mestra (antes gerava identidade nova por cima do banco).

## Limites conhecidos e o que não foi validado

- **Lab com 2 processos e NATs** (2d-iii) e uso real em 2 máquinas; o `Chat` de um pareado válido tem teste pelos helpers da CLI (`open_keys` + `open_chat`, Sessão 125, PR #1170, caracterização); a fiação do `main`/processo real (`configure_chat`, anúncio, relays/Nostr) segue sem teste e só no lab (2d-iii).
- ~~**Prompt de senha antes de falhar** (S1): `files_state` não conhece `primary.id`; num pareado sem `device.key`, o `kin` pede a senha
  duas vezes e só então falha; num pendente termina em `NotPaired` com mensagem que não cita `kin pair accept`.~~ **Fechado na Sessão 123
  (PR #1153):** `files_state`/`decide` reconhecem `primary.id` (`PairedWithoutDeviceKey`/`PairedWithForbiddenKey`, recusa antes de qualquer
  prompt/leitura de senha) e o `NotPaired` em modo pareado vira `PairedCertificateMissing` (`Debug` = `Display`) citando `kin pair accept`/
  `kin pair request`; redação do erro novo escolhida pelo dono por delegação em 2026-12-30. Limite restante: `primary.id` como link
  pendurado/FIFO/diretório com `device.key` ausente cai na mensagem de `device.key` ausente; ~~com `device.key` presente, o prompt ainda vem
  antes de `read_primary_id` falhar; o link pendurado via `load` foi coberto na Sessão 124 (PR #1164), e o FIFO trava em `read_primary_id`
  (P31 (ae))~~ **fechado na Sessão 125 (PR #1170):** `read_primary_id` checa o tipo com `std::fs::metadata` antes de `File::open` (FIFO/ELOOP
  não travam; recheca `file.metadata().is_file()` depois do open) e `files_state` valida `primary.id` com `device.key` presente antes do
  `decide`/senha; limites restantes: troca do caminho entre `metadata` e `File::open` (TOCTOU; `O_NONBLOCK`/dependência nova) e FIFO em
  `device.key`/`identity.key`/`authority.key` no `files_state`/`key_file_is_sealed` (pré-existente, fora do escopo).
- ~~`Mixed` + `--protect` em pareado dá mensagem incoerente com a primeira~~ (S2), **fechado na Sessão 123 (PR #1153)** (chave de
  mestra/autoridade junto de `primary.id` é `PairedWithForbiddenKey` e `decide` recusa antes de `--protect`); `Chat::open_paired` abre o
  banco v3 e cria o `.outbox.db` antes de a CLI recusar (S4, resíduo baixo).
- **`primary.id` não é autenticado nem ligado ao `device.key`** (S5): quem escreve no diretório troca `primary.id` e o certificado do
  banco juntos. É a premissa do ADR 0017; endurecer (gravá-lo dentro do `device.key` cifrado) fica como ideia.
- ~~Sem teste de `open_keys`/`decide` com `primary.id`~~ **coberto em parte na Sessão 123 (PR #1153):** `files_state`/`decide` com
  `primary.id`, `open_keys`/`--serve-relay` nos dois estados inválidos, chave proibida como link pendurado e pareado pendente real.
  **Fechado o que é testável na Sessão 124 (PR #1164):** `--protect` em pareado válido ponta a ponta (`load` e `open_keys`, com
  idempotência) e `primary.id` como link pendurado via `load` (`PairedWithoutDeviceKey` + falha "primary.id sumiu..." sem criar chave).
  ~~**Continua aberto:** `primary.id` como FIFO **trava** em `read_primary_id` (`pair.rs:207-220` abre com `File::open` antes do
  `is_file()`; confirmado com `mkfifo` + `open` sob `timeout 2`), com `device.key` presente o `decide` ainda pede senha antes de
  `read_primary_id` falhar, e o `Chat` aberto pela CLI segue só no lab (2d-iii)~~ **fechado na Sessão 125 (PR #1170):** `read_primary_id`
  checa o tipo com `metadata` antes do `open` (FIFO/ELOOP não travam; erro que não é `NotFound` é erro de leitura), `files_state` valida
  `primary.id` com `device.key` presente antes do `decide`/senha, e o `open_chat` de pareado válido tem teste de caracterização pelos
  helpers da CLI (`open_keys` + `open_chat`); restam a janela TOCTOU `metadata`→`open` e o FIFO em `device.key`/`identity.key` no
  `key_file_is_sealed`/`files_state` (pré-existente, fora do escopo).

## Parecer do `security-auditor` e como foi tratado

Sem críticos; confirmou que `load` nunca cria chave com `primary.id` presente, que a mistura com mestra e autoridade é recusada antes de
qualquer leitura e que `Chat::open_paired` confere a identidade a cada abertura.

| Achado | Gravidade | Tratamento |
|---|---|---|
| I1: sem `primary.id`, o diretório pareado caía no ramo "novo" e gerava mestra | importante | **feito**: `load` recusa estado sem identidade; mensagem de `primary.id` ajustada; 2 testes falharam antes (run 43642173147) |
| S1: senha pedida antes de falhar; `NotPaired` sem dica | sugestão | **feito** (Sessão 123, PR #1153; redação nova delegada pelo dono) |
| S2: `Mixed` + `--protect` em pareado | sugestão | **feito** (Sessão 123, PR #1153) |
| S3: anúncio antes de conferir; texto "próxima fatia" obsoleto; ADR 0021 inexistente | sugestão | **feito** |
| S4: v3 barrado depois de abrir o `Chat` | sugestão | **pendência** (fatia 3, P31(o)) |
| S5: `primary.id` não autenticado | sugestão | **documentado** (premissa do ADR 0017) |
| S6: symlink/TOCTOU | sugestão | sem exploração (mesmo nível de P31(h)) |
| S7: lacunas de teste | sugestão | **feito o testável** (Sessões 123/124, PRs #1153/#1164): `--protect` em pareado válido ponta a ponta, idempotência e `primary.id` link pendurado via `load` cobertos; FIFO trava em `read_primary_id` (P31 (ae)), `primary.id` link/FIFO/diretório com `device.key` ausente segue com mensagem de `device.key` ausente; ~~`decide` pede senha antes de `read_primary_id` falhar~~ **fechado na Sessão 125 (PR #1170)** junto com o FIFO em `read_primary_id` e o `open_chat` dos helpers da CLI |
