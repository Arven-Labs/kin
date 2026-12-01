# ADR 0031 — Trinco por identidade no `crypto`: v3 de identidade já em v4 é recusado (P30 fatia 3e-ii-a)

- **Status**: **aceito e implementado** (Sessão 27, 2026-11-16). Área de segurança (identidade, AGENTS.md §4): auditado pelo
  `security-auditor` (0 críticos, 3 importantes, 5 sugestões; tabela no fim). É o lado B da 3e; o lado A é o ADR 0030. A **3e-ii-b** (o `chat`
  derruba as conversas v3 já abertas e reabre limpando) segue pendente e é **parte do mesmo objetivo**: sem ela a proteção está incompleta.
- **Relacionados**: ADR 0011 (item 4), 0023, 0027, 0030, P30, P31 (ak), (al), (au).

## Contexto

Um contato C que já viu a identidade X em regime v4 (certificado `Issuer::Authority`) ainda aceitava um certificado v3 (`Issuer::Master`) de X:
quem copiou a mestra de X no `/pair` antigo emite v3 e entra como "device de X". O ADR 0011 pede um **trinco por identidade**: uma identidade em
v4 nunca volta a aceitar v3.

## Decisão

1. **Tabela `kin_regime (identity TEXT PRIMARY KEY)`** no `Provider` (`CREATE TABLE IF NOT EXISTS`, sem migração). `mark_authority_regime`
   (`INSERT OR IGNORE`, monotônico: nunca se desmarca) e `is_authority_regime` (erro de leitura é erro: **falha fechada**).
2. **`credential::verify` recebe `own`** (a identidade do próprio device) e recusa com **`Error::Downgrade`** um certificado v3 de uma identidade
   marcada, depois do tombstone e antes de `Expected`. A regra é `credential::is_downgrade`, a mesma de `CryptoDevice::is_downgraded` (que o `chat`
   usará na 3e-ii-b).
3. **A marca só é gravada depois de aceitar o par**, não em todo `verify` (`credential::mark_regime`): no `join` depois de todas as checagens e antes de
   `into_group`; no `invite` depois do `verify` (que já conferiu `expected`) e antes do `add_members`. Marcar em todo `verify` deixaria um estranho gravar
   estado permanente só por apresentar uma credencial (a mesma falha da 3b, auditoria I1).
4. **A identidade própria fica fora** (nem marcada, nem barrada): um device em modo mestra emite v3 de propósito e convive com irmãos v4 até a migração
   (fatia 6). Dois guardas independentes (`is_downgrade` e `mark_regime`), cada um com teste unitário próprio.
5. **O ramo `Add` de `decrypt` só confere** (`verify` com `own`), não marca: com `MAX_MEMBERS = 2` ele nunca é aceito (P31 (al)). Quando a Fase 5 subir o
   teto, passa a marcar. Desvio do plano, registrado aqui.

## Alternativas descartadas

- **Marcar em todo `verify`**: ver 3.
- **`kin_meta` com chave textual**, ou **derivar do que há nas conversas**: a derivada não sobrevive à conversa apagada pela 3d, que é quando o trinco precisa ficar.
- **Exigir também que X esteja em `trusted`**: amarraria o `crypto` ao conceito de confiança do `chat`; o dono aceitou o trinco a partir de **um** par v4 aceito.

## Consequências e limites (o que este ADR NÃO fecha)

- **Confiança no primeiro uso (TOFU)**: um contato que nunca viu um v4 de X aceita v3 de X. O trinco só anda a partir do primeiro v4 aceito.
- **Não resolve o roubo da mestra** (auditoria I3): quem tem a mestra também chama `certify_authority`, cria a **própria** autoridade e emite devices v4; o
  trinco só vale contra um atacante que fica no regime v3. O resto é a fatia 4 (validade/frescor) e a migração com identidade nova (ADR 0011).
  **Correção (Sessão 62, 2026-12-01, ADR 0048)**: o frescor **não** fecha o I3 (a prova é assinada pela autoridade, e quem tem a mestra certifica a própria);
  fica só a migração com identidade nova.
- **Não protege os irmãos** (auditoria I1, decisão do dono: **fica para depois**, P31): a exceção da identidade própria vale também para um device v4, então um
  "irmão" v3 forjado com a mestra roubada entra nele. Corrigir exige acabar com a convivência v3/v4 da mesma identidade, que o teste
  `a_paired_device_belongs_to_the_master_and_talks_with_a_normal_device` fixa até a migração. **Superado em 2026-12-01 (Sessão 61, P30 bb): ver a
  "Atualização" no fim.**
- **Estado intermediário até a 3e-ii-b** (auditoria I2): quem já aceitou um v4 antes desta versão não tem linha em `kin_regime` (sem backfill); só um handshake
  novo liga o trinco. Numa conversa v3 aberta, o commit ou `Update` do v3 vira `Downgrade` em `verify_continuity` e consome a época (P31 (ao)); a mensagem de
  aplicação segue passando. A 3e-ii-b deve fazer o backfill (marcar os v4 das conversas gravadas) e derrubar as conversas v3 da identidade.
- **A tabela só cresce** (S3): um peer com identidade nova e v4 válido grava uma linha ao ser aceito num handshake, e ela sobrevive à derrubada. Custo pequeno,
  sem teto; mesma família do P31 (au). **Medido e aceito pelo dono em 2026-12-01 (Sessão 60, P30 bd)**, no CI (PR de medição #442, fechado; SHA `3221588`,
  run `46716434825`): **128 bytes por linha** (id de 52 caracteres, tabela mais o índice automático da `PRIMARY KEY`; 100 mil linhas = 12,8 MB); consulta com
  100 mil linhas ~14 µs por `SELECT EXISTS`, igual para presente e ausente (inclui preparar a query); uma conversa MLS custa ~18,3 KB no banco do convidante e
  ~10,3 KB no do convidado (marginal, 20 conversas), ou seja, a linha é ~0,7% a 1,2% do que a conversa que a gerou já ocupa (81 a 143 linhas por conversa). Sem
  teto de conversas no `chat`, o crescimento dominante é o do grupo MLS, não o do trinco. **Teto ou despejo descartados**: recusar acima do teto deixaria quem
  enche a tabela impedir contatos v4 novos, e despejar uma marca desliga o trinco daquela identidade. **Não medido**: o pior caso líquido (o estranho aceito
  revoga o próprio device, o que apaga a conversa e deixa a linha do trinco e a do tombstone; por leitura, o ADR 0024 limita a 16 tombstones por peer e 64 no
  total por 60 s), o custo em disco depois de `VACUUM`, e consumidores da biblioteca `Chat` além da CLI (que abre com portão fechado; a biblioteca abre com `require_invite: false`).
- **Marca antes de `add_members`/`into_group`** (S5): se a operação seguinte falhar, a marca fica (direção segura).

## Provas

- Esqueleto (fiação completa, `provider` sem lógica): 8 testes falharam pela asserção, 5 controles passaram (run 43972646600); verde (43973337183).
- Mutações (branches descartáveis, todas pegas): tirar a checagem do `verify`; marcar sem exigir v4; ignorar `own` nos dois guardas; marcar no `verify`;
  tirar a marcação do `join`. Duas tentativas barraram no compilador (variável sem uso) e foram refeitas.

## Auditoria (`security-auditor`, somente leitura)

| Achado | Gravidade | Destino |
|---|---|---|
| I1: a exceção `own` vale também para device v4 (irmão v3 forjado entra) | importante | ~~decisão do dono: depois~~; **corrigido na Sessão 61 (P31 bb, PR #444)**, ver "Atualização" |
| I2: sem backfill; conversas v3 abertas ficam num estado intermediário | importante | 3e-ii-b; documentado acima |
| I3: o trinco não barra quem emite a própria autoridade v4 com a mestra roubada | importante | documentado; fatia 4 e migração |
| S1: guardas de `own` sem teste isolado; `join` recusado sem teste; falha de gravação no meio de `invite`/`join` sem teste; ordem das recusas sem teste | sugestão | os 2 primeiros **corrigidos** (testes); os outros em P31 (bc) |
| S2: `Add` não marca | sugestão | decisão 5 |
| S3: tabela cresce por estranhos | sugestão | P31 (bd) |
| S4: `Invite` e `DeviceList` ainda ensinam/discam v3 de identidade travada | sugestão | 3e-ii-b |
| S5: marca antes de `add_members`/`into_group` | sugestão | documentado |

## Atualização (Sessão 61, 2026-12-01): o device v4 recusa um v3 da própria identidade (P30 bb)

A decisão 4 ("a identidade própria fica fora") muda **só para quem é v4**. O bloqueio registrado do (bb) ("decisão do dono: depois") foi dispensado pelo dono em 2026-12-01.

- **Regra**: `is_downgrade(cert, own, provider)` recebe `Own { identity, authority }`, derivado do **certificado do próprio device** (`Own::of(inner)`: `authority` = emissor `Authority`). Certificado v4: nunca é downgrade. Mesma identidade: é downgrade **se este device é v4**; um device v3 (modo Master) segue aceitando os próprios irmãos. Outra identidade: consulta o trinco, como antes. `mark_regime` continua sem marcar a identidade própria. Sem tabela nova e sem crescimento.
- **Onde vale**: handshake (`verify` em `join`, `invite`, `Add` e a continuidade do `Update`) e a varredura do `chat` (`is_downgraded` → `scan_one`, que também roda em `on_mls`): um v3 irmão já gravado cai com `PeerDowngraded`, e a CLI diz o que fazer quando a identidade é a própria.
- **Contrato que mudou** (5 testes reescritos, não só ajustados): `pairing.rs` `a_paired_device_belongs_to_the_master_and_talks_with_a_normal_device` virou `a_paired_device_belongs_to_the_master` mais 2 de recusa; `conversation.rs` `a_v3_device_and_a_v4_device_of_the_same_identity_talk_as_that_identity` virou `a_v4_device_refuses_the_welcome_of_a_v3_device_of_the_same_identity`; `regime.rs` `a_device_never_latches_or_refuses_its_own_identity` ficou só para o v3 e ganhou `a_v4_device_refuses_a_v3_device_of_its_own_identity`; `downgrade.rs` `siblings_of_the_same_identity_are_never_dropped` virou `a_v4_device_never_talks_with_a_v3_device` (um teste por papel do handshake) e `a_message_from_a_sibling_never_drops_the_conversation` (da Sessão 59) passou a usar dois v3; mais o fixture de `a_paired_device_reopens_...` (parceiro de outra identidade).
- **Limites**: **I3 segue aberto** (quem tem a mestra roubada cria a própria autoridade e emite devices v4, que o v4 aceita como irmãos: é a fatia 4); **não existe comando de migração** (o roteiro do ADR 0035 é manual: tirar a mestra do device v3 e reparear); quando o v3 é o de menor Peer ID ele convida e fica "pronto" sozinho do lado dele, e só o `join` do v4 recusa (conversa de um lado só, ADR 0039 (c)); `Add` e a continuidade com `Own` errado seguem sem caminho alcançável com `MAX_MEMBERS = 2`.
- **Alternativa descartada** (escolha do dono): exigir também que o irmão v4 seja emitido pela **mesma** autoridade (fecharia a variante do I3 para irmãos, mas toca `kin cold rotate-authority`, ADR 0013).
- **Provas**: PR #444. Rodada de esqueleto (SHA `d8e8244`, run `46724298005`): 7 testes novos falharam por asserção, Format e Clippy passaram; verde no SHA `e4ce4b8` (run `46729188013`, Lab `46729188062`). Seis mutações lidas por nome (ver `SESSIONS.md`, Sessão 61).
