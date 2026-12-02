# ADR 0048 — Prova de frescor da identidade (P30 fatia 4, ADR 0011 decisão 5)

- **Status**: **aceito em 2026-12-01 (Sessão 62)**; só a fatia 4b (o formato) está em implementação nesta sessão. Área de segurança (assinatura nova, §4 do AGENTS.md).
- **Relacionados**: ADR 0011 (decisão 5, C2), ADR 0013 (autoridade), ADR 0014 (certificado v4), ADR 0022 a 0029 (tombstones), ADR 0031 (trinco), ADR 0033 (convite com expiração, que deixou esta prova "para depois"), P30.

## Contexto

O ADR 0011 tornou o frescor **obrigatório**: revogação só por push faz "não recebi" ficar indistinguível de "não revogado". O ADR 0033 entregou a metade barata (expiração do convite) e descartou `not_after` no certificado de device por mudar o formato e exigir renovação por device. Resta o buraco que o ADR 0011 já chamava de "janela ilimitada para contato offline": um contato que **nunca recebeu** o tombstone de um device roubado (offline, ou cujo único par é o próprio device roubado, que não repassa) segue aceitando-o para sempre. O tombstone chega por push (ADR 0024/0025), reenvio ao conectar (3c-ii-b) e repasse, mas nada obriga o contato a **saber** que está desatualizado.

## Decisão (dono, 2026-12-01)

1. **Prova por identidade, assinada pela autoridade.** O primário (que tem a chave de autoridade, ADR 0013) emite periodicamente uma declaração `Freshness`: "nesta data, o conjunto de tombstones desta identidade tem este resumo, e vale até tal data". Um device roubado não tem a chave de autoridade, então não consegue emitir prova nova; consegue repassar a última boa até ela vencer. **A janela de exposição de um contato offline passa a ser a validade da prova**, não ilimitada (isto só vale de fato com a fatia 4f, abaixo).
2. **Validade de 7 dias, reemissão a cada 24 h** pelo primário quando está de pé. O teto de 7 dias é o mesmo do convite (ADR 0033) e é conferido na leitura.
3. **Ao vencer, só avisar nesta versão.** A recusa (derrubar ou barrar a identidade sem prova fresca) liga a disponibilidade de todos os contatos à do primário; entra numa fatia própria, depois de medir com uso real quanto tempo os primários ficam fora do ar. **Enquanto só se avisa, a janela segue ilimitada**: o aviso diz ao contato que a prova venceu, não impede nada.
4. **Formato** (mesmo desenho do tombstone, ADR 0022; não se inventa criptografia): `Freshness` = emissor (`AuthorityCertificate`, a cadeia mestra → autoridade viaja dentro), `issued_at` e `not_after` (segundos Unix, u64), `RevocationSummary { count: u32, digest: [u8; 32] }` e assinatura Ed25519 da **chave de autoridade**, com domínio próprio `kin/freshness/v1` (diferente dos de tombstone, certificado e convite). Fio `"KFR" | 1 | len16 emissor | issued_at | not_after | count | len16 digest | len16 assinatura`, com teto de tamanho antes do parse.
5. **Resumo dos tombstones**: SHA-256 com domínio (`kin/freshness-revocations/v1`) sobre a lista **ordenada** das triplas de chaves (MLS, rede, Nostr) de cada tombstone que o emissor conhece da identidade, mais `count`. A tripla, e não o `cert_hash`, é a chave do store (`kin_revocations`, ADR 0023) e do `DeviceRevocation::revokes`: dois tombstones da mesma tripla contam uma vez. O contato compara com o que tem; divergência = faltam tombstones (a ação é da fatia 4c).
6. **Leitura** (`verify_at(now)`): confere a assinatura e a cadeia inteira; recusa `issued_at` mais de 5 minutos no futuro (um emissor malicioso não trava o contato com `issued_at` enorme: a lição do `seq = u64::MAX` do ADR 0011); recusa `not_after <= issued_at` e validade acima de 7 dias; `now >= not_after` é "vencida" (erro distinto de inválida). Relógio que falha (`now_secs()` 0) falha fechado.
7. **Só a autoridade assina.** Um device pareado não tem a mestra; o modo Master não tem autoridade e fica sem prova (sem frescor, como hoje).

## O que o frescor NÃO fecha

- **Mestra roubada (I3 do ADR 0031)**: quem tem a mestra certifica a **própria** autoridade e assina as próprias provas "frescas". Para identidade v4 a mestra é fria e o ADR 0011 trata mestra roubada como identidade perdida (migração para identidade nova). O ADR 0031 e o PENDING jogavam o I3 para "a fatia 4"; a leitura de 2026-12-01 não o sustenta, e **o I3 passa a ser registrado como fora do frescor**.
- **Autoridade (primário) roubada (T4 do ADR 0011)**: o ladrão emite provas válidas. A resposta é a rotação da autoridade pela mestra fria (ADR 0013); a regra "a autoridade mais nova vence" é da fatia 4f.
- **Contato que só alcança o device roubado**: enquanto só avisa, nada o impede de seguir conversando com o roubado.

## Alternativas descartadas

- **`not_after` no certificado de device** (v5): mais simples de verificar (sem store), mas muda o formato, exige que cada device renove com o primário e um device offline por mais que a validade perde a identidade (ADR 0033).
- **Prova assinada pela mestra fria**: exigiria a mestra online todo dia, o que desfaz a mestra fria.
- **Recusar ao vencer já na primeira versão**: ver decisão 3.
- **Não fazer** (aceitar o limite): mantém a janela ilimitada; descartado pelo dono.
- **Resumo por `cert_hash`**: o tombstone é por tripla de chaves, e o certificado reemitido muda o hash sem mudar a revogação.

## Fatias (cada uma um PR, com plan mode, testes primeiro e mutações)

- **4b — o formato** (Sessão 62): `Freshness` no `identity`: emitir, serializar, ler e verificar; sem canal, store nem política. É o único código desta sessão.
- **4c — canal e store**: `Payload::Freshness` (tag 8, sempre processado, repassável como o tombstone), `kin_freshness` por identidade no `crypto` (guarda a de maior `issued_at` da autoridade corrente), comparação do resumo com os tombstones do store.
- **4d — emissão**: o primário da CLI reemite a cada 24 h e entrega aos contatos (por MLS e pela caixa postal por identidade); um comando para reemitir à mão.
- **4e — aviso**: `ChatEvent` e linha na CLI ("a prova de X venceu há N dias"), dizendo o que a faz sumir (o primário reemitir).
- **4f — recusa ao vencer** (decisão do dono depois de medir) e a regra "autoridade mais nova vence" na rotação.

## Consequências e limites

- Relógios: leitor adiantado considera vencida uma prova válida; atrasado aceita a vencida por esse desvio. A tolerância de 5 minutos é só para o futuro.
- O resumo é da identidade inteira (não por device): uma prova não diz **qual** tombstone falta, só que há divergência.
- Uma prova repassada por um device roubado é válida até `not_after`: o desenho limita a exposição, não a elimina.
- A privacidade não muda: a prova só circula entre quem já conversa com a identidade.
- **Não validado por mim**: se o resumo por tripla ordenada cobre todo caso de tombstone reemitido (o previsto é colapsar na tripla) e o comportamento com relógios muito diferentes.

## Atualização 4c (Sessão 63, 2026-12-02; PR #462)

A fatia 4c foi implementada. O que ficou diferente do texto acima, e por quê:

- **Sem repasse** (decisão do dono, 2026-12-01). A decisão da fatia 4c dizia "repassável como o tombstone". O repasse não tem consumidor antes da emissão (4d), e repassar a última prova boa é exatamente o que um device roubado faz até ela vencer; a 4c só recebe e grava. O repasse (e a cota global que ele pede, P41 (e)) entra na 4d.
- **Ordem do store: `(created_at da autoridade, issued_at)`**, não só `issued_at` (decisão do dono). Isto **antecipa** um pedaço da regra "a autoridade mais nova vence" que o texto reservava à 4f: sem ele, uma autoridade já substituída, com a chave ainda em mãos, deslocaria a prova da nova com um `issued_at` maior. Só vale para quem **já guarda** a prova da autoridade nova; quem só viu a velha guarda a velha.
- **`created_at` da autoridade tem teto no futuro** (mudança minha, fora do plano, reversível; auditoria da 4c, I1): `store_freshness` recusa `created_at > now + 5 min`. O certificado `KAUT` não tem validade e o valor vem do relógio da máquina fria; sem o teto, um `created_at` enorme prenderia o frescor da identidade àquela autoridade. **Não cobre o relógio atrasado**: a rotação com relógio atrasado perde no rank em silêncio (P41 (a)).
- **Relógio quebrado falha fechado nos dois lados**: `store_freshness` recusa `now == 0` (como a decisão 6) e `Chat::freshness_of` devolve erro em vez de "não vencida" (auditoria, I2).
- **`Chat::freshness_of(identity)`** devolve `FreshnessReport` (`issued_at`, `not_after`, `expired`, `proof_count`, `local_count`, `matches`) sem evento nem aviso. `matches == false` **não diz a direção**: faltar um tombstone aqui e ter recebido um depois da emissão dão o mesmo resultado (P41 (g)).
- **Cota de recebimento** própria, de 4 por peer na janela de 60 s, contando toda tentativa (também as recusadas), com a verificação custando 2 Ed25519 (a da mestra sobre a autoridade e a da autoridade sobre a prova), não 3. Valor **escolhido, não medido**.
- **Prova vencida** é recusada ao gravar; a já gravada **não** é apagada ao vencer, e `freshness_of` a devolve com `expired`.
- **Limites herdados** para a 4d/4e: P41 (a) a (g).

## Atualização 4d (Sessão 64, 2026-12-02; PR #480)

A fatia 4d foi implementada. O que ficou diferente do texto da seção "Fatias", e por quê:

- **Sem caixa postal** (decisão do dono, 2026-12-02). A prova sai pelo mesmo caminho do tombstone: `Chat::broadcast_freshness` cifra e transmite aos contatos **conectados** (`transmit`, fora da outbox e sem ack), e `announce_freshness` a reenvia ao conectar. Um contato offline só a recebe quando reconectar **com o processo do primário aberto**: o reenvio vive em memória. Isto limita "a janela de um contato offline passa a ser a validade da prova" (decisão 1) a quem reconecta com o primário no ar; a 4f precisa medir isso antes de recusar. A entrega pela caixa postal por identidade não foi lida nem medida.
- **Sem repasse e sem cota global** (decisão do dono). O repasse e o teto global (P41 (e)) ficam para uma fatia 4d-2, se a medição pedir. `broadcast_freshness` só aceita a identidade **própria** (`proof.identity() == device.identity()`), e `announce_freshness` reenvia **só a prova que este device emitiu** (`emitted_freshness`), nunca a gravada: **mudança do worker, fora do plano, reversível, a confirmar pelo dono.** Custo: um device pareado nunca entrega prova, e um contato que só alcança um pareado, com o primário desligado, nunca recebe prova nova.
- **Emissão:** só o primário (a CLI tem a `AuthorityIdentity`; o `Chat` nunca assina). Emite ao subir, a cada 24 h pelo relógio de parede (tique de 10 min; **não** `interval(24 h)`, ver abaixo) e por `/freshness`. TTL = `MAX_TTL_SECS` (7 dias). Resumo = tombstones da identidade **própria** (`Chat::own_revocations`, filtro no SQL, sem teto de linhas); primário sem tombstones emite com `count = 0`. `issued_at = max(now, último + 1)` (fecha P41 (f)); `now == 0` não emite.
- **Por que tique de 10 min e não `interval(24 h)`:** o `Instant` do tokio embrulha `std::time::Instant`, que no Linux usa `CLOCK_MONOTONIC` (lido em `tokio-1.54.1/src/time/instant.rs` e `library/std/src/sys/time/unix.rs`). Que esse relógio não conta a suspensão vem do `clock_gettime(2)`, **não lido**. Se for assim, um primário ligado 2 h por dia reemitiria a cada ~12 dias de parede, acima do TTL de 7 dias.
- **`NotKept` é resultado, não sucesso:** o store pode já guardar prova igual ou melhor (relógio atrás da última, autoridade mais velha com `created_at` maior, P41 (a)). `broadcast_freshness` devolve `FreshnessBroadcast::NotKept` e a CLI diz que **não** emitiu; `last_issued` não anda e o tique tenta de novo (uma linha por texto novo, não uma a cada 10 min). Não se semeia `last_issued` pelo store: reforçaria um `issued_at` espúrio no futuro.
- **Cota do receptor:** o reenvio ao conectar é no máximo um por 120 s por peer (`revocation_resend_gap`) e o broadcast também marca esse peer; o `/freshness` manual **não** tem trava (a 5ª emissão em 60 s é descartada pelo receptor com `FreshnessRateLimited`).
- **Não corrigido aqui, vai para o PENDING (P41):** contato que eu aceito mas que não me aceita recebe prova a cada conexão e o receptor imprime erro; `/revoke` não reemite a prova (o resumo fica defasado até 24 h e a 4e avisaria divergência falsa); relógio com desvio acima de 5 min dá `InvalidFreshness` sem causa clara; o reenvio de tombstones (`REVOCATIONS_RESEND_MAX = 4`, sem cursor) pode nunca convergir com mais de 4 faltando.
- **Provado** (13 mutações lidas por nome, ver `SESSIONS.md`, Sessão 64): a identidade própria no broadcast, a ordem de `emitted_freshness`, `freshness_sent`, a fronteira de vencida, `accepts_identity`, o intervalo, a fonte do reenvio, o filtro de `own_revocations` (só pela camada de baixo, `issue_freshness`), `due`, `issued_at` crescente, `now == 0` e o TTL. **Não provado:** a fiação em `main.rs` (braço do `select!`, `/freshness`), o ponto do Welcome e a rede real.
