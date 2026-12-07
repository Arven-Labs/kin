# Roteiro: teste em rede real (P33, ADR 0038)

**Status: escrito em 2026-11-20 e NÃO executado.** Os comandos foram conferidos por leitura contra o cabeçalho de `crates/cli/src/main.rs`, `lab/README.md` e `lab/run.sh`; nenhum foi rodado fora do Docker. Antes de usar, releia o cabeçalho da CLI: as flags podem ter mudado. Quem executa é o dono, com rede própria (a execução está bloqueada até haver uma segunda rede; ver P33 no `PENDING.md`).

**Para que serve.** O ADR 0038 só libera a Fase 4 depois de validar fora do Docker. O lab já cobre NAT sintético (`iptables`), QUIC/UDP e enlace ruim (`netem`). Falta o que só a rede real prova: roteador doméstico (timeout de NAT, hairpin), CGNAT da operadora, a taxa real do DCUtR (~70%, só estimada), relay com IP público e 3 devices em redes distintas.

## Preparação

- **Binário.** O workflow `Lab` (tem `workflow_dispatch`) sobe o artefato `kin` (`target/debug/kin`, build **debug**, retenção de **1 dia**, glibc do Ubuntu 24.04): `gh run download <run-id> -n kin`. Rode na máquina de destino ou copie o arquivo (`chmod +x kin`). Build local neste workspace é barrado (ADR 0009); em outra máquina, compilar lá é decisão sua.
- **Estado limpo** por cenário: um `--data-dir` novo em cada máquina (`/tmp/kin-<cenário>-<a|b>`). Chaves cifradas por padrão (ADR 0012): para repetir sem digitar a senha, use o arquivo de senha como o `lab/passphrase`, ou `--no-passphrase` só em teste.
- **Portão de admissão fechado** (padrão): quem não é conhecido só abre conversa com o token de um convite seu. Entre os dois lados use o link do `/invite` (`--accept LINK`) ou `--dial` **com** `/p2p/<id>`. Não use `--open-admission` em rede real.
- **Anote por rodada**: data e hora, rede de cada ponta (casa, 4G, escritório), roteador e operadora, IPv4/IPv6, e se há CGNAT (IP WAN do roteador diferente do IP público visto de fora).
- **Como ler o resultado.** A CLI imprime `rota com <peer>: direta` ou `rota com <peer>: via relay` (é o que o lab procura). A rota para o **relay** também é "direta", então confira o Peer ID do par e não o do relay. A CLI não diz se a conexão direta é TCP ou QUIC.

## Cenário 1: dois peers em NATs distintos, relay público

Precisa de um relay com IP público (VPS). Sem ele, só o 1B vale.

```bash
# R (VPS, porta aberta no firewall): só relay, sem chat
kin --serve-relay --data-dir /tmp/kin-r --listen /ip4/0.0.0.0/tcp/4001 --external-addr /ip4/<IP-PÚBLICO>/tcp/4001
# anote o Peer ID impresso; o endereço do relay é /ip4/<IP-PÚBLICO>/tcp/4001/p2p/<peer-id-de-R>

# A (rede 1)
kin --data-dir /tmp/kin-a --no-mdns --relay <ENDEREÇO-DO-RELAY>
# digite /invite e passe o link a B por um canal à parte

# B (rede 2)
kin --data-dir /tmp/kin-b --no-mdns --relay <ENDEREÇO-DO-RELAY> --accept <LINK>
```

Esperado (como no `invite` do lab): `conversa cifrada pronta` nos dois e uma mensagem de cada lado chegando; depois, o DCUtR deve trocar o relay por `rota com <outro>: direta`.

- **Medir**: tempo até a conversa ficar pronta; se houve `direta` e em quantos segundos (o lab espera até 45 s); se não houve, o motivo provável (NAT simétrico/CGNAT). Repita **pelo menos 10 vezes** (reinicie os dois com o mesmo `--data-dir` ou use diretórios novos) para ter uma taxa, e anote o tipo de NAT de cada rodada. Esse é o número que o P17 (e) estima em ~70%.
- **1B (sem VPS)**: A e B na mesma LAN ou em redes que se alcancem, sem relay: `kin --data-dir /tmp/kin-a --listen /ip4/0.0.0.0/tcp/4002 --no-mdns` e, em B, `--dial /ip4/<IP-DE-A>/tcp/4002/p2p/<peer-id-de-A>`. Só prova a conexão direta, não o NAT.
- **Relay só em QUIC/UDP** (opcional, P17 a): suba R com `--listen /ip4/0.0.0.0/udp/4001/quic-v1` e `--external-addr` correspondente; repita.
- **Relay cai depois do furo** (`relay-down` do lab): com `rota ...: direta`, derrube o R e mande mensagens; a conversa deve seguir.

## Cenário 2: entrega assíncrona e reconexão

Com a conversa pronta (cenário 1):

1. Encerre A (`/quit`). Em B, digite `teste-1`: esperado `(na fila…)`; com a caixa postal, `(depositada na caixa postal: …)`.
2. Suba A de novo com o **mesmo** `--data-dir` e os mesmos argumentos: esperado `peer: teste-1`. Meça o tempo entre A voltar e a mensagem chegar, **sem** nenhum comando em B (é a rediscagem automática, P32).
3. Repita reiniciando **B** (com A fora) para exercitar a rediscagem pelos endereços gravados em disco (`reconnect-restart`).

4. **Atraso depois de o par perder o estado (P38, ADR 0044 addendum, 2026-11-30).** No Lab, com a conexão antiga morta de pé, a mensagem mandada **depois da troca** leva ~26 s (29 de 30 entre 25,6 e 26,2 s; 1 de 30 em 51,6 s, sem explicação): o pedido cai na conexão morta, falha no timeout de 10 s e o reenvio espera 2 s, depois 4 s. O dono **aceitou** o atraso; esta etapa mede se ele aparece em rede real, que é o gatilho para reabrir.
   - **Preparação (B perde o banco):** em B, `cp` do `--data-dir` para um diretório novo **sem** `mls.sqlite*` (como o `lab/run.sh` faz com `/data2`); mesmo Peer ID, sem o estado MLS.
   - **Corte silencioso, sem FIN nem RST:** com A e B conversando, **desligue a rede de B** (Wi-Fi ou modo avião no aparelho dela) **antes** de matar o processo; matar o `kin` com a rede viva faz o sistema mandar FIN numa conexão TCP e a conexão antiga cai, que é o caso que o P38 **não** mede (QUIC não tem FIN: não medi se ele se comporta como o corte silencioso; hipótese). Não use `iptables` nem derrube a interface por SSH na máquina em que você está conectado: você se tranca fora.
   - **Volta:** religue a rede de B e suba o `kin` com o diretório novo e os mesmos argumentos de antes. Em A, mande `no limbo` e, **depois** de A imprimir `conversa cifrada pronta` de novo, mande `depois da troca`.
   - **Medir:** o instante em que A mandou `depois da troca` e o instante em que B imprimiu `peer: depois da troca`, com `date -u +%FT%T.%N` no momento do envio e os horários dos logs do `kin` (use `ts` ou `... | while read l; do echo "$(date -u +%T.%N) $l"; done`, já que a CLI não imprime horário). Anote também as linhas `(na fila ...)` e `(falha no envio handshake ...: Timeout while waiting for a response)` com o horário. Esperado, se o simulacro vale: ~26 s. Repita pelo menos 10 vezes por combinação de rede.
   - **Não medido até agora:** conexão por relay, QUIC como transporte da conexão antiga e NAT doméstico. Se passar de ~60 s, ou se a mensagem não chegar, reabra o P38 com os horários.

A caixa postal Nostr **publica eventos kind 1059 em relays públicos que não dá para apagar**: use só mensagens de teste e siga o aviso do `lab/README.md` (seção "Roteiro manual: caixa postal Nostr"). Para testar sem publicar, suba com `--no-nostr`; nesse caso só a outbox local e a rediscagem entram.

## Cenário 3: 3 devices em redes distintas (multi-device)

Depende de o `paired-device`/`multi-device` já passar no lab; replique o passo a passo do `lab/run.sh` (funções dos cenários `paired-device` e `revoke-device`), com A (primário), A2 (device pareado) e C (contato) cada um numa rede. Pareamento: `kin cold init`, `kin pair request/answer/accept` (cabeçalho da CLI; o código de comparação é digitado por você). Esperado: o fan-out chega nos devices, `/trust` libera o anúncio de devices, e `/revoke PREFIXO confirmo` é aprendido por C. Anote o que muda em relação ao lab (por exemplo, A2 não achar C sem `--dial`, já que não há mDNS entre redes).

## Cenário 4: aviso de prova de frescor vencida (P30 4e, ADR 0048)

**Executado em 2026-12-06, em loopback (dois `kin` na mesma máquina, binário do artefato do Lab, build debug de `main`), com o relógio de B adiantado por uma biblioteca de `LD_PRELOAD`. Não faz parte do critério do P33 e não usa rede real: o que ele prova é o aviso aparecer na tela, fiação que nenhum teste cobre (`warn_tick` em `main.rs`, P41 ee).** Resultado na seção abaixo.

**O que se espera ver.** Em B, depois de uma prova guardada de A vencer (validade de 7 dias, `TTL_SECS`) e de A ter sido visto nesta execução, em até ~10 min (um tique de `CHECK_EVERY`), uma linha começando com `(a prova de frescor de <identidade de A> que guardo venceu há N dias, pelo relógio deste computador; nada foi bloqueado ...`. **Uma vez por identidade e estado**: o mesmo estado não repete até o kin reiniciar.

**O difícil é o vencimento.** A prova vale 7 dias (`TTL_SECS`), e não há controle de relógio no `kin` nem cenário de vencimento no lab. Duas formas:

1. **Espera real:** B guarda a prova de A; encerre os dois; passados mais de 7 dias, suba B de novo. Leva uma semana.
2. **Relógio do processo de B adiantado** (medido, funciona): uma biblioteca de `LD_PRELOAD` que soma `SKEW_SECS` ao `CLOCK_REALTIME` do processo (`clock_gettime` e `time`), sem tocar o relógio do sistema. O `kin` a respeita (o aviso saiu, ver Resultado). `faketime` (libfaketime) deve servir também, mas **não foi testado**; a biblioteca usada tem ~20 linhas de C e compila com `gcc -shared -fPIC -o skew.so skew.c -ldl`. Mudar o relógio do sistema inteiro afeta TLS e outros programas: evite.

**O que faz o aviso aparecer.** O primário reenvia a prova ao conectar (`expired_notice` diz isso). Medido: com o relógio de B adiantado, a prova **nova** de A chega e B a **descarta** (`(descartado de <peer de A>: criptografia: identidade: prova de frescor vencida)`), então B vê A (`ConversationReady`, o que põe a identidade em `met`) e continua só com a prova velha, vencida pelo relógio dele. Não é preciso `/untrust` nem device pareado. O texto do `/untrust` e do device pareado (P41 n) como outros caminhos de "A não entrega" **não foi medido**.

**Montagem em loopback (medida):**

```bash
# senhas diferentes (a da autoridade não pode abrir a mestra)
kin cold init --master-out master.key --authority-dir a --master-passphrase-file pp2 --passphrase-file pp
# A (primário) e B (identidade própria); --open-admission só por ser loopback, nunca em rede real
kin --data-dir a --passphrase-file pp --no-mdns --no-nostr --open-admission --listen /ip4/127.0.0.1/tcp/4101
kin --data-dir b --no-passphrase --no-mdns --no-nostr --open-admission --dial /ip4/127.0.0.1/tcp/4101/p2p/<peer-id-de-A>
# /trust nos dois lados; os dois processos precisam de stdin aberto (fifo) para ficar de pé em segundo plano
```

`/invite --direct` **não serve em loopback** (só entra IP global no link), por isso o `--dial` com `/p2p/<id>`.

`skew.c` (a biblioteca de `LD_PRELOAD`; só para este teste):

```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <time.h>
int clock_gettime(clockid_t clk, struct timespec *ts) {
    static int (*real)(clockid_t, struct timespec *);
    if (!real) real = dlsym(RTLD_NEXT, "clock_gettime");
    int rc = real(clk, ts);
    if (rc == 0 && clk == CLOCK_REALTIME) { const char *s = getenv("SKEW_SECS"); if (s) ts->tv_sec += atoll(s); }
    return rc;
}
time_t time(time_t *t) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); if (t) *t = ts.tv_sec; return ts.tv_sec; }
```

**Passos:**

1. Com A e B conversando e `/trust` dos dois lados, B guarda a prova de A. Anote a hora (`date -u +%T`).
2. Encerre B (`/quit`). Suba B de novo com o mesmo `--data-dir` e o relógio adiantado: `SKEW_SECS=691200 LD_PRELOAD=$PWD/skew.so kin --data-dir b ... --dial ...` (691200 s = 8 dias; a linha diz "venceu há 1 dia", porque `not_after` é emitida + 7 dias).
3. Deixe o terminal aberto por **mais de 10 min** e **não digite nada** (o aviso sai no tique, sem comando). A CLI não imprime horário: use a hora de modificação do arquivo de log (`stat`), ou o filtro com `date -u` do Cenário 2.
4. **Medir:** o instante da linha, o número de dias, e se ela **repetiu** nos tiques seguintes (esperado: não).

**Fica sem teste de propósito:** `Behind` (falta tombstone). Não li o que provoca esse estado; o `check_all` o cobre por unitário com leitura injetada.

## Resultado (preencher na execução)

| Cenário | Data | Redes / NAT / operadora | Direta? (n de N) | Tempo até conectar | Observações |
|---|---|---|---|---|---|
| 1 (relay + DCUtR) | | | | | |
| 1B (direto, sem relay) | | | | | |
| 1 (QUIC/UDP) | | | | | |
| 1 (relay cai) | | | | | |
| 2 (fila e reconexão) | | | | | |
| 2.4 (atraso depois do reset, P38; n ≥ 10) | | | | | |
| 3 (3 devices) | | | | | |
| 4 (aviso de prova vencida) | 2026-12-06 | loopback, 2 `kin` na VM, binário debug de `main` (run `47554959998`), relógio de B +8 dias por `LD_PRELOAD` | n/a | a linha saiu 10 min 01 s depois de B subir (2º tique de `CHECK_EVERY`; o 1º tem `met` vazio) | "venceu há 1 dia" (correto: emitida + 7 d, relógio +8 d); **não repetiu** no tique seguinte (conferido 2 min 34 s depois dele). Não medido: o aviso sumir com prova nova, `/untrust`, device pareado, `Behind`, rede real |

## Medição: quanto tempo os primários ficam fora do ar (P41, ADR 0048)

Não depende de rede real nem entra no critério do P33; precisa de **uso real por dias**, com contatos de verdade. É o dado que a decisão 3 do ADR 0048 pedia antes de recusar ao vencer (dispensado em 2026-12-06, ainda pendente) e que diz se reabre o P41 (n).

1. Use o kin normalmente, com o contato aceito (`/trust` nos dois lados).
2. Uma vez por dia, **na mesma hora**, digite `/proofs` e anote a data e a hora (a CLI não imprime horário), cada linha, **e a que device do contato você estava conectado** (o primário ou um pareado; o `/proofs` não diz). A linha de cada contato diz "emitida há X, vence em Y" (ou "venceu há").
3. O que ler: o primário reemite a cada 24 h **com o kin dele aberto** (a conferência é de 10 em 10 min, então uma prova saudável chega a ~24 h 10 min) e reenvia ao conectar, só a quem está conectado ao device dele (sem caixa postal). Idade **bem acima de 24 h 10 min** = não recebi prova mais nova. Causas que o relatório **não distingue**: (a) primário desligado; (b) eu não conectei a ele; (c) eu só conectei a um device **pareado** dele, que nunca entrega prova (P41 (n)); (d) ele não me aceita (nunca aceitou ou deu `/untrust`); (e) a prova nova **perdeu no rank** (P41 (a): o primário está no ar e conectado, mas o kin descartou a prova; aparece o aviso de prova não guardada na tela, **anote essa linha**). Por isso a anotação do passo 2: sem ela, (c) vira "primário fora do ar". Idade **perto de 7 dias** = quase barrado (a 4f descarta o que o contato manda e recusa o envio a ele; saída: prova nova ou `/forget-proof`).
4. Registre em `SESSIONS.md`: o período, o número de amostras por contato, a **idade máxima** vista por contato (o tempo fora do ar fica entre a idade menos 24 h 10 min e a idade: é um **teto**, não o tempo) e se algum contato chegou a "venceu há". Dê um rótulo a cada contato à mão (anote o prefixo de 8 caracteres da identidade ao lado do rótulo, só no seu caderno) e use só o rótulo no registro; não cole a identidade em `SESSIONS.md`.
5. Limite: é amostragem, não registro. Um primário que caiu e voltou entre duas amostras não aparece.
6. Só contam as identidades vistas **nesta execução** do kin (`ConversationReady`); reiniciar o kin reinicia a amostragem, e a 1ª amostra de um contato que ainda não reconectou não o lista. A linha "sem prova guardada (ou identidade não aceita)" só conta para quem você já aceitou com `/trust`; o `/proofs` não separa os dois casos. Nada disto foi exercitado em uso real.

## Critério de pronto do P33

- Cenário 1 rodado em **pelo menos duas combinações reais de rede**, com taxa de furo medida (N ≥ 10 por combinação) e a conversa **seguindo por relay** quando o furo falha.
- Cenário 2 rodado: fila + reconexão sem comando, nas duas direções, e a etapa 4 (atraso depois do reset, P38) medida com horário.
- Resultado e os números reais em `SESSIONS.md`, e o P17 (e) atualizado com a taxa medida.
- Se algo reprovar, vira pendência nova (com o tipo de NAT) **antes** de a Fase 4 começar; se tudo passar, o ADR 0038 ganha a linha "validado em rede real em <data>".

## Fora do roteiro

Teste de carga, relay com muitos circuitos, segurança do relay (`--relay-max-bytes`, `--relay-max-circuits`) e a porta C (SimpleX como mailbox): não fazem parte do P33.
