# ADR 0046: troca de senha das chaves (`kin passwd`)

Status: aceito (P13, Sessão 45).

## Contexto
A senha só podia ser definida (criação ou `--protect`). Sem troca, quem expôs a senha ou quer outra teria de recriar a identidade.

## Decisão
`kin passwd [--data-dir D] [--passphrase-file ARQ] [--new-passphrase-file ARQ]` re-sela `identity.key` ou `authority.key`, `device.key` e `db.key` com a senha nova. Não toca nos bancos (o SQLCipher usa o `db.key` aleatório; só o envelope muda) nem na mestra fria (fora do `--data-dir`, senha própria). `KIN_PASSPHRASE_FILE` é ignorada: com duas senhas ficaria ambíguo.

- **Retomável, não atômico entre arquivos**: cada arquivo é trocado por temp + `fsync` + `rename`, reabrindo antes de substituir. `rekey_open` tenta a senha **nova** primeiro, então repetir o comando pula o que já foi trocado. Antes de gravar qualquer arquivo, `change_passphrase` confere todos (nem velha nem nova abre = aborta sem gravar).
- Recusas: senha nova vazia ou igual, arquivo em claro (isso é o `--protect`), **link simbólico** (o `rename` trocaria o link e deixaria o alvo na senha velha), banco cifrado sem `db.key` (falso sucesso).
- É **re-envelopamento, não rotação**: as chaves não mudam. Quem tem cópia antiga e a senha antiga abre a mesma identidade; a saída disso é identidade nova.

## Alternativas descartadas
- Diário/staging com `rename` em lote: mais código, e o lote também não é atômico.
- Rollback para a senha velha em caso de falha: precisaria guardar a velha em disco; a repetição com a mesma senha nova basta.
- Remover a senha (voltar para claro): enfraquece sem ganho; fora de escopo.

## Consequências / limites aceitos
- **Sem trava de diretório**: dois `kin passwd` ao mesmo tempo, ou um `kin` criando `device.key`/`db.key` durante a troca, podem deixar senhas mistas (recuperável com `old`/`new` certos). O texto manda fechar o kin. Gatilho para travar: o `kin` ganhar outro escritor das chaves. (**Superado na Atualização da Sessão 117**, abaixo: os comandos que escrevem chaves agora têm trava de diretório.)
- Blocos do arquivo antigo podem seguir no disco (mesmo limite do `protect_with`).
- Repetir com **outra** senha nova depois de uma queda falha sem alterar nada; o erro explica.
- Custo: até ~6 derivações Argon2id por arquivo (não medido em tempo real).
- Senha nova sem política mínima (coerente com o ADR 0012).

## Atualização (Sessão 117, P31 (f))

A corrida de dois `kin --protect` com senhas diferentes (e a de um `kin`/`kin pair` criando chaves durante a troca) foi fechada com uma trava exclusiva de diretório em `crates/cli/src/keys.rs` (`DirLock`/`lock_dir`): `File::open(dir)` + `File::try_lock()` — no Unix, `flock(LOCK_EX)` no descritor do diretório, sem arquivo de lock (nada novo dentro do `--data-dir`, e o lock cai em `Drop`/morte do processo).

- **Escopo:** `open_keys` (chat e relay: `--protect`, criação de chaves, `db.key` e migração dos bancos, antes de `files_state`/`decide`), `change_passphrase` (`kin passwd`), `pair::request` e `pair::accept`. No chat a trava é devolvida por `open_keys` e mantida pelo `main` até depois de `open_chat` (cobre a limpeza do `CreatedKeyGuard` e o `Chat::open`), sendo solta antes do laço de rede; no relay é solta antes de `serve_relay`. Em `pair::request` a guarda de diretório de primário/mestra vem depois de `lock_dir` (não há mais a janela entre a leitura e a trava).
- **Fail-fast (`try_lock`):** quem chega com o diretório ocupado falha com `DataDirBusy` (`Debug` = `Display`): "outro comando do kin está usando este --data-dir; espere ele terminar e tente de novo". `kin` e `--serve-relay` imprimem o texto sem aspas; `kin passwd` e `kin pair` ainda convertem o erro para `String` (padrão anterior desses subcomandos), então o `Termination` mostra `Error: "<texto>"` com aspas. O aviso do `kin passwd` passou a dizer "Feche o kin que usa este diretório antes de continuar" (sem a frase antiga "não há trava de diretório").
- **Diretório:** `lock_dir` chama `std::fs::read_dir(dir)` antes de abrir (o `opendir` do Unix usa `O_DIRECTORY`, por leitura do libc: arquivo regular/FIFO comum falham com o erro do SO sem bloquear; FIFO não medido) e então `File::open`/`try_lock`; `change_passphrase`/`pair::accept` convertem o `NotFound` do próprio `lock_dir` nas mensagens de domínio que já existiam e propagam `PermissionDenied`/outros (não usam `Path::exists()`). A janela entre o `read_dir` e o `open` é TOCTOU local, fora do modelo de ameaça (mesmo usuário). O `--data-dir` precisa ser legível pelo dono (o `open(O_RDONLY)` do diretório exige o bit `r`; `0700` já cumpre): um diretório `0300`/sem `r` passa a falhar na trava, onde antes as operações por caminhos conhecidos funcionavam — limite aceito.
- **Limites que ficam:** a trava é advisory (só vale para quem chama `lock_dir`; binário antigo a ignora); não cobre a vida de um `kin` já aberto depois de `open_chat`/`serve_relay`; o prompt de senha do `kin` interativo acontece com a trava na mão (`decide` depende do estado dos arquivos), então outro comando no mesmo diretório falha ocupado até ele terminar; em `kin passwd` e `kin pair` o prompt de senha vem antes da trava (o erro de ocupado só aparece depois de digitar); renomear/trocar o caminho do `--data-dir` (ou um symlink) durante a operação não é coberto (as escritas seguem por `dir.join(...)`); `pair::answer` (só lê `authority.key` e grava `issued/`), `kin keyring save` (lê as chaves para conferir a senha e grava o keyring do SO; se um `passwd` re-selar no meio, o keyring fica velho e a saída segue `kin keyring save`, já avisada pelo `passwd`) e `kin cold` (caminhos próprios, criação exclusiva por `hard_link`) ficam fora. O CLI é Unix; no Unix `File::try_lock` é `flock(LOCK_EX)` e funciona no descritor de diretório aberto só para leitura (não medido em macOS/BSD/NFS/FUSE; o CI roda Linux).
