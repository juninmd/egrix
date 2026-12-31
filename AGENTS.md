# AGENTS.md

`egrix`: CLI em Rust (edition 2021, MSRV 1.88) que lê os transcripts locais de
agentes de IA e acha credenciais vazadas e destinos de rede suspeitos. Uso da
ferramenta: [README](README.md).

## Comandos

Os quatro do CI (`.github/workflows/ci.yml`, em Linux, macOS e Windows). Rode
todos antes do PR:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
```

- Um teste só: `cargo test --locked <parte do nome>`.
- Rodar: `cargo run -- scan` (sem subcomando abre o dashboard, se houver terminal).
- Prints do README: `docs/screenshots/capture/capture.sh`. Mudou o dashboard, o
  relatório HTML ou o `redact`? Regenere.

## Estrutura

Camadas, de fora para dentro. Uma camada não depende das que estão acima dela.

| Camada | Módulos em `src/` |
| --- | --- |
| Entrada | `main.rs` (dashboard num terminal, texto fora dele), `cli.rs` (só argumentos), `commands.rs` (uma função por comando), `tui/` (`app` estado, `ui` desenho, `theme` cores, `mod` teclas) |
| Saída | `report/`: `text`, `json`, `sarif`, `html`, todos do mesmo `Report` |
| Scan | `scan.rs`: transcripts entram, `Report` sai; não imprime nada |
| Domínio | `sources.rs` (onde cada agente guarda o histórico), `rules.rs` (regras e redação), `policy.rs` (regras do usuário e do repositório), `access.rs` (que arquivos uma tool call alcança), `hosts.rs` (vereditos), `guard.rs` (resposta aos hooks e `redact`), `guard_setup.rs` (`--status`, `--install`), `fix.rs` (máscara e undo), `baseline.rs` (arquivo de baseline do time), `context.rs` (trecho redigido, em uma linha por registro), `record.rs` (o mesmo trecho legível e em JSON, para o dashboard), `verify.rs` (pergunta ao provedor), `rotate.rs` (página de rotação de cada provedor), `git.rs` (diretório -> repositório) |
| Base | `text.rs` (blanks sem mudar offsets), `model.rs`, `state.rs`, `paths.rs` (único que monta caminhos sob o HOME), `time.rs` |

Fora disso: `install.sh` e `install.ps1` (comandos de instalação do README),
`update.rs` (auto-update com SHA-256), `assets/rules/secrets.toml`
(regras embutidas), `assets/guard/` (configs impressas por `guard --print-config`)
e `tests/` (o binário de ponta a ponta com HOME temporário).

## Onde mexer

- **Agente novo:** uma entrada em `roots`, em `sources.rs`.
- **Regra de segredo:** `assets/rules/secrets.toml`, com teste em `rules.rs`.
- **Provedor do `verify`:** uma entrada em `probe`, com teste: uma requisição
  read-only à API oficial, host fixo, HTTPS, sem redirect.
- **Página de rotação:** uma entrada em `find`, em `rotate.rs`, com URL fixa tirada
  da doc oficial do provedor.
- **Hook de agente:** formatos só em `guard.rs`, com teste; confira a doc
  oficial linkada em `docs/guard.md`.

## Contratos que não mudam

- Códigos de saída: `0` sem achado novo, `1` achado novo, `2` erro. Exceções:
  `egrix guard` sai `0` sempre que respondeu (a decisão vai no JSON) e
  `egrix redact` sai `0` sempre que escreveu o texto.
- Toda saída mostra o preview redigido, salvo `--reveal`. `state.json` e a
  baseline exportada guardam fingerprints e previews, nunca valores.
- Rede só em `update.rs` e `verify.rs`. O scan é offline e `git.rs` não executa
  `git`. No `verify`, o valor vai só ao provedor que o emitiu e nunca é logado,
  salvo nem posto em mensagem de erro; roda apenas a pedido (`egrix verify` ou
  tecla `v` com confirmação). `rotate.rs` só entrega ao navegador uma URL fixa,
  sem o valor, a pedido (`egrix rotate` ou tecla `o`).
- `egrix guard` roda a cada prompt e tool call: sem rede, sem escrita em disco,
  sem update check.
- Só o binário e `~/.config/egrix/rules/` podem trocar uma regra ou liberar um
  arquivo. O `.egrix.toml` de um repositório só acrescenta proteção: `allow` e id
  repetido são ignorados com aviso.

## Convenções

- Código, comentários, README e mensagens da CLI em inglês.
- Cada módulo começa com um comentário `//!` que diz o seu papel. Erros com
  `anyhow`. Testes unitários no próprio módulo.
- O código compila e passa no clippy sem a feature `tui`: use
  `#[cfg(feature = "tui")]` no que só o dashboard usa.
- `--locked`: mudou dependência, faça commit do `Cargo.lock` junto.

## Segredos em teste

- Nunca faça commit de segredo ou transcript real. Monte tokens falsos em tempo
  de execução (veja `token()` em `tests/cli.rs`). Se o Gitleaks acusar um
  fixture falso, ponha `// gitleaks:allow` na linha.
- Testes não leem nem alteram o HOME real. Os prints usam só os dados
  sintéticos de `docs/screenshots/capture/fixture.py`.

## Release e CI

- Conventional Commits. O merge na `main` publica sozinho (GitHub e crates.io):
  `fix:`/`perf:` patch, `feat:` minor, `!` major; `docs:`, `chore:`, `test:` não
  publicam. Não edite a versão à mão.
- Não renomeie `release.yaml`: o Trusted Publishing do crates.io depende do nome.
- Não remova `validate.yml`: sem workflow do `juninmd/base-actions`, o pr-guard
  central converte os PRs em rascunho.
- Actions fixadas por SHA de commit, menos as do `juninmd/base-actions`, que seguem `@main` de propósito.
