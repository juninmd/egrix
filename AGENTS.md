# AGENTS.md

Orientações para agentes de código (Claude Code, Codex, Copilot, Gemini etc.)
que trabalham neste repositório. Para o uso da ferramenta, veja o
[README](README.md).

## O que é o projeto

`egrix` é uma CLI em Rust (edition 2021, MSRV 1.88) que lê os transcripts
locais de agentes de IA e encontra credenciais vazadas e destinos de rede
suspeitos. O scan roda offline e redige todo valor que imprime. A rede só é
usada pelo auto-update (GitHub Releases) e por `egrix verify`, que o usuário
dispara para perguntar ao provedor se uma credencial ainda é válida. É publicada no crates.io e como binários nos
releases do GitHub.

## Estrutura

```
src/
  main.rs       entrada: dashboard num terminal, resumo em texto fora dele
  cli.rs        só argumentos (clap derive), nenhum comportamento
  commands.rs   uma função por comando; sem lógica de scan própria
  scan.rs       transcripts entram, `Report` sai; não imprime nada
  sources.rs    onde cada agente guarda o histórico (adicionar agente = uma entrada em `roots`; opencode também mapeia sessão -> diretório)
  rules.rs      regras de segredo, matching e redação (puro sobre texto)
  guard.rs      resposta aos hooks dos agentes (`egrix guard`), puro sobre JSON
  guard_setup.rs  status e instalação da config de hook de cada agente (`--status`, `--install`)
  hosts.rs      extração de hosts e veredito (flagged / unknown / allowed)
  text.rs       troca `\n` escapado e códigos de cor por espaços antes do matching, sem mudar offsets
  git.rs        diretório de trabalho -> repositório, lendo `.git/config` sem rodar git
  fix.rs        mascaramento (`[REDACTED:<id>]`) e undo
  context.rs    trecho legível do transcript, já redigido
  state.rs      o que o usuário decidiu; só fingerprints e previews, nunca valores
  paths.rs      único lugar que monta caminhos sob o HOME (XDG respeitado)
  model.rs      tipos compartilhados
  time.rs       dias desde 1970-01-01 UTC, sem dependência de data
  update.rs     auto-update verificado por SHA-256
  verify.rs     validação opt-in da credencial na API oficial do provedor
  report/       saídas text, json e sarif, todas do mesmo `Report`
  tui/          dashboard ratatui: app (estado), ui (desenho), mod (teclas)
assets/rules/secrets.toml   regras embutidas no binário
assets/guard/               configs de hook e plugin do opencode impressos por `egrix guard --print-config`
tests/cli.rs                testes ponta a ponta do binário com HOME temporário
docs/screenshots/           prints/GIFs do README e o script que os regenera
```

Camadas, de fora para dentro: `cli`/`commands` e `tui` -> `report` -> `scan`
-> `guard`, `guard_setup`, `sources`, `git`, `rules`, `hosts`, `context`, `fix`, `verify` -> `text` -> `model`, `state`,
`paths`, `time`. Uma camada não depende das que estão acima dela. O scan é uma
função pura de arquivos para `Report`; toda saída, inclusive o dashboard,
renderiza esse mesmo relatório.

## Build, testes e lint

Rode antes de abrir PR; é exatamente o que o CI (`.github/workflows/ci.yml`)
executa em Linux, macOS e Windows:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo clippy --all-targets --no-default-features --locked -- -D warnings
```

- Warnings de clippy quebram o CI (`-D warnings`), nas duas configurações de
  features.
- A feature `tui` (padrão) liga o dashboard. O código tem que compilar e passar
  no clippy sem ela: use `#[cfg(feature = "tui")]` em tudo que só o dashboard
  usa.
- `--locked`: não altere o `Cargo.lock` sem necessidade; se adicionar ou
  atualizar dependência, faça commit do lock junto.
- Build de release: `cargo build --release --locked`.
- `.github/workflows/validate.yml` chama o `reusable-validate.yml` de
  `juninmd/base-actions` (varredura de segredos no intervalo do PR e
  `cargo audit`). Não remova: sem nenhum workflow do base-actions, o pr-guard
  central converte os PRs deste repositório em rascunho. Fixture de teste com
  segredo falso que o Gitleaks acusa leva `// gitleaks:allow` na linha.
- Rodar localmente: `cargo run -- scan`, `cargo run -- secrets`,
  `cargo run -- egress` (sem subcomando abre o dashboard se houver terminal).

## Convenções de código

- Formatação via `rustfmt.toml` (`max_width = 140`,
  `use_small_heuristics = "Max"`). Sempre rode `cargo fmt`.
- Cada módulo começa com um comentário `//!` explicando o seu papel; mantenha
  isso ao criar ou mudar módulos.
- Testes unitários ficam no próprio módulo (`#[cfg(test)] mod tests`); testes
  de CLI ficam em `tests/cli.rs` e usam `tempfile` para um HOME descartável.
- Use `anyhow` para erros. Códigos de saída: `0` sem achados novos, `1` achados
  novos, `2` erro. Não mude esse contrato. Exceção: `egrix guard` sai `0`
  sempre que respondeu (a decisão vai no JSON, como os hooks exigem) e `2` em
  erro.
- `egrix guard` roda a cada prompt e tool call: nada de rede, nada de escrita
  em disco e sem o update check em background. Formatos de hook de cada agente
  ficam só em `guard.rs`, com teste; ao mudar um, confira a doc oficial
  linkada em `docs/guard.md`.
- Novas regras de segredo vão em `assets/rules/secrets.toml`, com teste.
- Código, comentários, README e mensagens da CLI estão em inglês; siga o
  mesmo padrão.

## Commits e releases

- Use Conventional Commits. O merge na `main` gera release automático
  (`.github/workflows/release.yaml`): `fix:`/`perf:` -> patch, `feat:` ->
  minor, `!` ou `BREAKING CHANGE:` -> major; `docs:`, `chore:`, `test:` etc.
  não geram release.
- Não edite a versão em `Cargo.toml`/`Cargo.lock` à mão: o pipeline faz isso
  no commit `chore(release): vX.Y.Z [skip ci]`.
- Não renomeie `release.yaml`: o Trusted Publishing do crates.io depende do
  nome exato.
- Actions de workflow ficam fixadas por SHA de commit; mantenha assim.

## Segurança e cuidados

- **Nunca faça commit de segredos**: `.env`, tokens, chaves privadas,
  credenciais ou transcripts reais de agentes. Isto é uma ferramenta de
  detecção de segredos; o próprio repositório não pode ter nenhum.
- Em testes e fixtures, monte tokens falsos em tempo de execução (veja
  `token()` em `tests/cli.rs`) para que o código-fonte nunca contenha algo
  com cara de credencial real. Os prints em `docs/screenshots` usam só dados
  sintéticos gerados por `capture/fixture.py`.
- Não exponha valores brutos: toda saída (texto, JSON, SARIF, TUI) mostra o
  preview redigido, salvo `--reveal`. `state.json` guarda só fingerprints.
- Não adicione chamadas de rede além do auto-update e de `verify.rs`. O scan é
  local e offline, e `git.rs` não executa `git`.
- `verify.rs` só roda por pedido explícito (`egrix verify`, tecla `v` com
  confirmação). Cada provedor novo é uma entrada em `probe`: uma requisição
  read-only à API oficial dele, host fixo, HTTPS, sem redirect, com teste. O
  valor nunca vai para terceiros (nada de serviços de verificação externos),
  nunca é logado, persistido nem aparece em mensagem de erro.
- Regras são lidas só de `~/.config/egrix/rules/`, nunca do repositório
  escaneado; não mude isso.
- Testes não devem ler nem alterar o HOME real; use um diretório temporário.
