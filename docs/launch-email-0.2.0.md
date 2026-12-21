# hullcheck 0.2.0 launch email (draft)

Status: draft, not sent. Sending needs the recipient list and an explicit go-ahead.

## Subject options

1. `hullcheck 0.2.0: agora ele audita skills de agentes antes de instalar`
2. `Antes de instalar uma skill, rode o hullcheck`

## Preheader

`34 regras para SKILL.md, scripts, MCP e arquivos escondidos. Zero dependências, sem rede.`

## Body (PT-BR)

Olá,

O `hullcheck` 0.2.0 está no ar. Além de revisar o SaaS que você construiu com um agente, ele agora audita skills de agentes antes de você instalar.

Uma skill é instrução e código rodando com as suas permissões. O novo `hullcheck --skills` lê o pacote inteiro e aponta o risco com arquivo e linha:

- frontmatter real: `name`, `description`, `allowed-tools`, hooks e campos que quebram portabilidade;
- Unicode invisível: zero-width, controles bidirecionais (Trojan Source), tag characters e homóglifos de script misto;
- prompt injection: override de instruções, supressão de recusa, vazamento de system prompt, envenenamento de memória e evasão de scanner;
- execução: `curl | sh`, PowerShell codificado, reverse shell, `rm -rf /`, flags que desligam permissões e comandos `!` executados no carregamento;
- exfiltração: webhooks e endpoints de paste, imagens-beacon, upload de arquivo e envio de variáveis de ambiente;
- artefatos que scanners de texto ignoram: `.pyc`, binários, symlinks, arquivos gigantes e scripts/macros escondidos dentro de `.zip`/`.docx` (o hullcheck lê o diretório central sem extrair nada);
- supply chain: dependências sem pin, hooks de instalação, redirecionamento de registro, typosquat e confusão de separador (`azurecore` x `azure-core`);
- a tríade letal: dado privado + entrada não confiável + canal de saída, mesmo quando cada parte está em um arquivo diferente;
- saída SARIF 2.1.0 com fingerprints estáveis para GitHub code scanning.

Continua sem dependências, sem rede e sem executar nada do repositório. Cada achado cita a linha exata, e o que não dá para confirmar fica fora do Fix Now.

Instale e rode na sua skill:

```sh
cargo install hullcheck
hullcheck --skills ./caminho/da/skill
```

No repositório:

```sh
hullcheck --skills .
hullcheck --skills --sarif . > hullcheck.sarif
```

Código e regras: https://github.com/glferreira-devsecops/hullcheck

Um scan limpo não é atestado de segurança. Use como primeira camada, revise as instruções e rode skills desconhecidas em ambiente isolado.

Gabriel Lima Ferreira
RET Tecnologia

## Notes before sending

- Confirm the sender address and list (there is no broadcast tool wired in this workspace).
- Keep the PT-BR version as the primary copy; translate only if the list is multilingual.
- Do not add AI attribution or tracking pixels.
