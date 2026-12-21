# hullcheck 0.2.0 launch email

Status: draft, not sent. Sending needs the recipient list, the verified sender address and an explicit go-ahead.

## Why this version should stay out of spam

- Plain text first. No images, no tracking pixel, no link shortener, no attachment.
- One link, visible and honest: the GitHub repository. One call to action.
- Honest subject, no `Re:`/`Fwd:`, no caps, no emoji, no urgency, no "grátis", "100%", "garantido" or "clique aqui".
- Short body: what changed, what the reader can do now, one command, one link.
- Every marketing requirement in the sending checklist below is handled by the sender platform, not by tricks in the copy.

## Subject (choose one, keep under 50 characters)

1. `hullcheck 0.2.0: revisão de skills de agentes`
2. `Nova versão do hullcheck: skills de agentes`

Recommended: option 1. It names the product, the version and the new capability without promising a result.

## Preheader

`34 regras para SKILL.md, scripts, MCP e arquivos escondidos. Sem rede, sem executar código.`

## Body (plain text, PT-BR)

```text
Olá,

O hullcheck 0.2.0 já está disponível. Além de revisar o SaaS que você construiu com um agente, ele agora verifica skills de agentes antes de você instalar.

Uma skill é instrução e código rodando com as suas permissões. O comando abaixo lê o pacote inteiro e mostra o risco com arquivo e linha:

  cargo install hullcheck
  hullcheck --skills ./caminho/da/skill

O que ele verifica nesta versão:

- frontmatter, permissões e hooks;
- caracteres Unicode invisíveis e homóglifos;
- prompt injection, exfiltração e comandos destrutivos;
- .pyc, binários, symlinks e scripts escondidos dentro de .zip ou .docx;
- dependências sem pin, redirecionamento de registro e typosquats;
- a combinação de dado privado, entrada não confiável e canal de saída no mesmo pacote.

Continua sem dependências, sem rede e sem executar nada do repositório. Cada achado cita a linha exata.

Código, regras e limitações: https://github.com/glferreira-devsecops/hullcheck

Um scan limpo não é atestado de segurança. Use como primeira camada e rode skills desconhecidas em ambiente isolado.

Gabriel Lima Ferreira
RET Tecnologia

Você recebeu este e-mail porque se cadastrou na lista da RET Tecnologia.
Para não receber mais mensagens, use este link: [URL DE DESCADASTRO]
RET Tecnologia em Informática Ltda, CNPJ 61.709.429/0001-47, [ENDEREÇO POSTAL]
```

Word count of the body (without footer): about 155 words. On a phone it reads in under a minute.

## Optional HTML part

Send `text/plain` as the primary part. If the platform requires HTML, keep the same text in one column, no hero image, no buttons with tracking redirects, and the GitHub URL written out visibly. Do not hide text with CSS. Do not mix a promotion into the release note.

## Deliverability and compliance checklist

### Authentication and domain

- [ ] SPF and DKIM published and passing for the sending domain; DMARC at `p=none` minimum, aligned with the From domain. Tighten to `quarantine`/`reject` after reviewing reports.
- [ ] From address uses a real, monitored domain and a real reply path (not `no-reply@`). The From domain aligns with SPF or DKIM.
- [ ] Valid forward and reverse DNS (PTR) for the sending IPs; TLS enabled for transmission.
- [ ] Marketing mail goes out on its own stream/subdomain, separate from transactional mail such as lead replies and receipts.
- [ ] Message follows RFC 5322, with a valid `Message-ID` and single `From`, `To`, `Date` and `Subject` headers.
- [ ] Domain passes RET's own SPF/DKIM/DMARC checker before the send.

### Consent, list and unsubscribe

- [ ] Send only to opted-in contacts. Never buy, scrape or reuse a list from another context.
- [ ] Double opt-in for new subscribers where the platform supports it.
- [ ] Suppress hard bounces and previous complaints before the first send.
- [ ] Marketing headers `List-Unsubscribe` (HTTPS) and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` are present (RFC 8058), covered by DKIM.
- [ ] A visible unsubscribe link is in the body; requests are honored within 48 hours.
- [ ] A physical postal address and the reason the recipient got the email are in the footer.
- [ ] Stop sending to anyone who replies asking to stop, even before the unsubscribe is processed.

### Sending pattern

- [ ] Start with the most engaged segment and a small volume; raise volume slowly instead of blasting the whole list.
- [ ] Send from a warmed domain/mailbox if this is a new sending domain.
- [ ] Spread the send across the day; avoid a single large burst.
- [ ] Run a seed test to Gmail, Outlook and Yahoo before the real send.

### Content

- [ ] Subject matches the body and has no `Re:`/`Fwd:`, all caps, emoji or fake urgency.
- [ ] One link, visible, on the official domain. No shortener, no redirect tracker, no hidden text.
- [ ] No attachment and no image on the first send; plain text is the default.
- [ ] Claims are limited to what 0.2.0 actually does; include the "a clean scan is not a security guarantee" line.
- [ ] Watch Google Postmaster Tools: keep the user-reported spam rate under 0.1%; never reach 0.3%.

## Clarity choices in this copy

- The first sentence says what is new and who it is for.
- The second paragraph explains why a skill matters in one sentence before listing features.
- The command appears early, copy-paste ready, and the link is written out.
- The list uses outcomes the reader can check in the tool, not superlatives.
- The closing states the limit of the tool instead of overselling it.

## Competitive context (public GitHub stars, checked 2026-12-21)

| Project | Stars | What it is strong at | What hullcheck does differently |
| --- | ---: | --- | --- |
| NVIDIA/SkillSpector | 30,161 | 71 patterns in 17 categories, optional LLM semantic pass, OSV lookup, SARIF | Zero dependencies, zero network, no LLM; 34 deterministic skill rules; ZIP/DOCX central-directory inspection without extraction; `.pyc`, symlink, binary and oversized-file detection; cross-file lethal-trifecta analysis; negation-aware prose |
| Tencent/AI-Infra-Guard | 8,010 | Full AI red-team platform with agent, skill, MCP and LLM jailbreak scans | Single static binary, read-only, no server or account; focuses on fast local/CI review |
| snyk/agent-scan | 3,371 | Agent/MCP/skill scanner integrated with Snyk's supply-chain data | No account, no telemetry, no cloud API; works offline |
| cisco-ai-defense/skill-scanner | 2,869 | YARA, AST/dataflow, LLM judge, bounded decision layer | One Rust binary with std-only rules; no Python runtime, no API keys |
| highflame-ai/ramparts | 102 | Rust MCP and skill scanner with YARA and normalized/decoded rescan | Adds archive inspection, bytecode/evasion rules, separator-confusion typosquats and negation-aware prose without external rule engines |

The email does not name competitors or claim superiority. The table is internal context for positioning and for answering "how is this different?" if a reader asks.

## Before sending

1. Confirm the list is opted in and export the count.
2. Confirm the sender domain passes SPF, DKIM and DMARC.
3. Replace the unsubscribe URL and postal address placeholders.
4. Send a seed test and check inbox placement on Gmail, Outlook and Yahoo.
5. Send to the engaged segment first, then wait 24 hours before the rest.
