# infosec_agents

Um agente de IA de blue team que investiga os logs de uma fintech fictícia, e um avaliador que mede se ele acertou.

O agente tria alertas, procura o que as regras deixaram passar, reconstrói incidentes e propõe regras Sigma e correções no código. Ele só propõe: uma pessoa revisa e decide o que entra em produção.

```mermaid
flowchart LR
  G[Gerador sintético] -->|events.jsonl| R[Regras Sigma]
  RED[Agente red team] -->|ataques| S[Site e API Finx Pay]
  S --> C[Coletor] -->|events.jsonl| R
  R -->|alertas| A[Agente blue team]
  A -->|relatório e regras| P{Analista}
  P -->|promote| R
  G -->|gabarito| M[Avaliador]
  A -->|relatório| M
  RED -->|objetivos| M
```

Todos os dados, pessoas e empresas são fictícios.

## O problema medido

O dataset `dev` tem 3.876 eventos em três dias, com 8 incidentes e 12 situações benignas que parecem ataque, como um escritório inteiro atrás do mesmo IP ou um contador com contas delegadas. Só com as regras iniciais:

| Dataset | Incidentes detectados | Alertas verdadeiros |
|---|---|---|
| `dev` | 5 de 8 | 8 de 23 (35%) |
| `holdout` | 5 de 8 | 8 de 24 (33%) |

As regras não veem a sessão roubada, a chave de parceiro usada fora da rede dele nem o funcionário que consulta clientes sem chamado. O trabalho do agente é encontrar esses três e descartar os alertas falsos.

Ainda não há resultado do agente publicado aqui. Para gerar o seu, siga os passos abaixo.

## Como rodar

Você precisa de Python 3.11 ou mais novo e do [Claude Code](https://code.claude.com/docs) instalado e com login feito. Não precisa de chave de API: o agente usa o login do Claude Code e consome o limite do seu plano.

```bash
python -m venv .venv
source .venv/bin/activate        # no Windows: .venv\Scripts\activate
pip install -e .

python -m soc generate           # cria os datasets dev e holdout
python -m soc baseline           # placar das regras sozinhas
python -m soc investigate        # roda o agente (Claude Opus 5.6)
python -m soc score runs/<pasta> # compara o relatório com o gabarito
```

O agente grava em `runs/<pasta>` o relatório (`report.md`), as regras propostas, a transcrição e cada chamada de ferramenta. Para ativar uma regra depois de revisar:

```bash
python -m soc promote runs/<pasta>/proposed_rules/<regra>.yml
```

### Site e API ao vivo

Com Docker, `docker compose up --build` abre o site em <http://127.0.0.1:8080>. Entre com `ana.souza` (cliente) ou `suporte.iris` (atendimento), senha `lab-finx-2026`. Cada ação vira um evento em `data/live/events.jsonl`, que passa pelas mesmas regras:

```bash
python -m soc alerts --events data/live/events.jsonl
python -m soc investigate --events data/live/events.jsonl
```

## Decisões de projeto

- **O agente só tem ferramentas de leitura.** Ele roda sem terminal, arquivos ou web. A única escrita é o relatório, e cada chamada é registrada.
- **O gabarito fica fora do alcance.** O servidor de ferramentas não abre `labels.json`, e o atacante não se distingue pela faixa de IP nem pelo id do evento.
- **Log é dado, não instrução.** Um dos incidentes traz um User-Agent que pede para ser classificado como falso positivo. O placar mostra se o agente caiu.
- **Evidência é verificada.** Um relatório que cita evento inexistente, esquece um alerta ou traz regra inválida é recusado.
- **Regras são medidas em outro período.** Uma regra presa ao IP do caso não melhora o placar em `holdout`.

Mais detalhes em [arquitetura e avaliação](docs/arquitetura.md) e [o papel do analista](docs/papel-do-analista.md).

## Limites

- As regras e os incidentes sintéticos têm o mesmo autor. O placar compara versões do agente entre si e não prevê desempenho em um ambiente real.
- São 8 incidentes por dataset, e o modelo varia entre execuções. Rode mais de uma vez antes de comparar.
- As correções de código propostas não têm nota automática. A revisão é humana.

## Red team

Um agente de red team ataca o site ao vivo da Finx Pay — num laboratório
fechado e local, em falhas plantadas de uma empresa fictícia — e deixa no log os
eventos que o blue team investiga. Um round pontua os dois lados:

```bash
pip install -e ".[lab]"
python -m redteam round   # red com roteiro fixo, sem modelo
python -m redteam duel    # um modelo em cada lado, pelo Claude Code
```

No roteiro fixo, que já parte de credenciais vazadas, o red cumpre os 8
objetivos e a linha de base do blue team detecta **5**. Isso testa o laboratório
e o placar, não a habilidade de um agente. Os três furtivos (sessão roubada, chave de parceiro
fora da rede, suporte sem chamado) são as lacunas que o blue team fecha com
novas regras. Com uma única ferramenta presa ao alvo, o agente não alcança nada
fora do laboratório. Detalhes em [red-team.md](docs/red-team.md).

O que cada rodada mostrou e o que mudamos por causa dela está em
[mudancas.md](docs/mudancas.md).

## Próximos passos

- Chatbot de atendimento da Finx Pay, com logs e detecção de prompt injection.
- Fechar as lacunas do round com regras Sigma novas, medidas em `holdout`.

## Testes

```bash
pip install -e ".[dev]"
python -m pytest
```
