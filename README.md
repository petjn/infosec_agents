# infosec_agents

Dois agentes de IA em um laboratório de segurança: um **red team** ataca o site de uma fintech fictícia, e um **blue team** investiga o log, relata os incidentes e propõe correções. Um árbitro confere os dois lados pelo log, não pelo que eles dizem.

O projeto responde a uma pergunta prática: **até onde dá para confiar em um agente que investiga incidentes, e o que o analista ainda precisa conferir?**

```mermaid
flowchart LR
  RED[Agente red team] -->|ataques| S[Site e API fictícios]
  S -->|eventos| L[(Log central)]
  L --> R[Regras Sigma]
  R -->|alertas| B[Agente blue team]
  L --> B
  B -->|relatório e regras propostas| P{Analista revisa}
  L --> J[Árbitro]
  RED --> J
  B --> J
```

A empresa e os dados são fictícios, e o laboratório roda isolado, na própria máquina. O red só alcança o site do laboratório. O blue só lê o log, o contexto da empresa e o código, e propõe; quem decide é uma pessoa.

## Resultados

O red tenta 8 objetivos mapeados no MITRE ATT&CK, de força bruta a sessão roubada. As regras iniciais do laboratório cobrem 5 deles; os outros 3 dependem da investigação.

| | Rodada 1 | Rodada 2 | Rodada 3 |
|---|---|---|---|
| Modelo do red | Opus 4.8 | Opus 4.8 | Opus 4.8 |
| Modelo do blue | Opus 5.6 | Opus 4.8 | Opus 4.8 |
| Objetivos alcançados pelo red | 8 de 8 | 7 de 8 | 8 de 8 |
| Ataques detectados pelo blue | 8 de 8 (7)¹ | 7 de 8 (3)¹ | 7 de 8 |
| Evidências do blue que eram tráfego legítimo | 0 de 81 | 3 de 27 | 0 de 81 |
| Incidentes detectados em outro período² | 8 de 8 | 8 de 8 | 7 de 8 |
| Alertas falsos em outro período² | 67 | 24 | 21 |

¹ Entre parênteses, a nota pelo critério original, que mudamos depois de ver as rodadas 1 e 2. A rodada 3 já começou com o critério novo.<br>
² Com as regras propostas pelo blue somadas às iniciais. Só as iniciais detectam 5 de 8, com 16 alertas falsos.

Foi **uma execução por rodada**, e modelo, contexto e ataques variaram. Diferenças pequenas podem ser acaso.

## O que mudou entre as rodadas, e por quê

**Da 1 para a 2**
- **Contexto completo.** O blue conhecia só um dos três parceiros da empresa, e sua regra acusava os outros dois. Isso causou 42 dos 67 alertas falsos.
- **Mesmo modelo nos dois lados,** com registro do modelo que de fato respondeu.

**Depois da 2**
- **Critério de nota.** O original punia o blue por juntar etapas da mesma invasão em um só incidente. O novo aceita ataques ligados entre si e continua barrando o incidente que cita tudo.

**Da 2 para a 3**
- **Fato separado de hipótese.** O blue tratou a reputação de um IP como fato, sem nenhum dado que a mostrasse.
- **Ordem e contagens conferidas por código.** O relatório tinha uma contagem errada e etapas trocadas.
- **Evidência separada de contexto.** Eventos legítimos apareciam como prova de ataque.
- **Aviso de atividade não citada.** O blue deixou de relatar um login ligado ao ataque.
- **Marcação exigida do red.** Ele perdeu um objetivo por erro de registro, não de execução.

**O que aprendemos.** As conferências deixaram o relatório mais confiável, mas não fizeram o agente procurar melhor: na rodada 3 ele não viu uma sessão roubada e chamou de legítimo um login do atacante. A revisão humana continua necessária. A análise completa está em [mudancas.md](docs/mudancas.md).

## Próximos passos

1. Escrever à mão uma regra para sessão roubada, a lacuna da rodada 3, e medi-la em outro período.
2. Revisar as regras propostas pelo blue antes de ativar alguma. Hoje, todas estão desativadas.
3. Incluir um chatbot de atendimento com IA, atacado por prompt injection, com logs e detecção.

## Experimente

Com Python 3.11 ou mais novo, sem modelo de IA nem chave de API:

```bash
git clone https://github.com/petjn/infosec_agents
cd infosec_agents
pip install -e ".[lab]"
python -m redteam round
```

O red segue um roteiro fixo, as regras iniciais tentam detectá-lo e o placar aparece no fim. Para rodar os agentes, veja [como rodar](docs/como-rodar.md).

## Saiba mais

- [Arquitetura e avaliação](docs/arquitetura.md)
- [Red team e pontuação](docs/red-team.md)
- [O papel do analista](docs/papel-do-analista.md)

O código foi escrito com apoio do Claude Code.
