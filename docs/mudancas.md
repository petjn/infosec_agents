# O que mudou depois das rodadas 1 e 2, e por quê

Lemos o log das duas primeiras rodadas com modelo e o comparamos com o que cada
agente escreveu. Cada mudança abaixo parte de um erro encontrado nessa leitura.
Tudo foi definido **antes** da rodada 3 e não muda depois dela.

## Mudanças

| Erro encontrado | O que mudou | Por quê |
|---|---|---|
| O blue apresentou como fato a reputação de um IP e o número de atacantes, que nenhum dado mostrava. | O relatório tem o campo `hypotheses`. O prompt manda pôr ali o que vem de conhecimento geral. | Quem lê o relatório precisa separar o que foi visto do que foi suposto. |
| Uma contagem do relatório não batia com o log. | Cada contagem vai em `counts` com o filtro que a reproduz. O servidor refaz a conta e recusa a que não bater. | Contar é verificável por código; não deve depender da atenção do modelo. |
| O relatório trocou a ordem de duas etapas. | Cada incidente tem uma `timeline` de `event_id`. O servidor confere a ordem e preenche o horário com o do log. | A sequência muda a interpretação e orienta a contenção. |
| O blue leu um login ligado ao ataque e não o relatou. | Na primeira entrega, o servidor lista a atividade não citada que divide usuário, sessão, chave ou IP com as evidências. O blue confere e reenvia. | É o passo de pivotar que um analista faz antes de fechar o caso. |
| Eventos legítimos apareceram como evidência de um ataque. | Eventos de comparação têm campo próprio, `context_event_ids`. | Misturar os dois enfraquece a prova e pode levar a contenção a um cliente ou parceiro inocente. |
| O red cumpriu o O6, mas marcou só uma das duas requisições. | O prompt explica a marcação, e o relatório é recusado se um objetivo alcançado não tiver as marcações que o critério exige. | O erro era de registro, não de execução. Nenhuma capacidade de ataque foi adicionada. |

O placar também informa quantas evidências do blue são legítimas e quais
origens do red ele não citou. **Esses números não entram na nota.**

## O que não mudou

- O critério de pontuação dos dois lados. Ele foi alterado depois da rodada 2, e
  a rodada 3 é a primeira que o testa com resultado ainda desconhecido.
- As regras ativas. As que o blue propôs continuam desativadas, à espera de revisão.
- O log de fundo, o contexto da empresa e os objetivos do red.

## Cuidados e limites

- O blue não recebe as respostas das rodadas anteriores. As regras do prompt são
  gerais, e a lista de atividade não citada sai só do log, sem o gabarito.
- As mudanças nasceram de erros vistos neste laboratório, com os mesmos oito
  objetivos. A rodada 3 mostra se eles diminuem aqui, não em outro ambiente.
- O servidor confere o que está em `counts` e `timeline`, não o texto livre. Um
  número só no resumo ou uma suposição escrita como fato ainda podem passar.
- É uma execução por rodada, e o modelo varia. Uma diferença pequena pode ser acaso.

## Resultado da rodada 3

Uma execução, com Opus 4.8 nos dois lados, como na rodada 2. Nada foi ajustado
nem repetido depois de ver o resultado.

| Medida | Rodada 2 | Rodada 3 |
|---|---|---|
| Red, objetivos alcançados | 7 de 8 | 8 de 8 |
| Blue, objetivos detectados | 7 de 8 | 7 de 8 |
| Evidências citadas, das quais legítimas | 27, 3 | 81, 0 |
| Origens do red sem evidência citada | 1 de 7 | 3 de 8 |
| Incidentes no `holdout` com as regras do blue | 8 de 8 | 7 de 8 |
| Alertas falsos no `holdout` (16 sem elas) | 24 | 21 |
| Duração do blue | 4 min 46 s | 9 min 01 s |

**O que melhorou.** As evidências ficaram limpas. Na leitura do relatório não
encontramos etapa fora de ordem nem reputação de IP tratada como fato. O red
marcou as duas requisições do O6.

**O que não melhorou.**

- A nota do blue é a mesma, e ele levou quase o dobro do tempo. Desta vez não
  viu a sessão roubada (O6): deixou o login da vítima como dúvida e não percebeu
  o uso da mesma sessão em outro IP, 3 segundos depois. Também não propôs regra
  para isso.
- O login que antecede a força bruta foi citado, mas como legítimo. Nada no log
  ou no contexto sustenta essa conclusão.
- A lista de atividade não citada não ajudou nesses dois casos. Ela omite o que
  já está citado como contexto e quem só se liga ao caso por login recusado.
- O texto livre ainda traz um número errado (12 contas de terceiros; são 11) e
  uma hipótese apoiada em um fato que não ocorreu.

A conclusão é que conferir ordem, contagem e evidência por código melhora a
qualidade do relatório, mas não faz o agente procurar melhor.
