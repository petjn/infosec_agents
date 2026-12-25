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
