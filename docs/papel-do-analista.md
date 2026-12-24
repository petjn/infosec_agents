# O papel do analista

O agente lê rápido e não se cansa de triar. Ele não conhece o negócio, não responde pelo resultado e pode errar com confiança. O analista define o que importa, confere a prova e decide.

| Etapa | Agente | Analista |
|---|---|---|
| Preparação | | Mantém o contexto: parceiros, mudanças, delegações |
| Triagem | Dá um veredito para cada alerta | Confere os descartes, começando pelos de maior impacto |
| Investigação | Reconstrói a sequência e cita eventos | Abre as evidências e testa explicações alternativas |
| Contenção | Sugere ações | Decide e executa, pesando o efeito no cliente |
| Detecção | Propõe e testa regras | Revisa, ativa e acompanha o ruído |
| Melhoria | | Mede, ajusta o prompt e registra o que mudou |

## Como revisar um relatório

1. Leia os alertas descartados. Um ataque descartado custa mais do que um alerta falso investigado.
2. Em cada incidente, abra duas ou três evidências e veja se sustentam a conclusão.
3. Pergunte o que mais explicaria os mesmos eventos. O contexto confirma?
4. Leia cada regra proposta. Ela descreve um comportamento ou só este caso?
5. Trate o diff como o de um colega: leia, teste e só então aplique.

## No trabalho do dia a dia

Boas tarefas para começar são as repetitivas e fáceis de conferir: resumir um alerta com links para os eventos, montar a linha do tempo, rascunhar uma regra e testá-la no histórico, ou escrever a primeira versão do relatório.

Antes de usar um agente com dados reais:

- confirme que a política da empresa permite enviar esses dados à ferramenta;
- dê acesso somente de leitura e registre as chamadas;
- exija aprovação humana para bloquear, desligar ou apagar;
- trate todo texto vindo de log, e-mail ou chamado como possível tentativa de manipular o agente;
- guarde casos já resolvidos e meça o agente neles antes de confiar.

## Exercícios com este projeto

1. Rode o agente, revise o relatório sem abrir o placar e anote onde discorda. Depois compare.
2. Escreva à mão uma regra para a sessão roubada e compare com a do agente em `holdout`.
3. Baixe o limite da regra de Pix alto e veja o efeito nos alertas falsos.
4. Apague um item de `context.yml` e observe o que muda na triagem.
