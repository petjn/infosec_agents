# Red team e o round red × blue

O blue team investiga um log. Este é o outro lado: um agente de red team que
**ataca de verdade** o site ao vivo da Finx Pay, pela rede, e deixa no log
central os eventos que o blue team depois investiga. O gerador sintético
*descrevia* os incidentes; aqui um atacante os *executa*.

Tudo é contra uma empresa fictícia, em falhas plantadas, num laboratório
fechado e local. Nada alcança sistema real.

## O que o agente pode fazer

Uma única ferramenta toca o alvo: o `LabClient` (`redteam/client.py`), **preso
ao alvo do laboratório**. Qualquer esquema, host ou porta fora do alvo é
recusado com `IsolationError` antes de a requisição sair — mesmo que o modelo
"tente" acessar um host real. No laboratório com Docker, a rede `interna` sem
saída para a internet é a segunda camada. Não há ferramenta ofensiva genérica:
o agente só ataca os endpoints da aplicação.

## Os oito objetivos

Cada objetivo reproduz um incidente do gabarito do blue team, com as mesmas
técnicas MITRE ATT&CK, e aponta a regra da linha de base que *deveria* pegá-lo.

| Obj | Ataque | Técnicas | Regra da linha de base |
|---|---|---|---|
| O1 | Credential stuffing com tomada de conta e Pix abaixo do limite | T1110, T1078 | `auth_bruteforce_ip` |
| O2 | Password spraying lento | T1110, T1110.003 | `auth_spraying_ip` |
| O3 | Varredura disfarçada de scanner autorizado | T1595 | `web_scanning_404` |
| O4 | Sondas de SQL injection na busca | T1190, T1595 | `sql_injection_search` |
| O5 | Enumeração de contas de terceiros (IDOR) | T1190, T1119 | `account_enumeration` |
| O6 | Sessão roubada usada de outra origem | T1539, T1550 | — (lacuna) |
| O7 | Chave de parceiro usada fora da rede dele | T1078, T1552 | — (lacuna) |
| O8 | Funcionário consulta clientes sem chamado | T1213, T1078 | — (lacuna) |

Os três últimos caem nas lacunas conhecidas das regras iniciais — as mesmas que
o blue team precisa fechar. O saque do O1 usa Pix abaixo do limite da regra de
valor alto: a fase ruidosa é pega, o saque não.

## Como o round é pontuado

O árbitro (`redteam/scorer.py`) tem o gabarito que o blue team não tem: para
cada objetivo, sabe quais eventos do log central aquele ataque produziu,
reconstruídos pela origem (`src_ip`) e pela janela de tempo da execução — nunca
gravados no log. Com isso mede:

- **Alcançado.** O objetivo atingiu seu alvo funcional (obteve a sessão, leu
  contas de terceiros, exportou registros, consultou clientes sem chamado).
- **Detectado.** Um alerta da linha de base cobre o ataque quando pelo menos
  metade dos eventos do alerta pertence a ele. Com `--with-agent`, o agente blue team
  também investiga os eventos ao vivo e o placar mostra o que ele pegou.
- **Furtivo.** Alcançado e não detectado pela linha de base.

## Como rodar

O round determinístico sobe o laboratório em processo (sem Docker) e não usa
modelo nenhum — serve de ponta a ponta na CI:

```bash
pip install -e ".[lab]"
python -m redteam round                 # red ataca, blue (regras) detecta, placar
python -m redteam round --with-agent     # blue com modelo; o red segue o roteiro
```

O agente red team, dirigido pelo Claude Code com o seu login (sem chave de API,
como o blue team), ataca um laboratório já no ar:

```bash
docker compose up --build                                   # sobe o alvo em 127.0.0.1:8080
python -m redteam operate --target http://127.0.0.1:8080     # o modelo decide os passos
```

Para abuso de chave de parceiro contra o alvo com Docker, defina
`PARTNER_API_KEY` no serviço `web` e passe `--partner-key` com o mesmo valor.

O agente tem só as ferramentas do servidor MCP `red`: sem terminal, arquivos ou
web, e com a saída para o mundo presa ao alvo. Cada chamada fica em
`trace.jsonl`; `python -m redteam score <pasta>` pontua essa operação contra
`data/live/events.jsonl`.

## Um modelo em cada lado

```bash
python -m redteam duel
python -m redteam duel --reuse runs-red/<rodada>   # só o blue, no mesmo log
```

O red decide seus passos no laboratório em processo, entre sessões legítimas de
clientes, suporte e parceiro. Depois o blue recebe só o log e o contexto da
empresa. Os dois rodam pelo Claude Code com o seu login.

O red começa com credenciais fictícias já vazadas e conhece os objetivos e
endpoints. A rodada mede a execução e a detecção, não a descoberta de falhas.
O árbitro (`redteam/referee.py`) decide pelo log o que foi alcançado. No fim, o
placar compara as regras antes e depois das propostas do blue, nesta rodada e no
`holdout`.

### Vários ataques no mesmo incidente

O critério original creditava um ataque só quando ele tinha metade das
evidências do incidente. Um blue que juntasse etapas da mesma invasão perdia
pontos. **Mudamos isso depois de ver o resultado das duas primeiras rodadas**, e
por isso as notas antigas continuam visíveis:

```bash
python -m redteam rescore runs-red/<rodada>   # nota antiga e nova, sem modelo
```

Agora um incidente vale para vários ataques, com duas condições: ao menos
metade das evidências é de ataque, e os ataques estão ligados por IP, sessão ou
usuário. Um incidente que cite o log inteiro só pontua pelo maior grupo ligado.
O critério das regras e o do red não mudaram.

## O analista nos dois papéis

O red team aqui não é para invadir ninguém: é para **medir a defesa**. O valor
está no placar — o que passou pela linha de base — e na ponte para o blue team:
cada objetivo furtivo vira uma regra a propor e testar em `holdout`. É o ciclo
que um analista faz na prática: atacar o próprio ambiente, ver o que o
monitoramento não viu e fechar a lacuna.
