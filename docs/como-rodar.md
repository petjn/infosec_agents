# Como rodar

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

## Red team e rodadas com dois agentes

```bash
pip install -e ".[lab]"
python -m redteam round   # red com roteiro fixo, sem modelo
python -m redteam duel --model claude-opus-4-8   # um modelo em cada lado
```

Detalhes em [red-team.md](red-team.md).

## Testes

```bash
pip install -e ".[dev]"
python -m pytest
```
