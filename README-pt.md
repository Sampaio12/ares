# ARES — Autonomous Risk & Enterprise Security

> **Plataforma defensiva de segurança, local e fail-closed.**
> Os agentes propõem. Humanos aprovam. Tudo é auditado.

**Criado por Marcelo Sampaio ([@Sampaio12](https://github.com/Sampaio12))**

O ARES é uma plataforma inteligente de análise, investigação e
resposta a incidentes de segurança — com uma regra dura: **a IA
nunca tem liberdade irrestrita para agir**. Toda operação
sensível passa por política, autorização humana de uso único,
execução controlada e trilha de auditoria criptográfica.

## Por que o ARES é diferente

- **Local e offline na v0.1** — só biblioteca padrão do Python.
  Sem nuvem, sem API key, sem enviar código para lugar nenhum.
- **Fail-closed** — se autorização, integridade ou validação
  falhar, nada executa.
- **Sem auto-aprovação** — nenhum agente aprova a própria
  operação nem concede permissão a si mesmo.
- **Auditável** — cada passo é registrado numa cadeia
  HMAC-SHA256. Adulteração quebra a cadeia e bloqueia a execução.

## Começo rápido

```bash
git clone https://github.com/Sampaio12/ares.git
cd ares
python -m unittest discover -s tests -v
python -m ares scan examples/vulnerable.py
python -m ares log --log examples/sample_auth.log --threshold 5
ARES_HMAC_KEY=demo-key python -m ares demo

# IA local (Ollama em localhost, ou fallback offline se ele estiver fora)
python -m ares ai "Resuma os riscos de uma senha hardcoded"

# Memória persistente (SQLite por padrão; PostgreSQL só se configurado)
python -m ares memory put fact python "Python 3.12"
python -m ares memory get fact python

# Decompor um objetivo em passos com aprovação sinalizada
python -m ares plan "respond to incident" --target srv1

# Web Console (só local, http://127.0.0.1:8080)
python -m ares web

# Verificar uma trilha de auditoria salva (adulterada = recusada)
python -m ares audit --verify ares-audit.jsonl
```

## Docker

```bash
cp .env.example .env   # coloque ARES_HMAC_KEY no .env (nunca commite)
docker compose up --build   # console em http://127.0.0.1:8080
```

PostgreSQL é opcional: o serviço `db` sobe, mas o ARES continua
usando SQLite, a menos que `ARES_DATABASE_URL` esteja configurado.

## Estado (v0.2, testado)

- **65 testes, todos passando** — incluindo 6 de bypass de autorização,
  16 da Web Console / PostgreSQL / auditoria persistente e 4 de
  regressão dos bugs encontrados na revisão função por função.
- AI Engine, memória SQLite, planejador, Web Console local e
  PostgreSQL opcional implementados e testados. O scanner continua
  sendo por padrões (regex), não um SAST completo nem um modelo
  de IA — isso está dito no README em inglês.

## Arquitetura

Ver [docs/architecture.md](docs/architecture.md) (em inglês).

## Segurança

Ver [SECURITY.md](SECURITY.md). Para reportar uma vulnerabilidade,
abra um advisory privado — não publique detalhes de exploit
numa issue pública.

## Licença

MIT — ver [LICENSE](LICENSE).
