# Ghostint: como o código funciona e como ele se protege

Guia para quem quer entender o código-fonte de ponta a ponta, com foco em segurança. Ele explica cada módulo,
mostra o caminho dos dados e lista o que foi testado, o que foi corrigido na auditoria e o que ainda é risco.

Convenção: `arquivo.py:função` aponta onde procurar no código.

---

## 1. A ideia em 30 segundos

Você digita um IOC (IP, domínio, URL ou hash). O Ghostint:

1. identifica o tipo e valida o formato;
2. consulta várias fontes de threat intelligence ao mesmo tempo;
3. calcula uma reputação (0 a 100) e uma confiança;
4. monta um briefing em 5 tópicos, separando **fato** (veio de uma fonte, com data) de **hipótese** (inferência do Ghostint);
5. guarda tudo num histórico local (SQLite);
6. mostra na tela, exporta e gera um resumo para ticket.

Regras de projeto: tudo tem origem; fato e hipótese ficam separados; nunca inventar histórico; adaptar a investigação ao
tipo de IOC; datas em ordem cronológica e no padrão DD-MM-AAAA, horário de Brasília; **a ferramenta descreve, o analista decide**.

## 2. O caminho de uma consulta

```
Navegador (app.js)
   │  POST /api/enrich {"ioc": "..."}                          ← main.py: middlewares (Host, Origin, cabeçalhos)
   ▼
enrich.py:enrich
   ├─ ioc.py:parse_ioc            valida e normaliza (levanta ValueError se não for IOC)
   ├─ db.py:repeat_info           quantas vezes este IOC já foi consultado
   ├─ db.py:latest_cacheable      reaproveita consulta recente (se as fontes não mudaram)
   ├─ providers/*.safe_query      consulta as fontes EM PARALELO (uma que falha não derruba as outras)
   ├─ scoring.py:compute          reputação 0-100
   ├─ briefing.py:build           fatos, hipóteses, histórico, próximos passos, resumo
   ├─ graph.py:build              nós e arestas de relação entre indicadores
   ├─ ticket.py:build             resumo em texto corrido para ticket
   └─ db.py:save                  grava o resultado completo em JSON
   ▼
JSON de volta → app.js desenha na tela (sempre via textContent, nunca como HTML)
```

## 3. Mapa dos arquivos

| Arquivo | Papel |
|---|---|
| `app/main.py` | Servidor FastAPI: rotas, middlewares de segurança, cabeçalhos HTTP |
| `app/config.py` | Lê configurações do ambiente e do `.env` |
| `app/ioc.py` | Detecta tipo de IOC, valida, normaliza, faz defang e refang |
| `app/enrich.py` | Orquestra uma consulta do início ao fim |
| `app/providers/` | Uma classe por fonte (VirusTotal, AbuseIPDB, GreyNoise, abuse.ch, OTX, urlscan.io, Geo, DNS) |
| `app/scoring.py` | Fórmula da reputação |
| `app/briefing.py` | Motor do briefing: regras de hipótese, histórico, confiança, próximos passos |
| `app/graph.py` | Grafo de relações |
| `app/ticket.py` | Resumo para ticket (sem símbolos, IOC defanged) |
| `app/reports.py` | Exportações: Markdown, CSV |
| `app/fmt.py` | Datas em português do Brasil e fuso UTC-3 |
| `app/feeds.py` | Notícias de ataques (RSS/Atom) e leitura de artigo |
| `app/cves.py` | Últimas CVEs (NVD) cruzadas com o catálogo KEV da CISA |
| `app/extract.py` | Extração local de IOCs a partir de texto |
| `app/db.py` | Histórico em SQLite |
| `app/static/` | Interface: `index.html`, `app.css`, `app.js` |
| `launcher.py`, `Ghostint.spec`, `build_exe.bat`, `.github/workflows/build-windows.yml` | Geração e execução do `.exe` |
| `tests/` | 100+ testes automatizados |

---

## 4. Módulo por módulo

### 4.1 `config.py`: configuração

- `BASE_DIR`: pasta do projeto. Se o programa está empacotado como `.exe` (`sys.frozen`), é a pasta do executável.
  Isso faz o `.env` e a pasta `data/` ficarem **ao lado do `.exe`**, e não dentro do pacote temporário que o PyInstaller extrai.
- `load_dotenv(BASE_DIR / ".env")`: carrega o `.env`. Variáveis de ambiente reais **têm prioridade** sobre o arquivo
  (comportamento padrão do `python-dotenv`), o que permite configurar um deploy sem `.env`.
- `Settings`: cada configuração é uma propriedade que relê o ambiente a cada acesso (chaves, TTL do cache, timeout, DNS, feeds, host, porta).
- Segurança: as chaves só existem aqui, em memória, e nunca são devolvidas por nenhuma rota (ver `/api/providers`).
  Valores inválidos (`URLSCAN_VISIBILITY=foo`, `HTTP_TIMEOUT=abc`) caem num padrão seguro, em vez de quebrar.
  `ENABLE_DNS_RESOLUTION` começa **desligado** de propósito: resolver um domínio malicioso da sua máquina avisa o atacante.

### 4.2 `ioc.py`: o portão de entrada

Tudo que o usuário digita passa por `parse_ioc`. É a primeira defesa: **nada chega às fontes sem ser validado**.

- `refang`: desfaz o defang de relatórios (`hxxp`, `[.]`, `(.)`, `[dot]`...). Aparam-se aspas e `<>` das pontas.
- Ordem de decisão: hash (hex de 32, 40 ou 64 caracteres) → IP (via `ipaddress`) → URL (esquema http/https/ftp com host) → domínio (regex) → `dominio/caminho` sem esquema vira URL.
- IP privado, loopback e reservado são **recusados** (`is_global`): não faz sentido enviar `192.168.0.5` para terceiros, e isso evita vazar informação da sua rede.
- `DOMAIN_RE` tem um limite de comprimento (`.{4,253}`) por um lookahead no início. Isso impede entradas gigantes de travarem o regex.
- `defang_value`: versão segura para colar em ticket (`.` vira `[.]`, `http` vira `hxxp`). Hash não muda.

Por que importa para segurança: os valores validados aqui são usados em **caminhos de URL** de APIs (`/ip_addresses/{ip}`, `/domains/{dominio}`).
Como só passam IPs, domínios e hashes bem formados, não existe injeção de caminho. URLs são codificadas em base64 (VirusTotal) ou
enviadas como dado de formulário (abuse.ch) ou com `quote()` (OTX).

### 4.3 `main.py`: o servidor e suas defesas

Rotas principais:

| Rota | O que faz |
|---|---|
| `GET /` e `/static/*` | Entrega a interface |
| `POST /api/enrich`, `/api/bulk` | Consulta 1 IOC ou até 50 (concorrência 2, para respeitar as cotas) |
| `GET/DELETE /api/history...` | Lista, abre, exporta e apaga consultas |
| `GET /api/history.csv` | Exporta o histórico |
| `GET /api/providers` | Quais fontes existem e se estão configuradas (nunca o valor da chave) |
| `GET /api/news`, `/api/news/{id}/iocs` | Painel de ataques e leitura de artigo |
| `GET /api/cves` | Últimas CVEs |
| `POST /api/extract` | Extração local de IOCs de um texto |
| `POST /api/urlscan/submit`, `GET /api/urlscan/scan/{uuid}` | Varredura nova no urlscan.io (ação explícita) |

Defesas em camadas, na ordem em que a requisição passa:

1. **Escuta só em `127.0.0.1`** (`GHOSTINT_HOST`). Outros computadores da rede não alcançam o app.
2. **`TrustedHostMiddleware`**: só aceita o cabeçalho `Host` de máquina local (`127.0.0.1`, `localhost`, `::1`) mais o que você liberar em
   `GHOSTINT_ALLOWED_HOSTS`. Isso bloqueia **DNS rebinding**: um site malicioso que aponta o próprio domínio para 127.0.0.1 teria `Host: site-malicioso`, e levaria 400.
3. **`csrf_guard`** (novo, desta auditoria): requisições que mudam algo (POST/DELETE) são recusadas com 403 se o `Origin` não for idêntico
   ao `Host` ou se o navegador disser `Sec-Fetch-Site: cross-site/same-site`. Sem isso, qualquer página aberta no seu navegador poderia
   mandar consultas (gastando a sua cota) ou pedir varreduras ao urlscan.io em seu nome. Inclui outra porta de `localhost`.
4. **`security_headers`**: em todas as respostas.
   - `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
     e imagens só de `self`, `data:` e `https://urlscan.io` (screenshots). Isso bloqueia scripts inline e carregados de fora, mesmo se um XSS passasse.
   - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (anti-clickjacking), `Referrer-Policy: no-referrer`,
     `Cross-Origin-Opener-Policy` e `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy` sem câmera, microfone e geolocalização.
   - `Cache-Control: no-store` nas rotas `/api/`.
5. **Validação de entrada** por Pydantic: tamanhos máximos (`ioc` até 2048 caracteres, `bulk` até 50 itens, `extract` até 200 mil), `limit` entre 1 e 500.
   Parâmetros de rota são validados (`{item_id}` só hexadecimal de 12 caracteres; `{uuid}` por regex; `{lookup_id}` é inteiro).
6. **Sem `/docs`, `/redoc` e `/openapi.json`** (desligados nesta auditoria): a UI não os usa e não há motivo para listar a API.
7. Erros devolvem mensagens fixas e curtas; detalhes técnicos vão para o log local, não para a tela.

`urlscan_submit` é a única rota que faz o **servidor** contatar um site-alvo (indiretamente: o urlscan visita). Só roda por clique, exige chave
configurada, valida o IOC (só URL ou domínio) e usa a visibilidade do `.env` (padrão `unlisted`).

### 4.4 `db.py`: o histórico

- SQLite local (`data/history.db`). Uma tabela `lookups` com o resultado completo em JSON.
- **Todas as consultas são parametrizadas** (`?`). O único trecho dinâmico, em `history()`, concatena **fragmentos fixos** (`AND ioc LIKE ?`)
  e passa os valores como parâmetros. Testado com `' OR 1=1--` e semelhantes: devolve lista vazia, nunca erro nem vazamento.
- `latest_cacheable`: só reaproveita resultados sem erro e dentro do TTL (padrão 6 h). `enrich.py` ainda descarta o cache se a versão do briefing ou o
  conjunto de fontes ativas mudou (assinatura `fp`), para você não ver um resultado velho depois de colocar uma chave nova.
- Cada conexão é aberta e fechada por chamada (`closing`), sem estado compartilhado.
- **Limite:** o arquivo não é criptografado e não há controle de acesso (ver seção 6).

### 4.5 `enrich.py`: o orquestrador

- `_active`: fontes habilitadas e que suportam o tipo do IOC.
- `_query_all`: um único `httpx.AsyncClient` com timeout e `asyncio.gather`: as fontes são consultadas **em paralelo**.
- `_build`: reúne MITRE, IPs resolvidos, screenshots, briefing, grafo; `cacheable` é falso se qualquer fonte deu erro.
- `enrich`: valida, calcula "repetido", tenta cache, monta, grava e devolve.

### 4.6 `providers/`: as fontes

`base.py` define o contrato:

- `Provider`: `supports` (tipos de IOC), `sections` (tópicos que alimenta), `needs_key`, `env_var`, `configured()`, `query()`.
- `safe_query`: **embrulha** cada consulta. Sem chave vira `no_key`; timeout, erro de rede ou exceção inesperada viram um resultado `error` com mensagem curta.
  Uma fonte quebrada nunca derruba a consulta inteira.
- `handle_status`: traduz 404 (sem registro), 401/403 (chave inválida), 429 (limite) e outros em mensagens claras.
- `fact()`: **um fato** sempre carrega texto, fonte e data (só se a fonte informou; `iso()` devolve `None` se não conseguir interpretar. Nunca inventa data).
- `rel()`: uma relação entre dois indicadores, também com fonte e data.

| Fonte | Tipos | Chave | Observação de segurança |
|---|---|---|---|
| VirusTotal | IP, domínio, URL, hash | sim | Chave no cabeçalho `x-apikey`; URL vai em base64 |
| AbuseIPDB | IP | sim | Chave no cabeçalho `Key` |
| GreyNoise | IP | opcional (Community) | Identifica ruído de internet e serviços comuns (RIOT) |
| URLhaus, MalwareBazaar, ThreatFox (abuse.ch) | vários | sim (a mesma) | Chave no cabeçalho; IOC vai como dado de formulário |
| OTX | vários | sim | Chave no cabeçalho; IOC passa por `quote()` |
| urlscan.io | URL, domínio, IP | só para varredura nova | Busca é consulta de varreduras existentes; texto da busca é citado e escapado |
| IP Geo/ASN (ipwho.is) | IP | não | IP validado e global |
| DNS | domínio, URL | não | **Desligado por padrão**: a resolução parte da sua máquina |

Ponto chave: **todas as chaves viajam em cabeçalhos HTTP, nunca na URL.** Assim elas não aparecem em mensagens de exceção, em logs de URL ou no histórico.

### 4.7 `scoring.py`: a reputação

1. Cada fonte devolve um risco de 0 a 100 (ou nenhum, se não opina).
2. Média ponderada por pesos (VirusTotal 0,50; AbuseIPDB 0,35; abuse.ch 0,40; urlscan 0,25; GreyNoise e OTX 0,15; outras 0,20).
3. **Piso:** o score não cai abaixo de 80% do maior risco individual (um sinal forte não é diluído por fontes silenciosas).
   Fontes ruidosas (OTX) não contam para o piso.
4. **Teto:** se o GreyNoise marca um serviço legítimo conhecido e nenhuma outra fonte passa de 50, o score é limitado a 15.
5. Faixas: 80+ crítico, 50+ alto, 20+ médio, abaixo disso baixo.

A "síntese" textual de cada faixa **só descreve o que as fontes reportam**. Ela não manda bloquear, encerrar ou escalar.
Um teste automático (`test_no_verdict_language_at_any_level_or_ioc_type`) falha se frases de decisão voltarem.

### 4.8 `briefing.py`: o motor do briefing (o maior módulo)

- `build`: junta tudo num dicionário com `assessment`, 4 `sections` (histórico, descoberta, infraestrutura, ameaça), `timeline`, `next_steps`, `executive_summary`.
- Seções recebem **fatos** dos provedores. **Hipóteses** vêm de `_rules`: regras explícitas e legíveis (por exemplo, "2 ou mais fontes concordam" gera uma hipótese
  de convergência; domínio registrado há menos de 30 dias com detecções gera uma hipótese com contrapeso). Cada hipótese traz base (fontes) e confiança.
- `_rank_key_facts`: marca o principal fato de cada fonte (máx. 4) para a tela mostrar o essencial; o resto fica em "mais evidências" (nada é descartado).
- `_historical_signals`: reúne sinais históricos (varreduras antigas, pulsos, registros) e diz se são relevantes.
- `_confidence`: confiança da **avaliação** (alta/média/baixa/sem dados) de 0 a 5 critérios (quantas fontes opinaram, divergência, dados com data...), com a lista de motivos.
  É diferente de **reputação do indicador**.
- `_next_steps`: caminhos de investigação (consultas prontas em KQL e Falcon, pivôs, comparar com outra fonte). Eles são opções, não ordens.
- `_hunt_queries`: gera consultas com o IOC **escapado** (`_kq`), para o valor não quebrar a sintaxe da query.
- Resumo executivo em duas versões: tela (IOC em texto) e `_safe` (defanged) para copiar.

### 4.9 `graph.py`, `ticket.py`, `reports.py`, `fmt.py`

- **graph.py:** cada aresta tem `sources` (quem disse) e `date`. A única aresta criada localmente é URL → host, marcada "análise local". Limite de 60 nós, mantendo os mais próximos da raiz (busca em largura).
- **ticket.py:** texto corrido em português. `plain()` remove símbolos e transforma URLs em "uma URL relacionada". O IOC é o único trecho com símbolos, e vai defanged.
- **reports.py:** exporta Markdown e CSV. O CSV usa `_safe_cell` (prefixa `'` em valores que começam com `= + - @`, evitando injeção de fórmula no Excel).
  O Markdown (corrigido nesta auditoria) passa todo texto de fonte externa por `_md()`, que escapa `\ ` * _ [ ] < > ! | #`, e só aceita links `http(s)`.
- **fmt.py:** datas `DD-MM-AAAA`, fuso fixo UTC-3 (o Brasil não tem horário de verão desde 2019), "menos de um dia" em vez de "há 0 dias".

### 4.10 `feeds.py`: notícias e leitura de artigo

- Lê RSS/Atom de 6 veículos. **As URLs estão fixas no código.** Não existe parâmetro do usuário que escolha o destino, então não há SSRF.
- XML pelo `defusedxml` (bloqueia XXE e "bombas de entidades"), tamanho máximo (2,5 MB), HTML removido, texto truncado, só links `https`.
- Categoria por palavras-chave (ransomware, vazamento, exploração, APT...). É **heurística automática**, e a tela avisa isso.
- Cache de 30 minutos na memória; atualização manual no máximo 1 vez por minuto.
- **Leitura de artigo** (`article_iocs`): o usuário escolhe um item da lista; o servidor busca a URL **guardada por ele no cache** (nunca uma URL vinda do cliente).
  Só `https`, só os domínios dos veículos (`ARTICLE_HOSTS`, com comparação exata de sufixo para que `evilbleepingcomputer.com` não passe),
  redirecionamentos **revalidados a cada salto** (no máximo 4), limite de 1,5 MB, só `text/html`.
  O HTML vira texto com `html.parser` (sem executar scripts), e o resultado passa pelo extrator.
- Nenhum IOC é enviado a lugar nenhum nesse processo.

### 4.11 `cves.py`

NVD API 2.0 cruzada com o catálogo KEV da CISA. URLs fixas, parâmetros só numéricos e datas geradas pelo programa, JSON validado campo a campo
(`CVE-AAAA-NNNN` por regex), texto truncado, tamanho máximo de 12 MB, cache. `NVD_API_KEY` opcional, enviada por cabeçalho.

### 4.12 `extract.py`: IOCs a partir de texto

Só regex sobre texto: sem rede e sem execução. Faz refang, encontra URLs, hashes, IPs públicos e domínios (apenas TLDs conhecidos, para não confundir `setup.exe` com domínio),
ignora domínios de grandes empresas e dos próprios veículos, conta repetições e limita a 60 resultados.
Testado contra entradas adversariais de 200 mil caracteres: respostas em menos de 0,05 s (sem ReDoS).
O resultado é uma **lista de candidatos para revisão**. Nada é consultado sem o clique do analista.

### 4.13 `static/`: a interface

- **`app.js` nunca usa `innerHTML`, `eval` ou `document.write`.** A função `h()` cria elementos e usa `textContent`/nós de texto. Dado de fonte externa vira **texto**, nunca HTML.
- Links externos só se passam por `safeUrl` (apenas `http(s)`, bloqueando `javascript:`), com `target=_blank` e `rel="noopener noreferrer"`.
- Screenshots do urlscan só entram se a URL bate com uma regex exata (`https://urlscan.io/screenshots/<uuid>.png`).
- Nenhum `style=` inline e nenhum `onclick` em atributo (a CSP os bloqueia). Estilos dinâmicos usam a CSSOM; eventos usam `addEventListener`.
- O IOC aparece em texto, **não como link**. "Copiar" usa a versão defanged.
- A página **Fontes** mostra só o *nome* da variável (`VT_API_KEY`), nunca o valor.
- Rotas por hash (`#/`, `#/ataques`, `#/graph/ID`, `#/cves`, `#/sources`, `#/report/ID`). O grafo é SVG próprio, sem biblioteca externa. **Sem CDN**: nada é carregado de fora.

### 4.14 `launcher.py` e o `.exe`

- Se já existir um Ghostint rodando na porta, só abre o navegador nele. Senão procura uma porta livre (8000 a 8019), sobe o servidor em `127.0.0.1` e abre o navegador quando ele responde.
- Na primeira execução cria o `.env` ao lado do `.exe` a partir do `.env.example` embutido (sem nenhuma chave).
- `Ghostint.spec` (PyInstaller) empacota o app; o workflow do GitHub Actions roda os testes e um teste de fumaça do executável antes de publicar.

---

## 5. Modelo de ameaças

**O que protegemos:** (a) suas chaves de API; (b) o histórico de IOCs (pode refletir casos reais); (c) a integridade do que a tela mostra; (d) a sua cota nas APIs.

**De quem:** sites maliciosos abertos no seu navegador; dados hostis vindos das fontes (nomes de pulsos, títulos de página, notícias); outros programas ou usuários na mesma máquina; a cadeia de suprimentos (dependências, build).

| Ameaça | Controle | Onde | Testado |
|---|---|---|---|
| Acesso pela rede | Escuta só em 127.0.0.1 | `config.py`, `launcher.py` | sim |
| DNS rebinding | `TrustedHostMiddleware` | `main.py` | sim (Host falso → 400) |
| CSRF (site mal-intencionado dispara ações) | `csrf_guard` + exigência de JSON | `main.py` | sim (novo) |
| XSS | Sem `innerHTML`, texto via DOM, CSP restritiva | `app.js`, `main.py` | revisão de código |
| Clickjacking | `X-Frame-Options: DENY`, `frame-ancestors 'none'` | `main.py` | sim |
| Injeção de SQL | Consultas parametrizadas | `db.py` | sim |
| Path traversal | Starlette `StaticFiles`; ids validados | `main.py` | sim |
| SSRF | URLs fixas; artigo só por ID do cache, domínios permitidos, redirecionamento revalidado | `feeds.py`, `cves.py` | sim |
| XXE / bomba de entidades | `defusedxml` | `feeds.py` | sim |
| Vazamento de chave | Chaves só em cabeçalhos; nunca devolvidas pela API | `providers/`, `main.py` | sim |
| Injeção de fórmula no Excel | `_safe_cell` | `reports.py` | sim |
| Injeção de Markdown (imagem remota, link, HTML) | `_md()` e `_url()` | `reports.py` | sim (novo) |
| ReDoS / entrada gigante | Limites de tamanho; regex sem retrocesso explosivo | `ioc.py`, `extract.py`, `main.py` | sim (medido) |
| Vazar informação da sua rede | IP privado recusado | `ioc.py` | sim |
| "Avisar o atacante" | DNS e varredura só por escolha explícita | `dns.py`, `main.py` | sim |
| Vereditos automáticos que enviesam | Síntese descritiva + teste que barra frases de decisão | `scoring.py`, `briefing.py` | sim |
| Segredos no Git | `.gitignore` (`.env`, `data/*.db`) | repositório | auditoria por grep |

---

## 6. Resultado da auditoria

### 6.1 O que testei e **não** encontrou problema

- Injeção de SQL em `q`, `type`, `level` e ids: nenhuma.
- `innerHTML`, `eval`, `new Function`, `document.write`, `subprocess`, `os.system`, `pickle`, `yaml.load`: **não existem** no projeto.
- Path traversal em `/static` (`..`, `%2e%2e`) e em ids de notícia: 404.
- Host forjado: 400. Cabeçalho CORS em respostas: ausente (leitura entre origens segue bloqueada pelo navegador).
- Regex com 200 mil caracteres adversariais: no máximo 0,04 s.
- As chaves em lugar nenhum de resposta de API, log de URL ou mensagem de erro de rede.

### 6.2 O que encontrei e **corrigi nesta auditoria**

1. **CSRF em POST/DELETE.** O app já exigia JSON (o que barra o caso comum), mas isso dependia de um comportamento da versão do FastAPI.
   Agora há uma defesa explícita por `Origin`/`Sec-Fetch-Site`, inclusive contra outra porta de `localhost`.
2. **`/docs`, `/redoc`, `/openapi.json` expostos.** Desligados.
3. **Exportação em Markdown aceitava texto de fonte externa sem escapar.** Um título de página ou nome de pulso poderia conter `![](http://servidor-do-atacante/x.png)`
   e, ao abrir o `.md` num visualizador, avisar o atacante. Agora todo texto externo é escapado e só links `http(s)` passam.
4. **Host `testserver` aceito em produção.** Existia só para os testes. Foi movido para a configuração de teste.

Cada correção tem teste automatizado. A suíte está com 102 testes passando.

### 6.3 Riscos que **continuam** (e o que fazer)

Ordenados por importância prática. Nenhum é uma vulnerabilidade explorável de fora com o app rodando local, mas você deve conhecê-los.

1. **Sem autenticação.** Por desenho, qualquer processo ou usuário **da mesma máquina** que acesse `127.0.0.1:8000` usa o app. Em PC pessoal, tudo bem.
   Em máquina compartilhada (servidor de terminal, RDP com vários usuários) é um risco. Nunca exponha em rede ou internet sem autenticação.
2. **Cadeia de suprimentos.** `requirements.txt` usa `>=` (versões não fixadas), não há `pip-audit` nem Dependabot, as Actions usam tags (`@v4`) e não SHAs,
   e o `.exe` **não é assinado**. Recomendações: fixar versões (lockfile com hashes), ligar Dependabot e `pip-audit` no workflow,
   fixar Actions por commit SHA e publicar o SHA-256 do `.exe` na Release.
3. **Dados em texto puro no disco.** `.env` (chaves) e `data/history.db` (IOCs de casos) não são criptografados. É o normal para ferramenta local,
   mas proteja a pasta (BitLocker, permissões) e **nunca** commite o `.env`. Se uma chave aparecer em print, troque-a.
4. **Você envia IOCs a terceiros.** É a função do app, mas uma URL **interna** (com token, nome de host da empresa) consultada vira dado entregue ao VirusTotal, OTX etc.
   O Ghostint recusa IP privado, mas não adivinha que um domínio ou URL é interno. Antes de consultar algo de um caso sensível, considere o que está sendo enviado.
   (Possível melhoria: um aviso discreto ao consultar URLs com parâmetros longos.)
5. **Redirecionamentos mantêm cabeçalhos de chave.** Os clientes HTTP seguem redirecionamentos. Em redirecionamento para outro domínio, o `httpx` remove `Authorization`, mas **não** cabeçalhos personalizados como `x-apikey`.
   O risco só existe se uma API oficial for comprometida e redirecionar. É baixo, e desligar o seguimento de redirecionamentos nos provedores exigiria testar cada API real
   (não consegui testar as APIs reais neste ambiente).
6. **Heurísticas podem errar.** Categoria das notícias e extração de IOC são automáticas. A tela avisa e pede revisão.
7. **Windows SmartScreen** avisa sobre o `.exe` não assinado. Assinar exige certificado pago.
8. **Sem HTTPS local e sem limite de taxa.** Em loopback isso é aceitável. Se um dia houver deploy, HTTPS, autenticação e limite por usuário passam a ser obrigatórios.

### 6.4 O que **não** consegui verificar

- Feeds, NVD, KEV e as APIs de reputação reais: o ambiente de desenvolvimento bloqueia esses hosts. Os testes usam respostas simuladas (`httpx.MockTransport`).
- O `.exe` do Windows e o workflow do GitHub Actions: nunca rodaram de verdade na minha frente.
- Android (Termux): script não testado em aparelho.

---

## 7. Se você for mexer no código: checklist de segurança

1. Todo texto que veio de fora (fonte, feed, artigo) deve ir para a tela com `textContent` (via `h()`), **nunca** `innerHTML`.
2. Todo link novo passa por `safeUrl`. Toda imagem nova precisa de regex exata.
3. Nova fonte: chave **em cabeçalho**, IOC validado por `parse_ioc`, resposta tratada por `handle_status`, e nenhum texto de decisão ("bloqueie", "encerre").
4. Nova rota que muda estado: ela herda o `csrf_guard`. Valide tamanho e formato da entrada.
5. Nova URL de destino: fixa no código. Nunca monte um destino a partir de dado do usuário.
6. Texto externo em exportações: passe por `_md()` (Markdown) ou `_safe_cell` (CSV).
7. Rode `pytest` antes de cada commit. O teste `no_verdict_language` protege a regra "a ferramenta descreve, o analista decide".
8. Não commite `.env` nem `data/*.db`.
