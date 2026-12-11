# Ghostint

Cole um **IP, domínio, URL ou hash** e receba um **briefing investigativo** em 5 tópicos, com score de risco, próximos passos e cada informação rastreável até a fonte e a data. Roda localmente, na sua máquina, com histórico próprio.

## Regras do Ghostint

1. **Tudo tem origem.** Cada linha do briefing é um **Fato** (o que uma fonte retornou, com fonte, link e data) ou uma **Hipótese** (inferência do Ghostint, rotulada, com a base e a confiança, nunca apresentada como fato).
2. **Nunca inventa histórico.** Sem dado, o tópico diz "Sem vestígios", lista quem foi consultado e avisa que ausência de registro não prova que o IOC seja benigno.
3. **Indisponível não é limpo.** Fontes sem chave ou com erro aparecem como "Indisponíveis" na cobertura de cada tópico e nas limitações.
4. **Cada tipo de IOC tem tratamento próprio** (hipóteses, fontes e consultas de caça diferentes para IP, domínio, URL e hash).
5. **Datas em tudo.** Cada fato mostra a data informada pela fonte (ou "sem data informada"), e há uma linha do tempo cronológica e o horário da consulta.

## Ordem de leitura e o que cada indicador significa

A ferramenta é para analistas: a tela mostra primeiro a conclusão (Ghostint Intelligence Assessment), depois o histórico (Historical Behavior, com a linha do tempo) e por fim as evidências que sustentam a conclusão (Initial Discovery, Infrastructure Correlation, Threat & Campaign Correlation). O resumo executivo fica no fim da página.

- **Reputação do indicador:** o score de 0 a 100 calculado a partir das fontes.
- **Confiança da avaliação:** o quanto a conclusão se sustenta (quantas fontes opinaram, cobertura das fontes aplicáveis, divergência entre fontes, evidências com data). Os critérios aparecem na tela.
- **Sinais históricos:** registros passados (URLhaus, ThreatFox, MalwareBazaar, pulses do OTX, relatórios de abuso, detecções) que existem mesmo quando a reputação atual é baixa. Se a reputação for baixa e houver sinais relevantes, o Ghostint avisa para revisar antes de encerrar.

## Painel de ameaças, CVEs e relatório detalhado

- **Página inicial:** manchetes recentes de ataques cibernéticos (The Hacker News, BleepingComputer, Krebs, SecurityWeek, The Record, CISA), selecionadas e etiquetadas automaticamente por palavras-chave. São notícias de terceiros, não fatos verificados.
- **Últimas CVEs:** NVD (NIST) cruzado com o catálogo KEV da CISA (exploração ativa). Chave opcional `NVD_API_KEY` aumenta o limite.
- **Relatório detalhado:** botão na investigação. Abre uma página completa (conclusão, histórico, evidências, linha do tempo, relações, MITRE, dados por fonte, metodologia, próximos passos) que pode ser impressa ou salva em PDF, e o `.md` exportado segue a mesma estrutura.
- Esses feeds só fazem GET em endereços fixos de sites públicos, sem enviar nenhum IOC, mas seu IP aparece para esses sites. `ENABLE_FEEDS=false` desliga tudo isso. O XML é lido com `defusedxml`, com limite de tamanho, só links https e todo texto exibido como texto.

## O briefing

| Tópico | O que traz |
|---|---|
| 1. Initial Discovery | Veredito inicial de cada fonte, screenshot da página (URLs) |
| 2. Infrastructure Correlation | ASN, DNS, certificados TLS, registro do domínio, IPs/domínios co-hospedados, redirecionamentos |
| 3. Historical Behavior | Primeira/última vez visto, relatórios, varreduras, em ordem cronológica |
| 4. Threat & Campaign Correlation | Malware, famílias, campanhas, atores e técnicas MITRE **citados pelas fontes** (dado de terceiros) |
| 5. Analyst Assessment | Score, confiança, como foi calculado e limitações |
| Investigation Paths | Caminhos de investigação (opções, não recomendações), links de pivot e consultas prontas (KQL do Sentinel/Defender e Falcon) |

Mais: **resumo executivo** (determinístico, só com fatos citados), linha do tempo, dados originais por fonte e exportação do briefing em `.md`.

## Fontes

| Fonte | IP | Domínio | URL | Hash | Chave |
|---|---|---|---|---|---|
| VirusTotal | ✔ | ✔ | ✔ | ✔ (+MITRE de sandbox) | `VT_API_KEY` |
| AbuseIPDB | ✔ | | | | `ABUSEIPDB_API_KEY` |
| GreyNoise (Community) | ✔ | | | | opcional |
| URLhaus | ✔ | ✔ | ✔ | ✔ | `ABUSECH_API_KEY` |
| MalwareBazaar | | | | ✔ | `ABUSECH_API_KEY` |
| ThreatFox | ✔ | ✔ | ✔ | ✔ | `ABUSECH_API_KEY` |
| AlienVault OTX | ✔ | ✔ | ✔ | ✔ | `OTX_API_KEY` |
| urlscan.io | ✔ | ✔ | ✔ | | opcional (obrigatória só para pedir varredura nova) |
| ASN/Geolocalização (ipwho.is) | ✔ | | | | não |
| DNS ativo | | ✔ | ✔ | | desligado por padrão |

**urlscan.io:** por padrão o Ghostint só **busca varreduras que já existem** (screenshot, IPs, TLS, veredito). O botão "Solicitar nova varredura" aparece se `URLSCAN_API_KEY` estiver configurada e pede confirmação, porque o urlscan visita o site e o dono pode perceber. A varredura fica `unlisted` (mude em `URLSCAN_VISIBILITY`).

## Instalação (Windows)

1. Python 3.10+ (python.org, marque *Add Python to PATH*).
2. Duplo clique em **`run.bat`** (cria o ambiente, instala e abre o navegador). Linux/macOS: `./run.sh`.
3. Preencha o `.env` (criado na primeira execução). Sem chave a fonte fica cinza no topo da tela e é listada como indisponível no briefing.
4. Para iniciar com o Windows: `Win+R` → `shell:startup` → atalho para o `run.bat`.

**Atualizando da v2:** copie sua pasta `data/` (o histórico) e seu `.env` para a pasta nova. Consultas antigas abrem normalmente, mas sem briefing: use "Reconsultar agora". As variáveis `TIA_HOST/TIA_PORT` ainda funcionam.

## Score de risco

Média ponderada do risco que cada fonte opina (VirusTotal 0,50 · AbuseIPDB 0,35 · URLhaus/MalwareBazaar/ThreatFox 0,40 · urlscan 0,25 · GreyNoise e OTX 0,15), com **piso** de 80% do maior risco individual e **teto** de 15 para serviço legítimo conhecido (GreyNoise RIOT). Pulses do OTX (contribuições da comunidade) entram na média, mas não puxam o piso nem impedem o teto. Níveis: 0–19 baixo · 20–49 médio · 50–79 alto · 80–100 crítico. Pesos em `app/scoring.py`.

## Segurança

- Escuta só em `127.0.0.1`. Não mude para `0.0.0.0` sem autenticação.
- `.env` está no `.gitignore`: **nunca suba para o GitHub**.
- Consultar um IOC o envia a terceiros. Não consulte hashes/URLs internos e confidenciais.
- DNS ativo desligado (resolver domínio malicioso gera tráfego visível ao atacante).
- Dados das fontes são exibidos como texto, nunca como HTML; a exportação CSV neutraliza fórmulas.
- Os screenshots são carregados do urlscan.io pelo seu navegador.
- A interface não usa nenhuma biblioteca externa (nem CDN): o grafo é desenhado por código próprio em SVG.
- Cabeçalhos de segurança em todas as respostas: CSP restrita (sem script ou estilo inline, só a própria origem e imagens do urlscan.io), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- O servidor só aceita requisições cujo `Host` seja local (127.0.0.1, localhost, ::1), o que bloqueia DNS rebinding. Para acessar por outro nome, liste-o em `GHOSTINT_ALLOWED_HOSTS` no `.env`.
- A página Fontes e APIs mostra só o status e o nome da variável de cada chave, nunca o valor.
- Na tela o IOC aparece em texto puro, sem link. Ao copiar o resumo executivo, os 5 tópicos, o resumo para ticket ou exportar, o IOC sai com defang.

## Caminho para IA (futuro)

O briefing atual é **determinístico** (regras em `app/briefing.py`), o que garante rastreabilidade. Uma camada de IA deve entrar como *narradora*, nunca como fonte:

1. **Entrada restrita:** o modelo recebe só o JSON de fatos e hipóteses do briefing, cada item com um id, e nada mais.
2. **Saída verificável:** cada frase gerada precisa citar ids de fatos; um validador descarta frases sem citação, com datas/valores que não existam nos fatos ou que apresentem hipótese como fato.
3. **Onde plugar:** um módulo `app/narrator.py` que reescreve o resumo executivo e sugere próximos passos; o texto determinístico continua como padrão e como fallback.
4. **Privacidade:** IOCs de incidentes podem ser sensíveis. Prefira modelo local (ex.: Ollama) ou envie só IOCs já defangados e sem contexto interno.
5. **Avaliação:** um conjunto de casos com resposta esperada (inclusive "sem vestígios") para medir alucinação antes de ligar.

## Estrutura

```
app/
  main.py        API FastAPI           briefing.py   fatos/hipóteses, próximos passos, resumo
  enrich.py      orquestra e cache     scoring.py    score
  ioc.py         detecção e defang     reports.py    exportação .md/.csv
  db.py          histórico (SQLite)    providers/    uma classe por fonte
  graph.py       grafo de relações     ticket.py     resumo para ticket em texto corrido
  fmt.py         datas (Dia-Mês-Ano, UTC-3)
  static/        index.html, app.css, app.js (menu lateral, páginas, grafo), favicon e logo
tests/           testes (pytest)
```

Nova fonte: classe em `app/providers/` herdando de `Provider`, emitindo `fact(...)` por tópico, registrada em `providers/__init__.py`.

## Testes

```
pip install -r requirements-dev.txt
python -m pytest
```

## Roadmap

Grafo de relacionamento entre IOCs · exportar blocklist/regras · relatório em PDF · Shodan/Censys como fontes · camada de IA (acima).

## Uso diário sem Python: Ghostint.exe

Um arquivo só, duplo clique:

- Abre o servidor local (somente 127.0.0.1) e o navegador sozinho. Se já estiver rodando, só reabre a página.
- Na primeira execução cria `.env` e a pasta `data/` ao lado do `.exe` (suas chaves e seu histórico ficam com você, nunca dentro do programa).
- Se a porta 8000 estiver ocupada, usa a próxima livre.

Como gerar:

1. **GitHub Actions (recomendado):** Actions → "Build Ghostint.exe" → Run workflow, e baixe `Ghostint-windows` em Artifacts. Ao criar uma tag `v1.0`, o `.exe` vai para Releases automaticamente. O workflow roda os testes e um teste de fumaça do executável antes de publicar.
2. **Local no Windows:** instale Python só para construir e rode `build_exe.bat`. O resultado fica em `dist\Ghostint.exe`.

Aviso: o Windows SmartScreen pode alertar por o executável não ser assinado. Para amigos, prefira que construam a partir do código ou confirmem o hash da Release. Cada pessoa usa as próprias chaves de API.

## Android (Termux)

Roda inteiro no celular, só acessível dele mesmo (127.0.0.1), sem expor nada na rede.

1. Instale o **Termux pelo F-Droid** (f-droid.org). A versão da Play Store está desatualizada.
2. Copie a pasta do Ghostint para o celular (ou `git clone` dentro do Termux: `pkg install git`).
3. `cd ghostint && bash termux.sh`. A primeira vez instala as dependências (alguns minutos).
4. Abra `http://127.0.0.1:8000` no Chrome do celular e use "Adicionar à tela inicial".
5. Chaves de API: edite o `.env` (`nano .env`). Sem chaves, usa só as fontes gratuitas.

Observações: o histórico fica no armazenamento do Termux, separado do PC. Para o celular continuar rodando com a tela apagada, desative a otimização de bateria para o Termux. O script não foi testado em um Android real.

Guia passo a passo para gerar o `.exe` pelo GitHub: [COMO_GERAR_EXE.md](MANTENEDOR_GERAR_EXE.md).

## Novidades da v5: investigação enxuta e notícias investigáveis

- **Resumo / Detalhado:** o resultado abre na aba Resumo (conclusão, 4 tópicos com os 2 fatos principais, cronologia recente e 3 próximos passos). A aba Detalhado traz tudo: evidências completas, linha do tempo, consultas prontas, dados originais e resumo executivo. Ações secundárias ficam em "Mais ações".
- **Página inicial = Investigação.** A busca é o centro. Abaixo, um radar com 3 manchetes; o painel completo (filtros por categoria, gráficos) fica na aba **Ataques recentes** do menu.
- **Histórico:** mostra as 5 últimas e recolhe o resto em "Ver anteriores".
- **Tela larga:** o layout usa a largura toda e amplia a escala em monitores ultrawide.
- **Extração de IOCs:** (1) cole um texto/relatório na página Investigação; (2) em Ataques recentes, "Ler artigo e extrair IOCs" lê o artigo e lista os indicadores. Você escolhe o que investigar; nada é consultado automaticamente.
  - Segurança: a leitura do artigo só aceita itens da lista já carregada (você nunca informa URL), apenas https, apenas dos veículos dos feeds, redirecionamentos revalidados, limite de 1,5 MB, texto extraído sem executar nada. A extração é heurística e ignora domínios de grandes empresas e dos próprios veículos.

## Princípio: a ferramenta descreve, o analista decide

O Ghostint não manda bloquear, encerrar, isolar ou abrir incidente. A "Síntese das evidências" diz apenas o que as fontes reportam; as hipóteses são rotuladas e neutras; "Caminhos de investigação" são opções (logs, pivôs, outras fontes), não recomendações. Um teste automatizado (`test_no_verdict_language_at_any_level_or_ioc_type`) falha se frases de decisão reaparecerem nas sínteses, hipóteses, próximos passos ou no resumo para ticket.
