# 👻 Ghostint

Cole um IP, domínio, URL ou hash e receba um resumo de threat intelligence com conclusão, histórico e evidências, cada fato com a sua fonte.

Roda só no seu computador. Nada fica na nuvem.

## Como usar (Windows)

1. Clique em **Releases** (à direita, nesta página) e baixe o **Ghostint.exe**.
2. Coloque o arquivo em uma pasta sua (ex.: `C:\Ghostint`) e dê duplo clique. O navegador abre sozinho.
3. **Opcional, para mais fontes:** feche o programa, abra o arquivo `.env` que apareceu na mesma pasta do `.exe`, cole suas chaves de API, salve e abra o `.exe` de novo.

Sem chaves ele já funciona, só com menos fontes. Para saber onde conseguir cada chave, veja os comentários dentro do próprio `.env`.

Se o Windows avisar "O Windows protegeu seu computador", clique em **Mais informações** e depois **Executar assim mesmo**. O aviso aparece porque o programa não é assinado.

## Dúvidas comuns

- **O contador de fontes não subiu depois de colocar as chaves:** o `.env` precisa estar na mesma pasta do `.exe`, e o programa precisa ser reaberto depois de salvar.
- **Nunca compartilhe seu `.env`**, ele contém suas chaves.

## Para quem quer mexer no código

Veja a [documentação completa](docs/DOCUMENTACAO.md).
