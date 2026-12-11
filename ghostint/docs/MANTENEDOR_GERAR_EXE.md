# Como gerar o Ghostint.exe (sem instalar nada)

O GitHub monta o `.exe` para você, em um computador Windows dele. Não precisa de Python no seu PC.

## Opção 1: baixar pronto (a mais fácil)

1. Abra o repositório no GitHub e clique em **Releases** (barra lateral direita).
2. Baixe o **Ghostint.exe** da versão mais recente.
3. Dê duplo clique. O navegador abre sozinho.

Se ainda não existir nenhuma Release, use a opção 2.

## Opção 2: gerar você mesmo no GitHub

1. Faça um **fork** do repositório (botão *Fork*, no canto superior direito).
2. No seu fork, abra a aba **Actions**. Se aparecer um aviso, clique em *I understand my workflows, go ahead and enable them*.
3. Escolha **Build Ghostint.exe** na lista da esquerda.
4. Clique em **Run workflow** e depois no botão verde **Run workflow**.
5. Espere uns 3 a 5 minutos, até aparecer um check verde.
6. Clique na execução e, no fim da página, em **Artifacts**, baixe **Ghostint-windows**.
7. Extraia o zip. Dentro está o `Ghostint.exe`.

## Opção 3: publicar como Release (para o mantenedor)

Quando criar uma tag de versão, o GitHub gera o `.exe` e anexa na Release sozinho:

```
git tag v1.0
git push origin v1.0
```

## Usando o Ghostint.exe

- Coloque o `.exe` em uma pasta só dele (ex.: `C:\Ghostint`). Ele cria ali o arquivo `.env` e a pasta `data` (seu histórico).
- Abra o `.env` com o Bloco de Notas e cole suas chaves de API. Sem chaves, ele usa só as fontes gratuitas.
- Para parar, feche a janela preta.
- Se o Windows mostrar "O Windows protegeu seu computador", é porque o programa não é assinado. Clique em *Mais informações* e depois *Executar assim mesmo*, apenas se você baixou da Release ou do build do próprio repositório.

## Se der erro no Actions

- **X vermelho:** abra a execução e veja qual passo falhou (testes, build ou teste do executável). Copie o erro e abra uma *Issue*.
- **Não aparece "Run workflow":** confirme que o arquivo `.github/workflows/build-windows.yml` está na branch `main`.

## Prefere gerar no próprio PC?

Instale o Python 3.12, dê duplo clique em `build_exe.bat` e pegue o resultado em `dist\Ghostint.exe`.
