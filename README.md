# FortiCore

FortiCore é um aplicativo desktop local para organização de senhas e dados pessoais,
com gerador de senhas, cofre KeePass (.kdbx), catálogo telefônico, galeria de imagens
e recursos de segurança para o ambiente Windows.

O projeto busca oferecer uma interface prática para manter informações sensíveis
em um banco local protegido, sem exigir sincronização em nuvem.

## Principais funcionalidades

- Geração de senhas configurável
- Cofre KeePass compatível com bancos `.kdbx`
- Autenticação e bloqueio de sessão
- Catálogo telefônico protegido
- Armazenamento de imagens no cofre
- Backup, verificação de integridade e recuperação
- Environment Inspector
- Temas visuais, modos claro/escuro e efeitos sonoros locais
- Idiomas: português brasileiro, inglês, espanhol e russo
- Verificação individual de e-mails vazados por meio do XposedOrNot

## Privacidade e segurança

- Os dados são destinados ao armazenamento local do usuário.
- Consultas de vazamento são realizadas somente após confirmação explícita.
- Senhas não são enviadas ao serviço de consulta de e-mails.
- A consulta principal utiliza a API pública do XposedOrNot.
- O FortiCore também disponibiliza um link manual para o
  [Have I Been Pwned](https://haveibeenpwned.com/) sem enviar o e-mail
  automaticamente.
- Nenhum resultado pode garantir que um endereço nunca esteve comprometido.

Este projeto não promete proteção absoluta. Senhas mestras, backups e configurações
do sistema continuam sendo responsabilidade do usuário.

## Compatibilidade

O desenvolvimento e a compilação usam Python; a distribuição Windows `onedir`
inclui o runtime Python e as bibliotecas Qt/Python necessários. O usuário final
não precisa instalar Python ou PySide6. Bancos `.kdbx` podem ser utilizados por
clientes KeePass compatíveis.

Requisitos gerais de desenvolvimento:

- Python 3.8 ou superior
- pip
- Dependências listadas em `requirements.txt`
- PySide6 para a interface piloto Qt

## Como obter o projeto

```bash
git clone https://github.com/RIZONCIO/GGS.git
cd GGS
python -m pip install -r requirements.txt
```

Para iniciar a interface Qt piloto:

```bash
python run_qt_pilot.pyw
```

## Desenvolvimento e testes

Instale as dependências e execute a suíte pytest disponível no repositório:

```bash
python -m pip install -r requirements.txt
pytest
```

Execute testes específicos durante alterações relacionadas:

```bash
pytest tests/test_qt_settings.py
pytest tests/test_qt_hibp.py
pytest tests/test_qt_pilot.py
```

Não execute lançadores diferentes simultaneamente quando ambos puderem acessar
o mesmo banco KeePass.

## Contribuição

Contribuições são bem-vindas. Antes de enviar alterações:

1. Crie uma branch a partir da versão atual.
2. Preserve configurações, cofres e dados existentes.
3. Inclua testes para novos comportamentos.
4. Execute a menor suíte relacionada e depois a regressão necessária.
5. Abra um Pull Request descrevendo alterações, validação e riscos.

Evite incluir cofres, chaves, credenciais, dados pessoais ou resultados contendo
informações privadas em issues, commits ou relatórios.

## Armazenamento local no Windows

| Diretório | Finalidade |
|---|---|
| `C:\Program Files\FortiCoreSentinel\` | Executável, runtime Python, bibliotecas e recursos estáticos. Não contém dados pessoais. |
| `%LOCALAPPDATA%\FortiCore Sentinel\Vault176235\` | KDBX, assinatura HMAC, autenticação, configurações, backups e relatórios locais. |
| `%LOCALAPPDATA%\FortiCore Sentinel\Vault176235\backups\` | Backups automáticos e pacotes de recuperação criptografados. |
| `%LOCALAPPDATA%\FortiCore Sentinel\Vault176235\environment_reports\` | Relatórios do Environment Inspector. |
| `%LOCALAPPDATA%\FortiCoreSentinel\Logs\` | Diagnósticos operacionais sem dados do cofre ou segredos. |

Os dados são separados por conta Windows. A primeira execução procura os caminhos
legados do perfil, da pasta de trabalho e da instalação; migra por cópia, valida
KDBX, HMAC e estado de autenticação, e mantém a origem. Se a validação ou a
migração falhar, a aplicação bloqueia a criação de um cofre vazio. Arquivos
exportados pelo usuário podem ser gravados em uma pasta escolhida explicitamente
e não fazem parte do armazenamento automático.

## Build Windows reproduzível

Instale as dependências de build em um ambiente Python limpo:

```powershell
python -m pip install -r requirements-build.txt
```

O ponto de entrada versionado é `main.py`. Gere uma distribuição `onedir`:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_windows.ps1 -Version "1.0.0"
```

O script utiliza `FortiCoreSentinel.spec`, gera
`dist\FortiCoreSentinel-1.0.0-windows.zip`, cria
`dist\SHA256SUMS.txt` e não empacota o diretório `cofre`, testes, caches ou cofres reais.
A compilação verifica `python313.dll`, o plugin Qt `qwindows.dll`, fontes e ícone.
Para gerar o instalador, instale o Inno Setup 6 e execute:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_installer.ps1 -Version "1.0.0"
```

O instalador coloca somente o aplicativo em `Program Files`, cria atalhos e usa
o desinstalador padrão sem remover dados em `%LOCALAPPDATA%`. Se o redistribuível
VC++ x64 for necessário, disponibilize-o localmente como
`redist\vc_redist.x64.exe`; o instalador oferece a instalação como opção visível,
sem download automático. A compilação não busca dependências em rede.

## Desempenho de inicialização

O aplicativo grava medições locais sem credenciais ou dados pessoais em
`%LOCALAPPDATA%\FortiCoreSentinel\Logs\startup-performance.json`.
Os resultados comparativos, as causas identificadas e as limitações dos testes
estão no [relatório de inicialização](./docs/startup-performance.md).
As conclusões do ciclo de vida do tutorial e da auditoria de processos estão
no [relatório do tutorial](./docs/tutorial-lifecycle-audit.md).

## Problemas e segurança

- Relate bugs e solicitações pelo
  [GitHub Issues](https://github.com/RIZONCIO/GGS/issues).
- Para vulnerabilidades, não publique detalhes exploráveis publicamente; use o canal
  privado de contato disponível no perfil ou repositório oficial.
- Consulte o projeto antes de assumir formatos, caminhos ou mecanismos internos:
  o repositório evita documentar detalhes operacionais desnecessários à utilização.

## Licença

Este projeto está licenciado sob a [MIT License](LICENSE).

## Links oficiais

- Repositório: https://github.com/RIZONCIO/GGS
- XposedOrNot: https://xposedornot.com/
- Have I Been Pwned: https://haveibeenpwned.com/
