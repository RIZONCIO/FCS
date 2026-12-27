# Relatório de desempenho de inicialização

## Conclusão

Na máquina de desenvolvimento Windows 11 usada para esta medição, a build
`onedir` atual abriu a janela principal em média em **1.913 ms**, contra
**4.454 ms** para a build de referência anterior. A redução medida foi de
**2.541 ms (57,0%)**. A build atual também abriu cerca de 10% mais rápido que
o lançamento Python medido nas mesmas condições.

A comparação mede o tempo desde o lançamento do processo até uma janela Qt
visível de pelo menos 760 × 520 pixels, que corresponde à janela principal
(o splash tem 520 pixels de largura). Não foi usado o splash como substituto
da janela principal.

## Amostras

Cada variante foi iniciada três vezes, com diretório de trabalho e dados
isolados por execução. CPU e working set foram lidos quando a janela principal
ficou visível. Os tempos são médias aritméticas.

| Variante | Janela principal (ms) | CPU do processo (ms) | Working set (MB) |
|---|---:|---:|---:|
| Python (`pythonw.exe main.py`) | 2.124,5 | 1.880,2 | 222,3 |
| Executável de referência (`onedir`) | 4.453,8 | 1.776,0 | 207,5 |
| Executável atualizado (`onedir`) | 1.913,3 | 1.697,9 | 204,7 |

| Execução | Python (ms) | Referência (ms) | Atual (ms) |
|---|---:|---:|---:|
| 1 | 2.299,4 | 4.641,7 | 1.927,2 |
| 2 | 2.100,5 | 4.142,9 | 1.899,7 |
| 3 | 1.973,7 | 4.576,9 | 1.913,1 |

As medições internas da build atual mostram:

| Etapa | Média (ms) |
|---|---:|
| Importação dos módulos da aplicação (Python) | 229,2 |
| Verificações essenciais de segurança | 118,0 |
| Construção da janela principal e páginas | 916,0 |
| Janela principal mostrada, desde o início instrumentado | 1.635,3 |
| Event loop responsivo, desde o início instrumentado | 1.745,8 |

As medições do executável de referência não tinham instrumentação interna
equivalente. Por isso, os dados dessa variante se limitam às medições externas.

## Causas e alterações

- `utils.caminhos.get_pasta_cofre()` assegurava permissões em cada resolução
  dos caminhos, iniciando `icacls` duas vezes por chamada. Vários componentes
  resolvem o caminho durante o startup. A criação sob `%LOCALAPPDATA%` já
  herda as ACLs do perfil Windows do usuário; removi a execução repetida de
  `icacls`, sem solicitar elevação e sem executar subprocessos para resolver
  caminhos.
- A verificação de `icacls` usava subprocesso sem configuração para ocultar a
  janela de console. Essa chamada era a origem identificada para os consoles
  auxiliares; `conhost` também foi observado na amostragem anterior. A
  contagem exata de filhos por PID não pôde ser coletada: a assinatura WMI
  necessária para essa observação retornou “Acesso negado”.
- O splash aguardava um atraso mínimo artificial de 900 ou 1.800 ms depois
  das verificações. Removi apenas esse atraso; as verificações de segurança
  continuam sendo executadas em `QThread` e devem terminar antes da janela
  principal.
- Adicionei medição local, sem senhas ou dados do cofre, para importações,
  verificações, configuração, autenticação, construção da janela e prontidão
  do event loop. O relatório mais recente de cada inicialização fica em
  `%LOCALAPPDATA%\FortiCoreSentinel\Logs\startup-performance.json`.

O caminho de verificação do Environment Inspector permanece sob demanda e
usa `CREATE_NO_WINDOW` para iniciar o PowerShell. A configuração PyInstaller
permanece `onedir` com `console=False`; não foi feita migração de formato.
Não há uso de `multiprocessing` na aplicação, portanto não foi adicionado
`freeze_support()`.

## Método e limitações

- Ambiente: Windows 11, build 26300; Python 3.13.17; PyInstaller 6.22.3.
- A referência foi a build `dist-baseline` criada antes das alterações de
  desempenho; a variante atual foi reconstruída com o mesmo arquivo `.spec`.
- As variantes Python e executável usaram dados e diretórios de trabalho
  temporários independentes, removidos após as medições.
- As amostras representam esta máquina de desenvolvimento, não uma instalação
  limpa. Windows 10, assinatura digital, impacto de antivírus/Defender e
  hardware diferente não foram testados.
- O maior estágio interno ainda é a construção da janela e das páginas
  (~916 ms). Não foi adiada a inicialização de páginas; a medição disponível
  não justifica alterar sua ordem de inicialização e o escopo foi mantido
  restrito às causas comprovadas.

## Auditoria do ciclo de vida de inicialização

Na revisão de 27/12/2026, foi identificado um bloqueio real entre o splash e a
janela principal. O worker emitia a conclusão, o callback do splash aceitava o
diálogo modal e `run_qt_pilot()` chamava `QThread.wait(5000)` antes de iniciar
o event loop principal. A solicitação de `QThread.quit()` era uma conexão
enfileirada para a thread GUI; quando o diálogo encerrava seu event loop
aninhado, a thread GUI podia bloquear nessa espera antes de processar a
solicitação. O timeout então lançava uma exceção antes da construção/
apresentação da janela e podia deixar a thread Qt ativa.

Também havia uma corrida de ordem: o worker era iniciado no construtor do
splash, antes de `QDialog.exec()`. Se o worker terminasse antes do diálogo
entrar no event loop modal, `accept()` podia ocorrer cedo e uma chamada
posterior a `exec()` reabria o diálogo sem outro sinal de conclusão. O worker
agora só é iniciado por um timer de zero milissegundos após a exibição do
splash, já dentro do event loop.

Correções:

- A solicitação de `quit()` agora é entregue diretamente ao `QThread` a partir
  do sinal de conclusão; o worker emite conclusão em `finally`, inclusive em
  exceções inesperadas. A espera só ocorre após o splash confirmar a conclusão
  e não usa um timeout que interrompa trabalho legítimo.
- Erros do worker viram alertas visíveis; uma falha fora do splash é registrada
  sem mensagem de exceção sensível e apresentada em uma caixa de diálogo. O
  estado de segurança inválido continua bloqueando o cofre.
- A inicialização registra PID, etapa, estado da janela/event loop, threads,
  filhos iniciados e tipos/códigos de erro no JSON local. Um watchdog de 10 s
  registra um snapshot se a janela ainda não tiver aparecido; ele não encerra
  nenhuma operação.
- Uma trava `QLockFile` por usuário impede instâncias duplicadas. A preferência
  “Iniciar minimizado” continua disponível e, quando escolhida, a janela fica
  minimizada na barra de tarefas; o aplicativo não possui bandeja do sistema.

### Credential Manager

O caminho de armazenamento usa `keyring`/`WinVaultKeyring`, que chama
`CredWrite`. As chaves de integridade geradas pelo FortiCore são de 32 bytes
(64 caracteres hexadecimais); o código de inicialização não as regrava em
loop. O `WinError 8` visto neste computador é o código retornado pelo Windows
para falta de recursos ao processar `CredWrite`; o código-fonte não indica que
o tamanho do segredo exceda o limite da API nem que a thread do splash provoque
esse erro. Portanto, é uma falha independente do bloqueio de ciclo de vida e
sua causa interna no Windows ainda requer diagnóstico no sistema afetado.

O FortiCore não desativa o Credential Manager nem grava o segredo em texto
claro. Se a chave protegida não puder ser criada/lida, o diagnóstico expõe o
código numérico e os tipos das exceções encadeadas, a inicialização mostra o
alerta e a autenticação permanece bloqueada.

Os testes adicionados exercitam término do worker, exceção simulada, apresentação
do código `CredWrite` sem persistir mensagens/segredos e exclusão mútua da
instância. O teste de inicialização Python com a janela real e armazenamento
secreto em memória de teste também confirmou que a janela aparece antes do
event loop e que o processo Qt termina ao fechar.

O smoke test do executável `onedir` foi executado com diretório de dados
temporário. Ele apresentou a caixa de erro `Falha ao iniciar FortiCore
Sentinel` (514 × 194 px), em vez de permanecer sem janela. O diagnóstico
registrou `authentication_setup`, `CorruptSecurityState` → `CredWrite`,
código Windows 8, threads `MainThread` e `Thread-1` (watchdog) e zero filhos
auxiliares. A caixa de erro ficou visível após **2.086 ms**; o working set
observado nesse momento foi **119,1 MB** e CPU acumulada **890,6 ms**. Após
fechar a caixa, o processo encerrou (`CloseMainWindow=True`, `FinalAlive=False`).
A interface principal não foi alcançada nessa execução porque o Credential
Manager desta máquina recusou a gravação.

Reinicialização do Windows, abertura com cofre existente em instalação real,
uso de Credential Manager funcional e medição de RAM após encerramento ainda
precisam ser validados no computador afetado. Este relatório não declara esses
cenários aprovados.
