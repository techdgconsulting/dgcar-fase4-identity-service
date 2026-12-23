# Identity Service

O evento de status `EXCLUIDO` do Customer desativa a conta anterior e libera o login para uma nova conta, preservando a auditoria. A projeção mantém a exclusão como estado terminal; o provisionamento para o identificador excluído é recusado. A migration V5 e essa versão do consumidor devem estar implantadas antes de habilitar a exclusão no Customer. A entrega é eventual, não revoga tokens já emitidos e exige validação distribuída e de concorrência na AWS, conforme a ADR-236.

Tokens novos de operadores podem conter a claim informativa `operadorLogin`, usada pelo OS para registrar o identificador apresentado na Fase 3; tokens de CLIENTE não a incluem. O login é legível pelo portador do token e não equivale necessariamente a nome civil. A integração e suas limitações estão na ADR-231.

`POST /v1/sessoes/cliente` aceita CPF com ou sem formatação e senha. A conta precisa ter perfil `CLIENTE`, login com os 11 dígitos do CPF e projeção de status ativa. Novos provisionamentos e importações conferem o CPF com o Customer, conforme a ADR-217; contas anteriores ainda precisam de conciliação. Veja também a ADR-215.

Para apoiar essa reconciliação, `tools/conciliar_clientes.py` compara duas exportações CSV autorizadas, sem conectar aos bancos ou imprimir documentos. O CSV do Customer deve conter exatamente `cliente_id,documento`; o do Identity deve conter exatamente `cliente_id,login` e apenas contas de cliente. Mantenha as exportações e o relatório em local restrito, como `.checkpoints/`, ignorado pelo Git. Execute `python tools/conciliar_clientes.py --customer .checkpoints/customer.csv --identity .checkpoints/identity.csv`. Os códigos de saída são 0 para nenhuma divergência nas linhas fornecidas, 1 para divergências e 2 para erro de entrada. Uma exportação vazia ou incompleta não comprova a integridade da base; o relatório identifica linhas do CSV do Identity, não dados pessoais. A ferramenta não extrai, altera nem migra dados e não verifica status, autenticação ou eventos. Consulte a ADR-216.

`POST /v1/contas/importacoes` permite a um gestor ativo importar individualmente um hash BCrypt legado, com origem e responsável registrados na auditoria. Após autenticação bem-sucedida, senhas elegíveis são convertidas para Argon2id; senhas com menos de 12 caracteres ou com 72 bytes UTF-8 ou mais permanecem em BCrypt até que sejam trocadas. Para clientes, a associação é verificada junto ao Customer. Não há importação em lote nem transferência automática de dados. A operação requer transporte protegido no ambiente de implantação. Consulte as ADRs 213 e 217.

Configure `IDENTITY_CUSTOMER_URL` com a origem HTTP(S) do Customer para criar ou importar contas de clientes. O Identity encaminha a autorização do gestor para `GET /v1/clientes/{id}` e verifica o CPF. Sem a configuração ou com Customer indisponível, essas operações retornam 503; CPF divergente ou cliente inexistente retorna 409. A configuração local usa `http://customer:8083`; transporte protegido, confiança e autorização entre serviços precisam ser validados na AWS.

`POST /v1/senha` permite trocar a própria senha mediante login e senha atual. A conta precisa estar ativa e desbloqueada; clientes também dependem da projeção ativa do Customer. A alteração e o registro de auditoria são atômicos. A operação não recupera uma senha esquecida e não revoga tokens já emitidos. TLS e controle de taxa são necessários no ambiente de implantação; consulte a ADR-214.

`POST /v1/contas` permite a um GESTOR com token válido e conta ativa provisionar credenciais dos perfis disponíveis. O cliente exige `clienteId`; seu login permanece bloqueado enquanto a projeção do Customer não estiver ativa. A senha usa Argon2id e não é retornada. A API não cria administrador padrão. Consulte a ADR-212.

A migration V2 registra responsável, conta criada e instante na mesma transação da criação via API. `GET /v1/contas/{contaId}/provisionamento` permite a um gestor ativo consultar essa evidência. Contas anteriores e o bootstrap não recebem registro retroativo; a auditoria não inclui todas as operações administrativas.

Para a primeira conta, após migrar o banco e configurar `IDENTITY_JDBC_URL`, `IDENTITY_DB_USER` e `IDENTITY_DB_PASSWORD` por meio seguro, execute em terminal interativo `java -cp target/identity-service-0.1.0-SNAPSHOT.jar br.com.dgcar.identity.BootstrapGestor`. O comando solicita login e senha sem eco; ele recusa a inicialização se já houver qualquer conta. A execução no ambiente definitivo e o procedimento de acesso operacional ainda precisam ser validados.

Em 17/12/2026, `mvn -B -ntp clean package` aprovou 13 testes declarados, três optativos ignorados e 194/212 linhas cobertas (91,51%). A verificação de saúde habilitada por `IDENTITY_HEALTH_ENABLED=true` oferece `/live` e `/ready` na porta `IDENTITY_HEALTH_PORT`, padrão 8087. A prontidão verifica PostgreSQL e RabbitMQ, e a perda de banco foi testada no Kubernetes local. Os testes ignorados não estão comprovados nessa execução; consulte a ADR-198 para os limites.

O Identity mantém contas, credenciais e projeção do status cadastral em PostgreSQL próprio. A base local usa os perfis `ATENDENTE`, `MECANICO`, `GESTOR` e `CLIENTE`, senha com Argon2id e tokens assinados RS256. Clientes sem status ativo na projeção não autenticam. O consumidor opcional de status do Customer mantém inbox idempotente e versão monotônica.

O Dockerfile e `k8s/deployment.yaml` preparam o consumidor para validação local com banco próprio e Secrets. Customer → RabbitMQ → Identity foi validado entre pods, inclusive publicação com Identity parado e consumo após recuperação. Em 17/12/2026, o cenário foi repetido com a imagem construída pelo Dockerfile do serviço. Consulte as ADRs 192 e 194 para os limites.

O patch opcional `k8s/api-local-patch.yaml` e o Service `k8s/api-local-service.yaml` habilitam a API de sessão em cluster, com chave privada fornecida pelo Secret `identity-chave-privada`. A validação local rejeitou credenciais inválidas; login válido e provisionamento de contas não foram demonstrados nessa rodada. Consulte a ADR-202.

`IDENTITY_HTTP_BIND` aceita `127.0.0.1` (padrão) ou `0.0.0.0`. A escuta ampla exige controles de acesso de rede e transporte; veja a ADR-010.

Para compilar e testar, execute `mvn package` com Java 17, Maven e Docker para PostgreSQL e RabbitMQ Testcontainers. O processo usa `IDENTITY_JDBC_URL`, `IDENTITY_DB_USER` e `IDENTITY_DB_PASSWORD`; `IDENTITY_RABBIT_URI` habilita o consumidor de status. Execute `java -jar target/identity-service-0.1.0-SNAPSHOT.jar`.

Na execução local de `mvn test` em 12/12/2026, sete testes passaram e três testes optativos foram ignorados: `ContratoTokensServicosTest`, `FluxoCustomerIdentityTest` e `IdentityProcessoTest`. O JaCoCo registrou 157 de 167 linhas (94,01%) e 150 de 238 desvios (63,03%); o relatório local está em `target/site/jacoco/index.html`. A medição não comprova os testes ignorados.

Na mesma data, a suíte foi repetida com os três testes optativos habilitados e os JARs locais de Identity e Customer: os dez testes passaram, sem ignorados. O JaCoCo registrou 157 de 167 linhas (94,01%) e 151 de 238 desvios (63,45%). O contrato de tokens usa as classes locais de OS, Customer e Execution; o fluxo Customer–Identity usa bancos e RabbitMQ isolados, e o teste de processo inicia o JAR do Identity.

Para habilitar a API experimental exclusivamente em `127.0.0.1`, configure `IDENTITY_HTTP_LOCAL=true`, `IDENTITY_PRIVATE_KEY_FILE` para uma chave RSA PKCS#8 externa ao repositório, `IDENTITY_ISSUER`, `IDENTITY_AUDIENCE` e `IDENTITY_KEY_ID`. `IDENTITY_HTTP_PORT` define a porta, padrão 8082. A API está descrita em `openapi/identity-service.yaml` e a decisão na ADR-117. Não são criadas credenciais padrão; o provisionamento existente é apenas uma operação interna, utilizada nos testes.

OS, Customer e Execution validam tokens nas operações locais descritas nas ADRs 120 e 121. O Customer publica status e permite republicar o estado de um cliente; a carga inicial em lote ainda não está automatizada. Faltam distribuição e rotação de chaves, revogação, recuperação de conta, TLS, limitação de taxa e observabilidade. A base não está pronta para ambiente compartilhado ou produção.

Para validar o JAR em outro processo, após `mvn package`, execute `mvn '-Dtest=IdentityProcessoTest' '-Ddgcar.identity.jar=target/identity-service-0.1.0-SNAPSHOT.jar' test`. O teste gera uma chave RSA temporária e inicia PostgreSQL em container.
