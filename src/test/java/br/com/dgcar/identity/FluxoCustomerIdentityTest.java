package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.ConsumidorStatusCliente;
import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.HashSenha;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rabbitmq.client.ConnectionFactory;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.net.URI;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import static org.junit.jupiter.api.Assertions.*;

/** Integração opcional com o JAR real do Customer e bancos isolados. */
@Testcontainers
@EnabledIfSystemProperty(named="dgcar.customer.integracao",matches="true")
class FluxoCustomerIdentityTest {
 @Container static final PostgreSQLContainer<?> customer=new PostgreSQLContainer<>("postgres:16-alpine");
 @Container static final PostgreSQLContainer<?> identity=new PostgreSQLContainer<>("postgres:16-alpine");
 @Container static final GenericContainer<?> rabbit=new GenericContainer<>("rabbitmq:3.13-alpine").withEnv("RABBITMQ_DEFAULT_USER","testuser").withEnv("RABBITMQ_DEFAULT_PASS","testpass").withExposedPorts(5672).waitingFor(Wait.forLogMessage(".*Server startup complete.*\\n",1));
 @Test void publicacaoReconstrucaoReentregaEOrdem(@TempDir Path diretorio)throws Exception {
  var customerDb=db(customer);var identityDb=db(identity);Flyway.configure().dataSource(identityDb).load().migrate();
  String jar=System.getProperty("dgcar.customer.jar");assertNotNull(jar,"Informe -Ddgcar.customer.jar");
  Path caminho=Path.of(jar).toAbsolutePath();assertTrue(java.nio.file.Files.isRegularFile(caminho));
  var f=new ConnectionFactory();f.setHost(rabbit.getHost());f.setPort(rabbit.getMappedPort(5672));f.setUsername("testuser");f.setPassword("testpass");
  String java=Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"java.exe":"java").toString();
  var pb=new ProcessBuilder(java,"-jar",caminho.toString()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD);
  var gerador=KeyPairGenerator.getInstance("RSA");gerador.initialize(2048);var chaves=gerador.generateKeyPair();
  var pem=diretorio.resolve("public.pem");Files.writeString(pem,"-----BEGIN PUBLIC KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(chaves.getPublic().getEncoded())+"\n-----END PUBLIC KEY-----\n");
  int porta;try(var socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){porta=socket.getLocalPort();}
  pb.environment().put("CUSTOMER_JDBC_URL",customer.getJdbcUrl());pb.environment().put("CUSTOMER_DB_USER",customer.getUsername());pb.environment().put("CUSTOMER_DB_PASSWORD",customer.getPassword());
  pb.environment().put("CUSTOMER_RABBIT_URI","amqp://testuser:testpass@"+rabbit.getHost()+":"+rabbit.getMappedPort(5672));
  pb.environment().put("CUSTOMER_HTTP_LOCAL","true");pb.environment().put("CUSTOMER_HTTP_PORT",Integer.toString(porta));
  pb.environment().put("CUSTOMER_PUBLIC_KEY_FILE",pem.toString());pb.environment().put("CUSTOMER_TOKEN_ISSUER","identity");
  pb.environment().put("CUSTOMER_TOKEN_AUDIENCE","customer");pb.environment().put("CUSTOMER_TOKEN_KEY_ID","teste");
  Process processo=pb.start();
  try(var loader=new URLClassLoader(new java.net.URL[]{caminho.toUri().toURL()},getClass().getClassLoader());var conn=f.newConnection();var canal=conn.createChannel()) {
   esperar(()->migracaoCustomer(customerDb),processo,"migração V5 do Customer");
   var tipo=loader.loadClass("br.com.dgcar.customer.CustomerRepository");var repo=tipo.getConstructor(javax.sql.DataSource.class).newInstance(customerDb);
   UUID corr=UUID.randomUUID();long cliente=(long)tipo.getMethod("cadastrar",String.class,String.class,UUID.class).invoke(repo,"Cliente","cliente@example.test",corr);
   var identidades=new IdentidadeRepository(identityDb,new HashSenha());identidades.criar("cliente", "senha-segura".toCharArray(),Perfil.CLIENTE,cliente);
   assertTrue(identidades.autenticar("cliente","senha-segura".toCharArray()).isEmpty());
   // Sem rota o evento deve permanecer pendente, mesmo que o broker confirme.
   Thread.sleep(4000);assertEquals(1,pendentes(customerDb));assertTrue(processo.isAlive());
   ConsumidorStatusCliente.declarar(canal);
   esperar(()->pendentes(customerDb)==0,processo,"publicação do status inicial");
   var consumidor=new ConsumidorStatusCliente(f,identidades,5000);assertTrue(consumidor.consumirUm());
   assertTrue(identidades.autenticar("cliente","senha-segura".toCharArray()).isPresent());
   var agora=Instant.now();var claims=new JWTClaimsSet.Builder().issuer("identity").audience("customer").subject(UUID.randomUUID().toString()).jwtID(UUID.randomUUID().toString()).issueTime(Date.from(agora)).notBeforeTime(Date.from(agora)).expirationTime(Date.from(agora.plusSeconds(300))).claim("perfil","GESTOR").build();
   var token=new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType("at+jwt")).keyID("teste").build(),claims);token.sign(new RSASSASigner(chaves.getPrivate()));
   var http=HttpClient.newHttpClient();var request=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+porta+"/v1/clientes/"+cliente+"/inativacao")).header("Authorization","Bearer "+token.serialize()).POST(HttpRequest.BodyPublishers.noBody()).build();
   esperar(()->{try{return http.send(request,HttpResponse.BodyHandlers.ofString()).statusCode()==200;}catch(java.io.IOException ex){return false;}},processo,"inativação pela API do Customer");
   var repetida=http.send(request,HttpResponse.BodyHandlers.ofString());assertEquals(200,repetida.statusCode());assertFalse(new ObjectMapper().readTree(repetida.body()).get("alterado").asBoolean());
   tipo.getMethod("republicarStatus",long.class,UUID.class).invoke(repo,cliente,corr);
   esperar(()->pendentes(customerDb)==0,processo,"publicação da alteração e snapshot");
   var primeiro=canal.basicGet(ConsumidorStatusCliente.FILA,true);var segundo=canal.basicGet(ConsumidorStatusCliente.FILA,true);
   assertNotNull(primeiro);assertNotNull(segundo);
   // Simula perda da projeção: o snapshot deve reconstruí-la na versão atual.
   try(var c=identityDb.getConnection();var q=c.prepareStatement("DELETE FROM identity_clientes_projecao WHERE cliente_id=?")){q.setLong(1,cliente);assertEquals(1,q.executeUpdate());}
   // As mensagens são reentregues invertidas, com uma duplicata exata e uma versão antiga.
   canal.basicPublish(ConsumidorStatusCliente.EXCHANGE,ConsumidorStatusCliente.ROTA,null,segundo.getBody());
   canal.basicPublish(ConsumidorStatusCliente.EXCHANGE,ConsumidorStatusCliente.ROTA,null,primeiro.getBody());
   canal.basicPublish(ConsumidorStatusCliente.EXCHANGE,ConsumidorStatusCliente.ROTA,null,primeiro.getBody());
   for(int i=0;i<3;i++)assertTrue(consumidor.consumirUm());
   assertTrue(identidades.autenticar("cliente","senha-segura".toCharArray()).isEmpty());
   // Republicar versão 1 simulando entrega atrasada não deve reativar o cliente.
   var antigo=new ObjectMapper().createObjectNode();antigo.put("messageId",UUID.randomUUID().toString());antigo.put("type","ClienteStatusAlterado");antigo.put("version",1);antigo.put("occurredAt","2026-01-01T00:00:00Z");antigo.put("correlationId",corr.toString());var payload=antigo.putObject("payload");payload.put("clienteId",cliente);payload.put("status","ATIVO");payload.put("versao",1);
   canal.basicPublish(ConsumidorStatusCliente.EXCHANGE,ConsumidorStatusCliente.ROTA,null,new ObjectMapper().writeValueAsBytes(antigo));assertTrue(consumidor.consumirUm());
   try(var c=identityDb.getConnection();var q=c.prepareStatement("SELECT status,versao FROM identity_clientes_projecao WHERE cliente_id=?")){q.setLong(1,cliente);try(var r=q.executeQuery()){assertTrue(r.next());assertEquals("INATIVO",r.getString(1));assertEquals(2,r.getLong(2));}}
   assertTrue(processo.isAlive());
  } finally {processo.destroy();if(!processo.waitFor(10,TimeUnit.SECONDS)){processo.destroyForcibly();processo.waitFor();}}
 }
 private static PGSimpleDataSource db(PostgreSQLContainer<?> p){var d=new PGSimpleDataSource();d.setURL(p.getJdbcUrl());d.setUser(p.getUsername());d.setPassword(p.getPassword());return d;}
 private static boolean migracaoCustomer(PGSimpleDataSource d)throws Exception{try(var c=d.getConnection();var q=c.prepareStatement("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='customer_veiculos' AND column_name='ano')");var r=q.executeQuery()){r.next();return r.getBoolean(1);}}
 private static int pendentes(PGSimpleDataSource d)throws Exception{try(var c=d.getConnection();var q=c.createStatement();var r=q.executeQuery("SELECT count(*) FROM customer_outbox WHERE publicado_em IS NULL")){r.next();return r.getInt(1);}}
 @FunctionalInterface interface Condicao {boolean verificar()throws Exception;}
 private static void esperar(Condicao cond,Process processo,String etapa)throws Exception{long limite=System.nanoTime()+TimeUnit.SECONDS.toNanos(60);while(System.nanoTime()<limite){assertTrue(processo.isAlive(),"Customer encerrou durante "+etapa);if(cond.verificar())return;Thread.sleep(250);}fail("Tempo esgotado: "+etapa);}
}
