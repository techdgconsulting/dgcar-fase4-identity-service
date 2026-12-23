package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.*;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.*;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.time.Clock;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import static org.junit.jupiter.api.Assertions.*;

@Testcontainers
class ProvisionamentoAmbienteExistenteTest {
 @Container static final PostgreSQLContainer<?> postgres=new PostgreSQLContainer<>("postgres:16-alpine");
 @Test void gestorCriaContasEClienteDependeDeStatus()throws Exception{
  String schema="teste_"+UUID.randomUUID().toString().replace("-","");var admin=fonte(false,schema);
  try(var c=admin.getConnection();var q=c.createStatement()){q.execute("CREATE SCHEMA "+schema);}
  try{
   var db=fonte(true,schema);Flyway.configure().dataSource(db).schemas(schema).defaultSchema(schema).target("1").load().migrate();
   var repo=new IdentidadeRepository(db,new HashSenha());var pool=java.util.concurrent.Executors.newFixedThreadPool(2);UUID gestor;
   try{var inicio=new java.util.concurrent.CountDownLatch(1);java.util.concurrent.Callable<UUID> tarefa=()->{inicio.await();try{return repo.criarPrimeiroGestor("gestor-teste","senha-teste-gestor".toCharArray());}catch(IllegalStateException ex){return null;}};
    var a=pool.submit(tarefa);var b=pool.submit(tarefa);inicio.countDown();var primeiro=a.get();var segundo=b.get();assertTrue((primeiro==null)^(segundo==null));gestor=primeiro==null?segundo:primeiro;
   }finally{pool.shutdownNow();}
   assertThrows(IllegalStateException.class,()->repo.criarPrimeiroGestor("outro-gestor","senha-teste-gestor".toCharArray()));
   Flyway.configure().dataSource(db).schemas(schema).defaultSchema(schema).load().migrate();
   char[] antiga="senha-anterior-segura".toCharArray(),nova="senha-nova-segura".toCharArray();
   repo.criar("recadastro@teste",antiga,Perfil.CLIENTE,501L);repo.aplicarStatus(UUID.randomUUID(),501,IdentidadeRepository.StatusCliente.ATIVO,1);
   UUID eventoExclusao=UUID.randomUUID();repo.aplicarStatus(eventoExclusao,501,IdentidadeRepository.StatusCliente.EXCLUIDO,2);repo.aplicarStatus(eventoExclusao,501,IdentidadeRepository.StatusCliente.EXCLUIDO,2);
   repo.aplicarStatus(UUID.randomUUID(),501,IdentidadeRepository.StatusCliente.ATIVO,1);repo.aplicarStatus(UUID.randomUUID(),501,IdentidadeRepository.StatusCliente.ATIVO,3);
   assertTrue(repo.autenticar("recadastro@teste",antiga).isEmpty());assertThrows(IllegalArgumentException.class,()->repo.criar("conta-excluida@teste",nova,Perfil.CLIENTE,501L));
   repo.criar("recadastro@teste",nova,Perfil.CLIENTE,502L);repo.aplicarStatus(UUID.randomUUID(),502,IdentidadeRepository.StatusCliente.ATIVO,1);
   assertTrue(repo.autenticar("recadastro@teste",antiga).isEmpty());assertEquals(502L,repo.autenticar("recadastro@teste",nova).orElseThrow().clienteId());
   var disputa=java.util.concurrent.Executors.newFixedThreadPool(2);try{
    var inicio=new java.util.concurrent.CountDownLatch(1);
    var criar=disputa.submit(()->{inicio.await();try{repo.criar("corrida-exclusao@teste",nova,Perfil.CLIENTE,503L);return true;}catch(IllegalArgumentException ex){return false;}});
    var excluir=disputa.submit(()->{inicio.await();repo.aplicarStatus(UUID.randomUUID(),503,IdentidadeRepository.StatusCliente.EXCLUIDO,2);return true;});
    inicio.countDown();criar.get();assertTrue(excluir.get());assertTrue(repo.autenticar("corrida-exclusao@teste",nova).isEmpty());
    assertThrows(IllegalArgumentException.class,()->repo.criar("outro-excluido@teste",nova,Perfil.CLIENTE,503L));
    repo.criar("corrida-exclusao@teste",nova,Perfil.CLIENTE,504L);
   }finally{disputa.shutdownNow();}
   var gerador=KeyPairGenerator.getInstance("RSA");gerador.initialize(2048);var chaves=gerador.generateKeyPair();var emissor=new EmissorToken((RSAPrivateKey)chaves.getPrivate(),"iss","aud","kid",Clock.systemUTC());
   try(var api=ApiLocalIdentity.iniciar(repo,emissor,0,"127.0.0.1",(id,cpf,auth)->{if(id==99)throw new java.io.IOException();return (id==91&&cpf.equals("11144477735"))||(id==92&&cpf.equals("52998224725"))||(id==94&&cpf.equals("93541134780"));})){
    var http=HttpClient.newHttpClient();String base="http://127.0.0.1:"+api.porta();var json=new ObjectMapper();
    assertEquals(404,request(http,base+"/v1/sessoes?x=1","POST","application/json",null,"{}").statusCode());
    assertEquals(405,request(http,base+"/v1/sessoes","GET",null,null,null).statusCode());
    assertEquals(415,request(http,base+"/v1/sessoes","POST","text/plain",null,"{}").statusCode());
    assertEquals(413,request(http,base+"/v1/sessoes","POST","application/json",null,"x".repeat(8193)).statusCode());
    assertEquals(400,request(http,base+"/v1/sessoes","POST","application/json",null,"{").statusCode());
    var login=post(http,base+"/v1/sessoes",null,"{\"login\":\"gestor-teste\",\"senha\":\"senha-teste-gestor\"}");assertEquals(200,login.statusCode());String token="Bearer "+json.readTree(login.body()).path("accessToken").asText();
    assertEquals(405,request(http,base+"/v1/senha","GET",null,null,null).statusCode());
    assertEquals(415,request(http,base+"/v1/senha","POST","text/plain",null,"{}").statusCode());
    assertEquals(413,request(http,base+"/v1/senha","POST","application/json",null,"x".repeat(8193)).statusCode());
    assertEquals(400,request(http,base+"/v1/senha","POST","application/json",null,"{").statusCode());
    assertEquals(404,request(http,base+"/v1/contas?x=1","POST","application/json",null,"{}").statusCode());
    assertEquals(405,request(http,base+"/v1/contas","GET",null,null,null).statusCode());
    assertEquals(415,request(http,base+"/v1/contas","POST","text/plain",token,"{}").statusCode());
    String interno="{\"login\":\"mecanico-teste\",\"senha\":\"senha-teste-mecanico\",\"perfil\":\"MECANICO\"}";
    assertEquals(413,request(http,base+"/v1/contas","POST","application/json",token,"x".repeat(8193)).statusCode());
    assertEquals(400,request(http,base+"/v1/contas","POST","application/json",token,"{").statusCode());
    assertEquals(401,post(http,base+"/v1/contas",null,interno).statusCode());assertEquals(401,post(http,base+"/v1/contas","Bearer invalido",interno).statusCode());
    var criada=post(http,base+"/v1/contas",token,interno);assertEquals(201,criada.statusCode());assertFalse(criada.body().contains("senha"));assertEquals(409,post(http,base+"/v1/contas",token,interno).statusCode());
    UUID conta=UUID.fromString(json.readTree(criada.body()).path("id").asText());
    try(var c=db.getConnection();var q=c.prepareStatement("SELECT responsavel_id FROM identity_provisionamentos WHERE conta_id=?")){q.setObject(1,conta);try(var r=q.executeQuery()){assertTrue(r.next());assertEquals(gestor,r.getObject(1,UUID.class));}}
    String auditoria=base+"/v1/contas/"+conta+"/provisionamento";assertEquals(401,get(http,auditoria,null).statusCode());
    var registro=get(http,auditoria,token);assertEquals(200,registro.statusCode());assertEquals(gestor.toString(),json.readTree(registro.body()).path("responsavelId").asText());
    assertEquals(404,get(http,base+"/v1/contas/"+gestor+"/provisionamento",token).statusCode());
    try(var c=db.getConnection();var q=c.createStatement()){q.execute("ALTER TABLE identity_provisionamentos ADD CONSTRAINT teste_recusa CHECK (false) NOT VALID");}
    assertEquals(503,post(http,base+"/v1/contas",token,"{\"login\":\"rollback-teste\",\"senha\":\"senha-teste-mecanico\",\"perfil\":\"MECANICO\"}").statusCode());
    try(var c=db.getConnection();var q=c.createStatement()){try(var r=q.executeQuery("SELECT count(*) FROM identity_contas WHERE login='rollback-teste'")){assertTrue(r.next());assertEquals(0,r.getInt(1));}q.execute("ALTER TABLE identity_provisionamentos DROP CONSTRAINT teste_recusa");}
    var loginMecanico=post(http,base+"/v1/sessoes",null,"{\"login\":\"mecanico-teste\",\"senha\":\"senha-teste-mecanico\"}");assertEquals(200,loginMecanico.statusCode());String tokenMecanico="Bearer "+json.readTree(loginMecanico.body()).path("accessToken").asText();
    assertEquals(401,post(http,base+"/v1/contas",tokenMecanico,interno).statusCode());
    String gestorInexistente="Bearer "+emissor.emitir(new IdentidadeRepository.Identidade(UUID.randomUUID(),Perfil.GESTOR,null));assertEquals(403,post(http,base+"/v1/contas",gestorInexistente,interno).statusCode());
    String cliente="{\"login\":\"11144477735\",\"senha\":\"senha-teste-cliente\",\"perfil\":\"CLIENTE\",\"clienteId\":91}";
    assertEquals(409,post(http,base+"/v1/contas",token,cliente.replace("91","93")).statusCode());
    assertEquals(503,post(http,base+"/v1/contas",token,cliente.replace("91","99")).statusCode());
    assertEquals(400,post(http,base+"/v1/contas",token,cliente.replace("11144477735","111.444.777-35")).statusCode());
    assertEquals(201,post(http,base+"/v1/contas",token,cliente).statusCode());String loginCliente="{\"login\":\"11144477735\",\"senha\":\"senha-teste-cliente\"}";
    assertEquals(401,post(http,base+"/v1/sessoes",null,loginCliente).statusCode());repo.aplicarStatus(UUID.randomUUID(),91,IdentidadeRepository.StatusCliente.ATIVO,1);assertEquals(200,post(http,base+"/v1/sessoes",null,loginCliente).statusCode());
    String clienteCpf="{\"login\":\"52998224725\",\"senha\":\"senha-teste-cliente\",\"perfil\":\"CLIENTE\",\"clienteId\":92}";
    assertEquals(201,post(http,base+"/v1/contas",token,clienteCpf).statusCode());
    String sessaoCpf="{\"cpf\":\"529.982.247-25\",\"senha\":\"senha-teste-cliente\"}";
    assertEquals(401,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf).statusCode());repo.aplicarStatus(UUID.randomUUID(),92,IdentidadeRepository.StatusCliente.ATIVO,1);
    assertEquals(200,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf).statusCode());
    assertEquals(200,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf.replace("529.982.247-25","52998224725")).statusCode());
    assertEquals(400,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf.replace("529.982.247-25","529.982.247-26")).statusCode());
    assertEquals(400,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf.replace("529.982.247-25","111.111.111-11")).statusCode());
    assertEquals(401,post(http,base+"/v1/sessoes/cliente",null,sessaoCpf.replace("senha-teste-cliente","errada")).statusCode());
    assertEquals(201,post(http,base+"/v1/contas",token,"{\"login\":\"12345678909\",\"senha\":\"senha-teste-mecanico\",\"perfil\":\"MECANICO\"}").statusCode());
    assertEquals(401,post(http,base+"/v1/sessoes/cliente",null,"{\"cpf\":\"123.456.789-09\",\"senha\":\"senha-teste-mecanico\"}").statusCode());
    String clienteImportado="{\"login\":\"93541134780\",\"senhaHash\":\"$2b$04$a558qfTlTqeV4LZfdHoLHewStZymMGZFQ0ubYyeHeyneLSOE603aC\",\"perfil\":\"CLIENTE\",\"clienteId\":94}";
    assertEquals(409,post(http,base+"/v1/contas/importacoes",token,clienteImportado.replace("94}","93}")).statusCode());
    assertEquals(503,post(http,base+"/v1/contas/importacoes",token,clienteImportado.replace("94}","99}")).statusCode());
    assertEquals(201,post(http,base+"/v1/contas/importacoes",token,clienteImportado).statusCode());
    String legado="{\"login\":\"legado-teste\",\"senhaHash\":\"$2b$04$a558qfTlTqeV4LZfdHoLHewStZymMGZFQ0ubYyeHeyneLSOE603aC\",\"perfil\":\"ATENDENTE\"}";
    assertEquals(401,post(http,base+"/v1/contas/importacoes",tokenMecanico,legado).statusCode());var importada=post(http,base+"/v1/contas/importacoes",token,legado);assertEquals(201,importada.statusCode());assertFalse(importada.body().contains("$2b$"));
    UUID idLegado=UUID.fromString(json.readTree(importada.body()).path("id").asText());assertEquals("LEGADO_BCRYPT",json.readTree(get(http,base+"/v1/contas/"+idLegado+"/provisionamento",token).body()).path("origem").asText());
    assertEquals(401,post(http,base+"/v1/sessoes",null,"{\"login\":\"legado-teste\",\"senha\":\"incorreta\"}").statusCode());
    try(var c=db.getConnection();var q=c.prepareStatement("SELECT senha_hash FROM identity_contas WHERE id=?")){q.setObject(1,idLegado);try(var r=q.executeQuery()){assertTrue(r.next());assertTrue(r.getString(1).startsWith("$2b$"));}}
    assertEquals(200,post(http,base+"/v1/sessoes",null,"{\"login\":\"legado-teste\",\"senha\":\"senha-legada-123\"}").statusCode());
    try(var c=db.getConnection();var q=c.prepareStatement("SELECT senha_hash FROM identity_contas WHERE id=?")){q.setObject(1,idLegado);try(var r=q.executeQuery()){assertTrue(r.next());assertTrue(r.getString(1).startsWith("argon2id-"));}}
    String curta="{\"login\":\"curta-teste\",\"senhaHash\":\"$2b$04$q71otdlDc2NLziBc9JtO7.Pwi.AUUNTlxJAQAIbKPqW0tyQgynBri\",\"perfil\":\"ATENDENTE\"}";
    assertEquals(201,post(http,base+"/v1/contas/importacoes",token,curta).statusCode());assertEquals(200,post(http,base+"/v1/sessoes",null,"{\"login\":\"curta-teste\",\"senha\":\"curta9\"}").statusCode());
    try(var c=db.getConnection();var q=c.createStatement();var r=q.executeQuery("SELECT senha_hash FROM identity_contas WHERE login='curta-teste'")){assertTrue(r.next());assertTrue(r.getString(1).startsWith("$2b$"));}
    String troca="{\"login\":\"curta-teste\",\"senhaAtual\":\"curta9\",\"novaSenha\":\"senha-nova-segura\"}";
    assertEquals(400,post(http,base+"/v1/senha",null,troca.replace("senha-nova-segura","curta")).statusCode());
    assertEquals(401,post(http,base+"/v1/senha",null,troca.replace("curta9","errada")).statusCode());
    try(var c=db.getConnection();var q=c.createStatement()){q.execute("ALTER TABLE identity_trocas_senha ADD CONSTRAINT teste_recusa_troca CHECK (false) NOT VALID");}
    assertEquals(503,post(http,base+"/v1/senha",null,troca).statusCode());
    assertEquals(200,post(http,base+"/v1/sessoes",null,"{\"login\":\"curta-teste\",\"senha\":\"curta9\"}").statusCode());
    try(var c=db.getConnection();var q=c.createStatement()){q.execute("ALTER TABLE identity_trocas_senha DROP CONSTRAINT teste_recusa_troca");}
    assertEquals(200,post(http,base+"/v1/senha",null,troca).statusCode());
    assertEquals(401,post(http,base+"/v1/sessoes",null,"{\"login\":\"curta-teste\",\"senha\":\"curta9\"}").statusCode());
    assertEquals(200,post(http,base+"/v1/sessoes",null,"{\"login\":\"curta-teste\",\"senha\":\"senha-nova-segura\"}").statusCode());
    try(var c=db.getConnection();var q=c.createStatement();var r=q.executeQuery("SELECT count(*) FROM identity_trocas_senha t JOIN identity_contas a ON a.id=t.conta_id WHERE a.login='curta-teste'")){assertTrue(r.next());assertEquals(1,r.getInt(1));}
    repo.aplicarStatus(UUID.randomUUID(),91,IdentidadeRepository.StatusCliente.INATIVO,2);
    assertEquals(401,post(http,base+"/v1/senha",null,"{\"login\":\"11144477735\",\"senhaAtual\":\"senha-teste-cliente\",\"novaSenha\":\"senha-nova-cliente\"}").statusCode());
    assertFalse(new HashSenha().podeAtualizarLegado("a".repeat(73).toCharArray(),"$2b$04$a558qfTlTqeV4LZfdHoLHewStZymMGZFQ0ubYyeHeyneLSOE603aC"));
    assertEquals(400,post(http,base+"/v1/contas/importacoes",token,legado.replace("$2b$04$","$2b$31$")).statusCode());
    assertEquals(400,post(http,base+"/v1/contas",token,"{\"login\":\"x\",\"senha\":\"curta\",\"perfil\":\"GESTOR\"}").statusCode());
    try(var c=db.getConnection();var q=c.prepareStatement("UPDATE identity_contas SET ativo=false WHERE id=?")){q.setObject(1,gestor);q.executeUpdate();}
    assertEquals(403,post(http,base+"/v1/contas",token,interno).statusCode());
   }
  }finally{try(var c=admin.getConnection();var q=c.createStatement()){q.execute("DROP SCHEMA "+schema+" CASCADE");}}
 }
 private static PGSimpleDataSource fonte(boolean isolada,String schema){var d=new PGSimpleDataSource();d.setURL(postgres.getJdbcUrl());d.setCurrentSchema(isolada?schema:"public");d.setUser(postgres.getUsername());d.setPassword(postgres.getPassword());return d;}
 private static HttpResponse<String> request(HttpClient h,String url,String method,String tipo,String token,String corpo)throws Exception{var q=HttpRequest.newBuilder(URI.create(url));if(tipo!=null)q.header("Content-Type",tipo);if(token!=null)q.header("Authorization",token);var body=corpo==null?HttpRequest.BodyPublishers.noBody():HttpRequest.BodyPublishers.ofString(corpo);return h.send(q.method(method,body).build(),HttpResponse.BodyHandlers.ofString());}
 private static HttpResponse<String> post(HttpClient h,String url,String token,String corpo)throws Exception{var q=HttpRequest.newBuilder(URI.create(url)).header("Content-Type","application/json");if(token!=null)q.header("Authorization",token);return h.send(q.POST(HttpRequest.BodyPublishers.ofString(corpo)).build(),HttpResponse.BodyHandlers.ofString());}
 private static HttpResponse<String> get(HttpClient h,String url,String token)throws Exception{var q=HttpRequest.newBuilder(URI.create(url));if(token!=null)q.header("Authorization",token);return h.send(q.GET().build(),HttpResponse.BodyHandlers.ofString());}
}
