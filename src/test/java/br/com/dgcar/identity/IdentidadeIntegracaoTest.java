package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.*;
import br.com.dgcar.identity.adapter.ApiLocalIdentity;
import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.adapter.IdentidadeRepository.StatusCliente;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.EmissorToken;
import br.com.dgcar.identity.security.HashSenha;
import br.com.dgcar.identity.security.ValidadorToken;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class IdentidadeIntegracaoTest {
    @Container static final PostgreSQLContainer<?> postgres=new PostgreSQLContainer<>("postgres:16-alpine");
    @Container static final GenericContainer<?> rabbit=new GenericContainer<>("rabbitmq:3.13-alpine")
            .withEnv("RABBITMQ_DEFAULT_USER","identity-test")
            .withEnv("RABBITMQ_DEFAULT_PASS","identity-test")
            .withExposedPorts(5672)
            .waitingFor(Wait.forLogMessage(".*Server startup complete.*\\n",1));
    private static PGSimpleDataSource banco(){var d=new PGSimpleDataSource();d.setURL(postgres.getJdbcUrl());d.setUser(postgres.getUsername());d.setPassword(postgres.getPassword());Flyway.configure().dataSource(d).load().migrate();return d;}
    @Test void processoIniciaComBancoERecusaConfiguracaoAusente(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)throws Exception{
        banco(); var cmd=new java.util.ArrayList<String>();
        cmd.add(java.nio.file.Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"java.exe":"java").toString());
        java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments().stream().filter(a->a.startsWith("-javaagent:")&&a.contains("jacoco")).findFirst()
            .ifPresent(a->cmd.add(a.substring(0,a.indexOf('='))+"=destfile="+java.nio.file.Path.of("target","jacoco-processo.exec").toAbsolutePath()+",append=true"));
        cmd.add("-cp");cmd.add(System.getProperty("surefire.test.class.path",System.getProperty("java.class.path")));cmd.add(IdentityApplication.class.getName());
        var saida=dir.resolve("identity.log");var pb=new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(saida.toFile());
        pb.environment().keySet().removeIf(k->k.startsWith("IDENTITY_"));
        pb.environment().put("IDENTITY_JDBC_URL",postgres.getJdbcUrl());pb.environment().put("IDENTITY_DB_USER",postgres.getUsername());pb.environment().put("IDENTITY_DB_PASSWORD",postgres.getPassword());
        var p=pb.start();try{assertTrue(p.waitFor(60,java.util.concurrent.TimeUnit.SECONDS));assertEquals(0,p.exitValue());assertTrue(java.nio.file.Files.readString(saida).contains("Identity: entradas desativadas"));}finally{if(p.isAlive())p.destroyForcibly();}
        pb.environment().remove("IDENTITY_JDBC_URL");p=pb.start();try{assertTrue(p.waitFor(30,java.util.concurrent.TimeUnit.SECONDS));assertEquals(1,p.exitValue());assertTrue(java.nio.file.Files.readString(saida).contains("Falha ao iniciar Identity"));}finally{if(p.isAlive())p.destroyForcibly();}
        var gen=KeyPairGenerator.getInstance("RSA");gen.initialize(2048);var par=gen.generateKeyPair();var pem=dir.resolve("private.pem");
        java.nio.file.Files.writeString(pem,"-----BEGIN PRIVATE KEY-----\n"+java.util.Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(par.getPrivate().getEncoded())+"\n-----END PRIVATE KEY-----\n");
        int porta;try(var socket=new java.net.ServerSocket(0,1,java.net.InetAddress.getByName("127.0.0.1"))){porta=socket.getLocalPort();}
        cmd.set(cmd.size()-1,IdentityProcessoCobertura.class.getName());pb=new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(saida.toFile());
        pb.environment().keySet().removeIf(k->k.startsWith("IDENTITY_"));pb.environment().put("IDENTITY_JDBC_URL",postgres.getJdbcUrl());pb.environment().put("IDENTITY_DB_USER",postgres.getUsername());pb.environment().put("IDENTITY_DB_PASSWORD",postgres.getPassword());
        pb.environment().put("IDENTITY_HTTP_LOCAL","true");pb.environment().put("IDENTITY_HTTP_PORT",Integer.toString(porta));pb.environment().put("IDENTITY_PRIVATE_KEY_FILE",pem.toString());
        pb.environment().put("IDENTITY_ISSUER","identity");pb.environment().put("IDENTITY_AUDIENCE","oficina");pb.environment().put("IDENTITY_KEY_ID","chave-1");
        int portaHealth;try(var socket=new java.net.ServerSocket(0,1,java.net.InetAddress.getByName("127.0.0.1"))){portaHealth=socket.getLocalPort();}
        pb.environment().put("IDENTITY_RABBIT_URI","amqp://identity-test:identity-test@"+rabbit.getHost()+":"+rabbit.getMappedPort(5672));
        pb.environment().put("IDENTITY_HEALTH_ENABLED","true");pb.environment().put("IDENTITY_HEALTH_PORT",Integer.toString(portaHealth));
        pb.environment().put("IDENTITY_TEST_READY_URL","http://127.0.0.1:"+portaHealth+"/ready");
        p=pb.start();try{assertTrue(p.waitFor(60,java.util.concurrent.TimeUnit.SECONDS));assertEquals(0,p.exitValue(),java.nio.file.Files.readString(saida));}
        finally{if(p.isAlive()){p.destroyForcibly();assertTrue(p.waitFor(10,java.util.concurrent.TimeUnit.SECONDS),"Processo de teste Identity não encerrou");}}
    }
    @Test void clienteExigeStatusAtivoEVersoesNaoRetrocedem()throws Exception{
        var db=banco();var repo=new IdentidadeRepository(db,new HashSenha());char[] senha="senha-cliente-segura".toCharArray();
        repo.criar("cliente@teste",senha,Perfil.CLIENTE,41L);
        assertTrue(repo.autenticar("cliente@teste",senha).isEmpty());
        UUID msg=UUID.randomUUID();repo.aplicarStatus(msg,41,StatusCliente.ATIVO,2);repo.aplicarStatus(msg,41,StatusCliente.ATIVO,2);
        assertTrue(repo.autenticar("CLIENTE@TESTE",senha).isPresent());
        repo.aplicarStatus(UUID.randomUUID(),41,StatusCliente.INATIVO,1);assertTrue(repo.autenticar("cliente@teste",senha).isPresent());
        assertThrows(IllegalArgumentException.class,()->repo.aplicarStatus(UUID.randomUUID(),41,StatusCliente.INATIVO,2));
        assertThrows(IllegalArgumentException.class,()->repo.aplicarStatus(msg,41,StatusCliente.INATIVO,3));
        repo.aplicarStatus(UUID.randomUUID(),41,StatusCliente.INATIVO,3);assertTrue(repo.autenticar("cliente@teste",senha).isEmpty());
    }
    @Test void exclusaoLiberaLoginSemReutilizarContaAnterior()throws Exception{
        var repo=new IdentidadeRepository(banco(),new HashSenha());char[] antiga="senha-antiga-segura".toCharArray(),nova="senha-nova-segura".toCharArray();
        repo.criar("excluido@teste",antiga,Perfil.CLIENTE,9701L);repo.aplicarStatus(UUID.randomUUID(),9701,StatusCliente.ATIVO,1);
        UUID exclusao=UUID.randomUUID();repo.aplicarStatus(exclusao,9701,StatusCliente.EXCLUIDO,2);repo.aplicarStatus(exclusao,9701,StatusCliente.EXCLUIDO,2);
        repo.aplicarStatus(UUID.randomUUID(),9701,StatusCliente.ATIVO,1);repo.aplicarStatus(UUID.randomUUID(),9701,StatusCliente.ATIVO,3);
        assertTrue(repo.autenticar("excluido@teste",antiga).isEmpty());assertThrows(IllegalArgumentException.class,()->repo.criar("outro@teste",nova,Perfil.CLIENTE,9701L));
        repo.criar("excluido@teste",nova,Perfil.CLIENTE,9702L);repo.aplicarStatus(UUID.randomUUID(),9702,StatusCliente.ATIVO,1);
        assertTrue(repo.autenticar("excluido@teste",antiga).isEmpty());assertEquals(9702L,repo.autenticar("excluido@teste",nova).orElseThrow().clienteId());
    }
    @Test void loginLocalEmiteTokenAssinadoEBloqueiaTentativas()throws Exception{
        var db=banco();var repo=new IdentidadeRepository(db,new HashSenha());char[] senha="senha-atendente-forte".toCharArray();
        UUID id=repo.criar("atendente@teste",senha,Perfil.ATENDENTE,null);
        var gerador=KeyPairGenerator.getInstance("RSA");gerador.initialize(2048);var par=gerador.generateKeyPair();
        var emissor=new EmissorToken((RSAPrivateKey)par.getPrivate(),"dgcar-identity","dgcar-local","teste-key",Clock.systemUTC());
        assertThrows(IllegalArgumentException.class,()->ApiLocalIdentity.iniciar(repo,emissor,0,"localhost"));
        try(var api=ApiLocalIdentity.iniciar(repo,emissor,0,"0.0.0.0")){
            var http=HttpClient.newHttpClient();
            var desconhecido=login(http,api,"nao-existe","senha-errada");
            var errado=login(http,api,"atendente@teste","senha-errada");
            assertEquals(401,desconhecido.statusCode());assertEquals(desconhecido.body(),errado.body());
            var certo=login(http,api,"atendente@teste","senha-atendente-forte");assertEquals(200,certo.statusCode());assertEquals("no-store",certo.headers().firstValue("Cache-Control").orElseThrow());
            var body=new ObjectMapper().readTree(certo.body());var jwt=SignedJWT.parse(body.path("accessToken").asText());
            assertEquals(JWSAlgorithm.RS256,jwt.getHeader().getAlgorithm());assertEquals("at+jwt",jwt.getHeader().getType().toString());assertEquals("teste-key",jwt.getHeader().getKeyID());
            assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey)par.getPublic())));
            assertEquals(id.toString(),jwt.getJWTClaimsSet().getSubject());assertEquals("dgcar-identity",jwt.getJWTClaimsSet().getIssuer());assertEquals(java.util.List.of("dgcar-local"),jwt.getJWTClaimsSet().getAudience());assertEquals("ATENDENTE",jwt.getJWTClaimsSet().getStringClaim("perfil"));
            assertEquals(300,(jwt.getJWTClaimsSet().getExpirationTime().getTime()-jwt.getJWTClaimsSet().getIssueTime().getTime())/1000);
            var validador=new ValidadorToken((RSAPublicKey)par.getPublic(),"dgcar-identity","dgcar-local","teste-key",Clock.systemUTC());
            assertEquals(id,validador.validar(body.path("accessToken").asText()).orElseThrow().id());
            var outroPar=gerador.generateKeyPair();
            assertTrue(new ValidadorToken((RSAPublicKey)outroPar.getPublic(),"dgcar-identity","dgcar-local","teste-key",Clock.systemUTC()).validar(body.path("accessToken").asText()).isEmpty());
            assertTrue(new ValidadorToken((RSAPublicKey)par.getPublic(),"outro","dgcar-local","teste-key",Clock.systemUTC()).validar(body.path("accessToken").asText()).isEmpty());
            assertTrue(new ValidadorToken((RSAPublicKey)par.getPublic(),"dgcar-identity","outro","teste-key",Clock.systemUTC()).validar(body.path("accessToken").asText()).isEmpty());
            assertTrue(new ValidadorToken((RSAPublicKey)par.getPublic(),"dgcar-identity","dgcar-local","teste-key",Clock.offset(Clock.systemUTC(),java.time.Duration.ofMinutes(6))).validar(body.path("accessToken").asText()).isEmpty());
            for(int i=0;i<5;i++)assertEquals(401,login(http,api,"atendente@teste","senha-errada").statusCode());
            assertEquals(401,login(http,api,"atendente@teste","senha-atendente-forte").statusCode());
        }
        try(var c=db.getConnection();var q=c.prepareStatement("SELECT senha_hash FROM identity_contas WHERE id=?")){q.setObject(1,id);try(var r=q.executeQuery()){assertTrue(r.next());assertTrue(r.getString(1).startsWith("argon2id-v19-m19456-t2-p1$"));assertFalse(r.getString(1).contains("senha-atendente-forte"));}}
    }
    private static HttpResponse<String> login(HttpClient c,ApiLocalIdentity api,String login,String senha)throws Exception{
        var body=new ObjectMapper().createObjectNode().put("login",login).put("senha",senha).toString();
        var req=HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+api.porta()+"/v1/sessoes")).header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return c.send(req,HttpResponse.BodyHandlers.ofString());
    }
}

class IdentityProcessoCobertura {
    public static void main(String[] args)throws Exception{
        IdentityApplication.main(args);
        String ready=System.getenv("IDENTITY_TEST_READY_URL");
        if(ready!=null){var client=HttpClient.newHttpClient();long limite=System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(30);
            while(System.nanoTime()<limite){try{if(client.send(HttpRequest.newBuilder(URI.create(ready)).GET().build(),HttpResponse.BodyHandlers.discarding()).statusCode()==200){System.exit(0);}}catch(java.io.IOException ignored){}Thread.sleep(100);}
            System.exit(2);
        }
        System.exit(0);
    }
}
