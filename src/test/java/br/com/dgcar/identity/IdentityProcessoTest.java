package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.*;
import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.HashSenha;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@EnabledIfSystemProperty(named="dgcar.identity.jar",matches=".+")
class IdentityProcessoTest {
    @Container static final PostgreSQLContainer<?> postgres=new PostgreSQLContainer<>("postgres:16-alpine");
    @Test void iniciaJarEAssinaLoginEmProcessoSeparado(@TempDir Path temporario)throws Exception{
        var generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048);var keys=generator.generateKeyPair();
        Path chave=temporario.resolve("chave.pem");Files.writeString(chave,"-----BEGIN PRIVATE KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(keys.getPrivate().getEncoded())+"\n-----END PRIVATE KEY-----\n");
        int porta;try(var socket=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){porta=socket.getLocalPort();}
        Path jar=Path.of(System.getProperty("dgcar.identity.jar")).toAbsolutePath();assertTrue(Files.isRegularFile(jar));
        String java=Path.of(System.getProperty("java.home"),"bin",System.getProperty("os.name").startsWith("Windows")?"java.exe":"java").toString();
        var pb=new ProcessBuilder(java,"-jar",jar.toString()).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.environment().put("IDENTITY_JDBC_URL",postgres.getJdbcUrl());pb.environment().put("IDENTITY_DB_USER",postgres.getUsername());pb.environment().put("IDENTITY_DB_PASSWORD",postgres.getPassword());
        pb.environment().put("IDENTITY_HTTP_LOCAL","true");pb.environment().put("IDENTITY_HTTP_PORT",Integer.toString(porta));pb.environment().put("IDENTITY_PRIVATE_KEY_FILE",chave.toString());
        pb.environment().put("IDENTITY_ISSUER","teste");pb.environment().put("IDENTITY_AUDIENCE","teste-local");pb.environment().put("IDENTITY_KEY_ID","local");
        var processo=pb.start();
        try{
            var http=HttpClient.newHttpClient();var endpoint=URI.create("http://127.0.0.1:"+porta+"/v1/sessoes");
            aguardar(90,()->pronto(http,endpoint,processo),"Identity não iniciou");
            var d=new PGSimpleDataSource();d.setURL(postgres.getJdbcUrl());d.setUser(postgres.getUsername());d.setPassword(postgres.getPassword());
            new IdentidadeRepository(d,new HashSenha()).criar("teste", "senha-local-forte".toCharArray(),Perfil.GESTOR,null);
            var req=HttpRequest.newBuilder(endpoint).header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofString("{\"login\":\"teste\",\"senha\":\"senha-local-forte\"}")).build();
            var resposta=http.send(req,HttpResponse.BodyHandlers.ofString());assertEquals(200,resposta.statusCode());var token=new ObjectMapper().readTree(resposta.body()).path("accessToken").asText();
            assertTrue(SignedJWT.parse(token).verify(new RSASSAVerifier((RSAPublicKey)keys.getPublic())));assertTrue(processo.isAlive());
        }finally{processo.destroy();if(!processo.waitFor(10,TimeUnit.SECONDS)){processo.destroyForcibly();processo.waitFor();}}
    }
    private static boolean pronto(HttpClient http,URI uri,Process processo)throws Exception{
        if(!processo.isAlive())fail("Processo Identity encerrou");
        try{return http.send(HttpRequest.newBuilder(uri).GET().build(),HttpResponse.BodyHandlers.discarding()).statusCode()==405;}
        catch(java.net.ConnectException e){return false;}
    }
    @FunctionalInterface interface Condicao{boolean verificar()throws Exception;}
    private static void aguardar(int segundos,Condicao c,String msg)throws Exception{long limite=System.nanoTime()+TimeUnit.SECONDS.toNanos(segundos);while(System.nanoTime()<limite){if(c.verificar())return;Thread.sleep(100);}fail(msg);}
}
