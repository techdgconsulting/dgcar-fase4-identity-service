package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.*;
import br.com.dgcar.identity.adapter.ConsumidorStatusCliente;
import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.security.HashSenha;
import com.rabbitmq.client.ConnectionFactory;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class StatusClienteRabbitTest {
    @Container static final PostgreSQLContainer<?> postgres=new PostgreSQLContainer<>("postgres:16-alpine");
    @Container static final GenericContainer<?> rabbit=new GenericContainer<>("rabbitmq:3.13-alpine").withEnv("RABBITMQ_DEFAULT_USER","testuser").withEnv("RABBITMQ_DEFAULT_PASS","testpass").withExposedPorts(5672).waitingFor(Wait.forLogMessage(".*Server startup complete.*\\n",1));
    @Test void statusEhIdempotenteEAtualizacaoAntigaNaoRetrocede()throws Exception{
        var d=new PGSimpleDataSource();d.setURL(postgres.getJdbcUrl());d.setUser(postgres.getUsername());d.setPassword(postgres.getPassword());Flyway.configure().dataSource(d).load().migrate();
        var f=new ConnectionFactory();f.setHost(rabbit.getHost());f.setPort(rabbit.getMappedPort(5672));f.setUsername("testuser");f.setPassword("testpass");
        var consumidor=new ConsumidorStatusCliente(f,new IdentidadeRepository(d,new HashSenha()),5000);
        try(var conn=f.newConnection();var canal=conn.createChannel()){
            ConsumidorStatusCliente.declarar(canal);canal.confirmSelect();
            String atual=evento(UUID.randomUUID(),"INATIVO",2);enviar(canal,atual);enviar(canal,atual);enviar(canal,evento(UUID.randomUUID(),"ATIVO",1));
            assertTrue(consumidor.consumirUm());assertTrue(consumidor.consumirUm());assertTrue(consumidor.consumirUm());
            enviar(canal,evento(UUID.randomUUID(),"ATIVO",2));assertTrue(consumidor.consumirUm());assertNotNull(canal.basicGet(ConsumidorStatusCliente.FALHAS,true));
            try(var c=d.getConnection();var q=c.createStatement();var r=q.executeQuery("SELECT status,versao,(SELECT count(*) FROM identity_status_inbox) FROM identity_clientes_projecao WHERE cliente_id=41")){
                assertTrue(r.next());assertEquals("INATIVO",r.getString(1));assertEquals(2,r.getLong(2));assertEquals(2,r.getInt(3));
            }
        }
    }
    @Test void prontidaoConsultaBancoERabbitReais() throws Exception {
        var db=new PGSimpleDataSource();db.setURL(postgres.getJdbcUrl());db.setUser(postgres.getUsername());db.setPassword(postgres.getPassword());db.setConnectTimeout(2);
        var broker=new ConnectionFactory();broker.setHost(rabbit.getHost());broker.setPort(rabbit.getMappedPort(5672));broker.setUsername("testuser");broker.setPassword("testpass");broker.setConnectionTimeout(2000);
        try(var connection=broker.newConnection();var channel=connection.createChannel()){ConsumidorStatusCliente.declarar(channel);}
        try(var health=HealthServer.start(0,()->true,db,broker)){assertEquals(200,healthStatus(health,"/ready"));}
        var indisponivel=new PGSimpleDataSource();indisponivel.setURL("jdbc:postgresql://127.0.0.1:1/test");indisponivel.setConnectTimeout(1);
        try(var health=HealthServer.start(0,()->true,indisponivel,broker)){assertEquals(200,healthStatus(health,"/live"));assertEquals(503,healthStatus(health,"/ready"));}
        var brokerIndisponivel=new ConnectionFactory();brokerIndisponivel.setHost("127.0.0.1");brokerIndisponivel.setPort(1);brokerIndisponivel.setConnectionTimeout(1000);
        try(var health=HealthServer.start(0,()->true,db,brokerIndisponivel)){assertEquals(200,healthStatus(health,"/live"));assertEquals(503,healthStatus(health,"/ready"));}
    }
    private static int healthStatus(HealthServer server,String path)throws Exception{
        var request=java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:"+server.port()+path)).GET().build();
        return java.net.http.HttpClient.newHttpClient().send(request,java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode();
    }
    private static String evento(UUID id,String status,int versao){return """
      {"messageId":"%s","type":"ClienteStatusAlterado","version":1,"occurredAt":"2026-01-01T00:00:00Z","correlationId":"teste","payload":{"clienteId":41,"status":"%s","versao":%d}}
      """.formatted(id,status,versao);}
    private static void enviar(com.rabbitmq.client.Channel c,String corpo)throws Exception{c.basicPublish(ConsumidorStatusCliente.EXCHANGE,ConsumidorStatusCliente.ROTA,null,corpo.getBytes(StandardCharsets.UTF_8));c.waitForConfirmsOrDie(5000);}
}
