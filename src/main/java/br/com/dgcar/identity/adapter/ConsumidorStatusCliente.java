package br.com.dgcar.identity.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.ConnectionFactory;
import java.io.IOException;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ConsumidorStatusCliente {
    public static final String EXCHANGE="dgcar.eventos.v1",ROTA="customer.status.v1",FILA="identity.customer.status.v1",FALHAS="identity.customer.status.falhas.v1";
    private static final ObjectMapper JSON=new ObjectMapper();
    private final ConnectionFactory rabbit;private final IdentidadeRepository repo;private final long timeout;
    public ConsumidorStatusCliente(ConnectionFactory rabbit,IdentidadeRepository repo,long timeout){
        this.rabbit=Objects.requireNonNull(rabbit);this.repo=Objects.requireNonNull(repo);if(timeout<=0)throw new IllegalArgumentException("Timeout inválido");this.timeout=timeout;
    }
    public static void declarar(Channel c)throws IOException{
        c.exchangeDeclare(EXCHANGE,"topic",true);c.queueDeclare(FILA,true,false,false,null);c.queueDeclare(FALHAS,true,false,false,null);c.queueBind(FILA,EXCHANGE,ROTA);
    }
    public boolean consumirUm()throws IOException,TimeoutException,InterruptedException,SQLException{
        try(var conn=rabbit.newConnection();var c=conn.createChannel()){
            var entrega=c.basicGet(FILA,false);if(entrega==null)return false;
            try{processar(entrega.getBody());c.basicAck(entrega.getEnvelope().getDeliveryTag(),false);}
            catch(IllegalArgumentException ex){
                c.confirmSelect();var devolvida=new AtomicBoolean();c.addReturnListener((code,text,exchange,key,props,body)->devolvida.set(true));
                c.basicPublish("",FALHAS,true,new AMQP.BasicProperties.Builder().deliveryMode(2).contentType("application/json").build(),entrega.getBody());
                c.waitForConfirmsOrDie(timeout);if(devolvida.get())throw new IOException("Fila de falhas indisponível");c.basicAck(entrega.getEnvelope().getDeliveryTag(),false);
            }return true;
        }
    }
    private void processar(byte[] body)throws SQLException{
        if(body.length>65536)throw new IllegalArgumentException("Evento excede limite");
        try{
            JsonNode n=JSON.readTree(body);if(!"ClienteStatusAlterado".equals(texto(n,"type"))||numero(n,"version")!=1)throw new IllegalArgumentException("Evento inválido");
            UUID mensagem=UUID.fromString(texto(n,"messageId"));Instant.parse(texto(n,"occurredAt"));String correlacao=texto(n,"correlationId");if(correlacao.length()>128)throw new IllegalArgumentException("Correlação inválida");
            var p=n.path("payload");repo.aplicarStatus(mensagem,numero(p,"clienteId"),IdentidadeRepository.StatusCliente.valueOf(texto(p,"status")),numero(p,"versao"));
        }catch(SQLException e){throw e;}catch(IllegalArgumentException e){throw e;}catch(Exception e){throw new IllegalArgumentException("Evento inválido",e);}
    }
    private static String texto(JsonNode n,String campo){if(n==null||!n.path(campo).isTextual()||n.path(campo).textValue().isBlank())throw new IllegalArgumentException("Campo inválido");return n.path(campo).textValue();}
    private static long numero(JsonNode n,String campo){var v=n.path(campo);if(!v.isIntegralNumber()||!v.canConvertToLong()||v.longValue()<=0)throw new IllegalArgumentException("Número inválido");return v.longValue();}
}
