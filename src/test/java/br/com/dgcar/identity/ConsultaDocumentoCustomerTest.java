package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.ConsultaDocumentoCustomer;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ConsultaDocumentoCustomerTest {
 @Test void consultaValidaRespostaETrataFalhas()throws Exception{
  var resposta=new AtomicReference<>("{\"id\":12,\"documento\":\"52998224725\"}");var codigo=new java.util.concurrent.atomic.AtomicInteger(200);
  var servidor=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
  servidor.createContext("/v1/clientes/12",e->{assertEquals("Bearer gestor",e.getRequestHeaders().getFirst("Authorization"));byte[] b=resposta.get().getBytes(StandardCharsets.UTF_8);e.sendResponseHeaders(codigo.get(),b.length);try(var o=e.getResponseBody()){o.write(b);}});servidor.start();
  try{
   var cliente=new ConsultaDocumentoCustomer("http://127.0.0.1:"+servidor.getAddress().getPort());
   assertTrue(cliente.conferir(12,"52998224725","Bearer gestor"));assertFalse(cliente.conferir(12,"11144477735","Bearer gestor"));
   resposta.set("{\"id\":12,\"documento\":\"529.982.247-25\"}");assertTrue(cliente.conferir(12,"52998224725","Bearer gestor"));assertFalse(cliente.conferir(12,"11144477735","Bearer gestor"));
   resposta.set("{\"id\":12,\"documento\":\"11.222.333/0001-81\"}");assertFalse(cliente.conferir(12,"52998224725","Bearer gestor"));resposta.set("{\"id\":12,\"documento\":\"529.982.247-2X\"}");assertThrows(java.io.IOException.class,()->cliente.conferir(12,"52998224725","Bearer gestor"));
   resposta.set("{\"id\":12,\"documento\":null}");assertFalse(cliente.conferir(12,"52998224725","Bearer gestor"));
   codigo.set(404);assertFalse(cliente.conferir(12,"52998224725","Bearer gestor"));
   codigo.set(503);assertThrows(java.io.IOException.class,()->cliente.conferir(12,"52998224725","Bearer gestor"));
   codigo.set(200);resposta.set("{\"id\":12,\"id\":12}");assertThrows(java.io.IOException.class,()->cliente.conferir(12,"52998224725","Bearer gestor"));
  }finally{servidor.stop(0);}
  assertThrows(IllegalArgumentException.class,()->new ConsultaDocumentoCustomer("http://user:pass@localhost/"));
 }
}
