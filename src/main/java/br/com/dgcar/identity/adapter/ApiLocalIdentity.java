package br.com.dgcar.identity.adapter;

import br.com.dgcar.identity.security.EmissorToken;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.nimbusds.jose.JOSEException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Interface provisória somente em loopback, sem provisionamento público. */
public final class ApiLocalIdentity implements AutoCloseable {
    @FunctionalInterface public interface VerificadorCliente { boolean conferir(long clienteId,String cpf,String autorizacao)throws IOException; }
    private static final com.fasterxml.jackson.databind.ObjectMapper JSON=JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final HttpServer server;private final ExecutorService executor;
    private ApiLocalIdentity(HttpServer server,ExecutorService executor){this.server=server;this.executor=executor;}
    public static ApiLocalIdentity iniciar(IdentidadeRepository repo,EmissorToken emissor,int porta)throws IOException{
        return iniciar(repo,emissor,porta,"127.0.0.1");
    }
    public static ApiLocalIdentity iniciar(IdentidadeRepository repo,EmissorToken emissor,int porta,String bind)throws IOException{
        return iniciar(repo,emissor,porta,bind,(id,cpf,autorizacao)->{throw new IOException("Customer não configurado");});
    }
    public static ApiLocalIdentity iniciar(IdentidadeRepository repo,EmissorToken emissor,int porta,String bind,VerificadorCliente cliente)throws IOException{
        Objects.requireNonNull(repo);Objects.requireNonNull(emissor);if(porta<0||porta>65535)throw new IllegalArgumentException("Porta inválida");
        Objects.requireNonNull(cliente);
        if(!"127.0.0.1".equals(bind)&&!"0.0.0.0".equals(bind))throw new IllegalArgumentException("Endereço de escuta inválido");
        var server=HttpServer.create(new InetSocketAddress(InetAddress.getByName(bind),porta),16);
        var executor=Executors.newFixedThreadPool(4);server.setExecutor(executor);server.createContext("/v1/sessoes",e->tratar(e,repo,emissor));server.createContext("/v1/senha",e->trocarSenha(e,repo));server.createContext("/v1/contas",e->criarConta(e,repo,emissor,cliente));server.start();return new ApiLocalIdentity(server,executor);
    }
    public int porta(){return server.getAddress().getPort();}
    public void close(){server.stop(0);executor.shutdownNow();}
    private static void trocarSenha(HttpExchange e,IdentidadeRepository repo)throws IOException{
        try(e){
            if(!"/v1/senha".equals(e.getRequestURI().getRawPath())||e.getRequestURI().getRawQuery()!=null){responder(e,404,"{}");return;}
            if(!"POST".equals(e.getRequestMethod())){e.getResponseHeaders().set("Allow","POST");responder(e,405,"{}");return;}
            String tipo=e.getRequestHeaders().getFirst("Content-Type");if(tipo==null||!tipo.split(";",2)[0].trim().equalsIgnoreCase("application/json")){responder(e,415,"{}");return;}
            byte[] corpo=e.getRequestBody().readNBytes(8193);if(corpo.length>8192){Arrays.fill(corpo,(byte)0);responder(e,413,"{}");return;}char[] atual=null,nova=null;
            try{var n=JSON.readTree(corpo);if(n==null||!n.isObject()||n.size()!=3||!n.path("login").isTextual()||!n.path("senhaAtual").isTextual()||!n.path("novaSenha").isTextual())throw new IllegalArgumentException();
                atual=n.path("senhaAtual").textValue().toCharArray();nova=n.path("novaSenha").textValue().toCharArray();
                responder(e,repo.trocarSenha(n.path("login").textValue(),atual,nova)?200:401,"{}");
            }catch(IllegalArgumentException|com.fasterxml.jackson.core.JacksonException ex){responder(e,400,"{}");}
             catch(SQLException ex){responder(e,503,"{}");}
             finally{if(atual!=null)Arrays.fill(atual,'\0');if(nova!=null)Arrays.fill(nova,'\0');Arrays.fill(corpo,(byte)0);}
        }
    }
    private static void criarConta(HttpExchange e,IdentidadeRepository repo,EmissorToken emissor,VerificadorCliente verificador)throws IOException{
        try(e){
            if("GET".equals(e.getRequestMethod())&&e.getRequestURI().getRawPath().startsWith("/v1/contas/")&&e.getRequestURI().getRawPath().endsWith("/provisionamento")){consultarProvisionamento(e,repo,emissor);return;}
            boolean importar="/v1/contas/importacoes".equals(e.getRequestURI().getRawPath());
            if(!importar&&!"/v1/contas".equals(e.getRequestURI().getRawPath())||e.getRequestURI().getRawQuery()!=null){responder(e,404,"{}");return;}
            if(!"POST".equals(e.getRequestMethod())){e.getResponseHeaders().set("Allow","POST");responder(e,405,"{}");return;}
            var gestor=emissor.gestor(e.getRequestHeaders().get("Authorization"));if(gestor==null){e.getResponseHeaders().set("WWW-Authenticate","Bearer");responder(e,401,"{}");return;}
            try{if(!repo.gestorAtivo(gestor)){responder(e,403,"{}");return;}}catch(SQLException ex){responder(e,503,"{}");return;}
            String tipo=e.getRequestHeaders().getFirst("Content-Type");if(tipo==null||!tipo.split(";",2)[0].trim().equalsIgnoreCase("application/json")){responder(e,415,"{}");return;}
            byte[] corpo=e.getRequestBody().readNBytes(8193);if(corpo.length>8192){Arrays.fill(corpo,(byte)0);responder(e,413,"{}");return;}char[] senha=null;
            try{var n=JSON.readTree(corpo);String campo=importar?"senhaHash":"senha";if(n==null||!n.isObject()||!n.path("login").isTextual()||!n.path(campo).isTextual()||!n.path("perfil").isTextual())throw new IllegalArgumentException();
                var perfil=br.com.dgcar.identity.domain.Perfil.valueOf(n.path("perfil").textValue());boolean cliente=perfil==br.com.dgcar.identity.domain.Perfil.CLIENTE;
                if(n.size()!=(cliente?4:3)||cliente&&(!n.path("clienteId").isIntegralNumber()||!n.path("clienteId").canConvertToLong()||n.path("clienteId").longValue()<=0))throw new IllegalArgumentException();
                Long clienteId=cliente?n.path("clienteId").longValue():null;java.util.UUID id;
                if(cliente){String cpf=br.com.dgcar.identity.domain.Cpf.normalizar(n.path("login").textValue());
                    if(!cpf.equals(n.path("login").textValue()))throw new IllegalArgumentException();
                    try{if(!verificador.conferir(clienteId,cpf,e.getRequestHeaders().getFirst("Authorization"))){responder(e,409,"{}");return;}}
                    catch(IOException ex){responder(e,503,"{}");return;}
                }
                if(importar)id=repo.importarPorGestor(gestor,n.path("login").textValue(),n.path(campo).textValue(),perfil,clienteId);
                else{senha=n.path(campo).textValue().toCharArray();id=repo.criarPorGestor(gestor,n.path("login").textValue(),senha,perfil,clienteId);}
                responder(e,201,JSON.createObjectNode().put("id",id.toString()).put("perfil",perfil.name()).toString());
            }catch(IllegalArgumentException|com.fasterxml.jackson.core.JacksonException ex){responder(e,400,"{}");}
             catch(SecurityException ex){responder(e,403,"{}");}
             catch(SQLException ex){responder(e,"23505".equals(ex.getSQLState())?409:503,"{}");}
             finally{if(senha!=null)Arrays.fill(senha,'\0');Arrays.fill(corpo,(byte)0);}
        }
    }
    private static void consultarProvisionamento(HttpExchange e,IdentidadeRepository repo,EmissorToken emissor)throws IOException{
        var gestor=emissor.gestor(e.getRequestHeaders().get("Authorization"));if(gestor==null){e.getResponseHeaders().set("WWW-Authenticate","Bearer");responder(e,401,"{}");return;}
        try{
            if(!repo.gestorAtivo(gestor)){responder(e,403,"{}");return;}
            String path=e.getRequestURI().getRawPath(),texto=path.substring("/v1/contas/".length(),path.length()-"/provisionamento".length());
            if(e.getRequestURI().getRawQuery()!=null)throw new IllegalArgumentException();var id=java.util.UUID.fromString(texto);if(!id.toString().equals(texto))throw new IllegalArgumentException();
            var p=repo.consultarProvisionamento(id);if(p==null){responder(e,404,"{}");return;}
            responder(e,200,JSON.createObjectNode().put("contaId",p.contaId().toString()).put("responsavelId",p.responsavelId().toString()).put("criadoEm",p.criadoEm().toString()).put("origem",p.origem()).toString());
        }catch(IllegalArgumentException ex){responder(e,400,"{}");}catch(SQLException ex){responder(e,503,"{}");}
    }
    private static void tratar(HttpExchange e,IdentidadeRepository repo,EmissorToken emissor)throws IOException{
        try(e){
            boolean cpf="/v1/sessoes/cliente".equals(e.getRequestURI().getRawPath());
            if(!cpf&&!"/v1/sessoes".equals(e.getRequestURI().getRawPath())||e.getRequestURI().getRawQuery()!=null){responder(e,404,"{\"erro\":\"Recurso não encontrado\"}");return;}
            if(!"POST".equals(e.getRequestMethod())){e.getResponseHeaders().set("Allow","POST");responder(e,405,"{\"erro\":\"Método não permitido\"}");return;}
            String tipo=e.getRequestHeaders().getFirst("Content-Type");if(tipo==null||!tipo.split(";",2)[0].trim().equalsIgnoreCase("application/json")){responder(e,415,"{\"erro\":\"Envie application/json\"}");return;}
            byte[] corpo=e.getRequestBody().readNBytes(8193);if(corpo.length>8192){responder(e,413,"{\"erro\":\"Corpo excede limite\"}");return;}
            char[] senha=null;
            try{
                var n=JSON.readTree(corpo);String campo=cpf?"cpf":"login";if(n==null||!n.isObject()||n.size()!=2||!n.path(campo).isTextual()||!n.path("senha").isTextual())throw new IllegalArgumentException("Requisição inválida");
                String texto=n.path("senha").textValue();if(texto.length()>1024)throw new IllegalArgumentException("Requisição inválida");senha=texto.toCharArray();
                var identidade=cpf?repo.autenticarClienteCpf(n.path(campo).textValue(),senha):repo.autenticar(n.path(campo).textValue(),senha);
                if(identidade.isEmpty()){responder(e,401,"{\"erro\":\"Credenciais inválidas\"}");return;}
                String token=emissor.emitir(identidade.get());responder(e,200,JSON.createObjectNode().put("accessToken",token).put("tokenType","Bearer").put("expiresIn",300).toString());
            }catch(IllegalArgumentException|com.fasterxml.jackson.core.JacksonException ex){responder(e,400,"{\"erro\":\"Requisição inválida\"}");}
             catch(SQLException|JOSEException ex){responder(e,503,"{\"erro\":\"Serviço temporariamente indisponível\"}");}
             finally{if(senha!=null)Arrays.fill(senha,'\0');Arrays.fill(corpo,(byte)0);}
        }
    }
    private static void responder(HttpExchange e,int codigo,String body)throws IOException{
        byte[] b=body.getBytes(StandardCharsets.UTF_8);e.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");e.getResponseHeaders().set("Cache-Control","no-store");e.sendResponseHeaders(codigo,b.length);try(var out=e.getResponseBody()){out.write(b);}
    }
}
