package br.com.dgcar.identity.adapter;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** Consulta o documento no serviço proprietário usando a autorização do gestor. */
public final class ConsultaDocumentoCustomer {
    private static final com.fasterxml.jackson.databind.ObjectMapper JSON=JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final URI base;
    private final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).followRedirects(HttpClient.Redirect.NEVER).build();
    public ConsultaDocumentoCustomer(String endereco){
        var u=URI.create(endereco);
        if(!("http".equals(u.getScheme())||"https".equals(u.getScheme()))||u.getHost()==null||u.getUserInfo()!=null||u.getQuery()!=null||u.getFragment()!=null||!(u.getPath().isEmpty()||"/".equals(u.getPath())))throw new IllegalArgumentException("Endereço Customer inválido");
        base=u;
    }
    public boolean conferir(long clienteId,String cpf,String autorizacao)throws IOException{
        var request=HttpRequest.newBuilder(base.resolve("/v1/clientes/"+clienteId)).timeout(Duration.ofSeconds(3)).header("Authorization",autorizacao).GET().build();
        try{
            var response=http.send(request,HttpResponse.BodyHandlers.ofInputStream());
            try(var corpo=response.body()){
                if(response.statusCode()==404)return false;
                if(response.statusCode()!=200)throw new IOException("Customer indisponível");
                byte[] bytes=corpo.readNBytes(8193);if(bytes.length>8192)throw new IOException("Resposta Customer inválida");
                var n=JSON.readTree(bytes);
                if(n==null||!n.isObject()||!n.path("id").isIntegralNumber()||!n.path("id").canConvertToLong()||!n.has("documento")||!(n.path("documento").isTextual()||n.path("documento").isNull()))throw new IOException("Resposta Customer inválida");
                String documento=n.path("documento").textValue();
                if(documento==null)return false;
                if(!documento.matches("[0-9]{11}|[0-9]{14}|[0-9]{3}\\.[0-9]{3}\\.[0-9]{3}-[0-9]{2}|[0-9]{2}\\.[0-9]{3}\\.[0-9]{3}/[0-9]{4}-[0-9]{2}"))throw new IOException("Resposta Customer inválida");
                return n.path("id").longValue()==clienteId&&cpf.equals(documento.replaceAll("[./-]",""));
            }
        }catch(InterruptedException ex){Thread.currentThread().interrupt();throw new IOException("Consulta interrompida",ex);}
    }
}
