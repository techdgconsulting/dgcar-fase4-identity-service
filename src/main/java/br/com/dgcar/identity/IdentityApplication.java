package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.ApiLocalIdentity;
import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.adapter.ConsumidorStatusCliente;
import br.com.dgcar.identity.security.EmissorToken;
import br.com.dgcar.identity.security.HashSenha;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;
import com.rabbitmq.client.ConnectionFactory;
import org.flywaydb.core.Flyway;
import org.postgresql.ds.PGSimpleDataSource;

public final class IdentityApplication {
    private IdentityApplication(){}
    public static void main(String[] args){
        try{
            var env=System.getenv();var db=new PGSimpleDataSource();
            db.setURL(obrigatoria(env,"IDENTITY_JDBC_URL"));db.setUser(obrigatoria(env,"IDENTITY_DB_USER"));db.setPassword(obrigatoria(env,"IDENTITY_DB_PASSWORD"));
            Flyway.configure().dataSource(db).locations(flywayLocations(env)).load().migrate();
            var repo=new IdentidadeRepository(db,new HashSenha());Thread consumidor=null;ApiLocalIdentity api=null;
            if(env.get("IDENTITY_RABBIT_URI")!=null&&!env.get("IDENTITY_RABBIT_URI").isBlank()){
                var factory=new ConnectionFactory();factory.setUri(env.get("IDENTITY_RABBIT_URI"));factory.setConnectionTimeout(5000);
                try(var c=factory.newConnection();var canal=c.createChannel()){ConsumidorStatusCliente.declarar(canal);}
                var status=new ConsumidorStatusCliente(factory,repo,5000);
                consumidor=new Thread(()->{while(!Thread.currentThread().isInterrupted()){
                    try{if(!status.consumirUm())Thread.sleep(1000);}catch(InterruptedException e){Thread.currentThread().interrupt();}
                    catch(Exception e){System.err.println("Falha no consumo de status: "+e.getClass().getSimpleName());try{Thread.sleep(3000);}catch(InterruptedException x){Thread.currentThread().interrupt();}}
                }},"identity-status-consumidor");consumidor.start();
            }
            try{
                if("true".equalsIgnoreCase(env.get("IDENTITY_HTTP_LOCAL"))){
                    var chave=lerChave(Path.of(obrigatoria(env,"IDENTITY_PRIVATE_KEY_FILE")));
                    var emissor=new EmissorToken(chave,obrigatoria(env,"IDENTITY_ISSUER"),obrigatoria(env,"IDENTITY_AUDIENCE"),obrigatoria(env,"IDENTITY_KEY_ID"),Clock.systemUTC());
                    int porta=Integer.parseInt(env.getOrDefault("IDENTITY_HTTP_PORT","8082"));if(porta<=0||porta>65535)throw new IllegalArgumentException("Porta inválida");
                    String bind=env.getOrDefault("IDENTITY_HTTP_BIND","127.0.0.1");String enderecoCustomer=env.get("IDENTITY_CUSTOMER_URL");
                    if(enderecoCustomer==null||enderecoCustomer.isBlank())api=ApiLocalIdentity.iniciar(repo,emissor,porta,bind);
                    else{var customer=new br.com.dgcar.identity.adapter.ConsultaDocumentoCustomer(enderecoCustomer);api=ApiLocalIdentity.iniciar(repo,emissor,porta,bind,customer::conferir);}
                    System.out.println("API local Identity iniciada em "+bind+":"+api.porta());
                }
            }catch(Exception e){if(consumidor!=null)consumidor.interrupt();throw e;}
            var apiFinal=api;var consumidorFinal=consumidor;
            HealthServer health=null;
            try {
                if("true".equalsIgnoreCase(env.get("IDENTITY_HEALTH_ENABLED"))){
                    if(consumidorFinal==null)throw new IllegalArgumentException("Consumidor de status desativado");
                    int porta=Integer.parseInt(env.getOrDefault("IDENTITY_HEALTH_PORT","8087"));
                    if(porta<=0||porta>65535)throw new IllegalArgumentException("Porta inválida");
                    var dbHealth=new PGSimpleDataSource();dbHealth.setURL(obrigatoria(env,"IDENTITY_JDBC_URL"));dbHealth.setUser(obrigatoria(env,"IDENTITY_DB_USER"));dbHealth.setPassword(obrigatoria(env,"IDENTITY_DB_PASSWORD"));
                    dbHealth.setConnectTimeout(2);dbHealth.setSocketTimeout(2);
                    var rabbitHealth=new ConnectionFactory();rabbitHealth.setUri(obrigatoria(env,"IDENTITY_RABBIT_URI"));rabbitHealth.setConnectionTimeout(2000);rabbitHealth.setHandshakeTimeout(2000);
                    health=HealthServer.start(porta,consumidorFinal::isAlive,dbHealth,rabbitHealth);
                }
            }catch(Exception e){if(apiFinal!=null)apiFinal.close();if(consumidorFinal!=null)consumidorFinal.interrupt();throw e;}
            var healthFinal=health;
            Runtime.getRuntime().addShutdownHook(new Thread(()->{if(healthFinal!=null)healthFinal.close();if(apiFinal!=null)apiFinal.close();if(consumidorFinal!=null){consumidorFinal.interrupt();try{consumidorFinal.join(10000);}catch(InterruptedException e){Thread.currentThread().interrupt();}}},"identity-shutdown"));
            if(api==null&&consumidor==null)System.out.println("Identity: entradas desativadas");
        }catch(Exception e){System.err.println("Falha ao iniciar Identity: "+e.getClass().getSimpleName());System.exit(1);}
    }
    static String[] flywayLocations(Map<String,String> env){
        if("true".equalsIgnoreCase(env.get("IDENTITY_DEMO_SEED_ENABLED")))
            return new String[]{"classpath:db/migration","classpath:db/demo-migration"};
        return new String[]{"classpath:db/migration"};
    }
    static RSAPrivateKey lerChave(Path path)throws Exception{
        String pem=Files.readString(path).trim();
        if(!pem.startsWith("-----BEGIN PRIVATE KEY-----")||!pem.endsWith("-----END PRIVATE KEY-----"))throw new IllegalArgumentException("Chave PKCS#8 inválida");
        String conteudo=pem.substring("-----BEGIN PRIVATE KEY-----".length(),pem.length()-"-----END PRIVATE KEY-----".length()).replaceAll("\\s","");
        byte[] bytes=Base64.getDecoder().decode(conteudo);
        try{return (RSAPrivateKey)KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(bytes));}
        finally{java.util.Arrays.fill(bytes,(byte)0);}
    }
    private static String obrigatoria(Map<String,String> env,String nome){String valor=env.get(nome);if(valor==null||valor.isBlank())throw new IllegalArgumentException("Configuração ausente: "+nome);return valor;}
}
