package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.IdentidadeRepository.Identidade;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.EmissorToken;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named="dgcar.token.integracao",matches="true")
class ContratoTokensServicosTest {
 @Test void tokensEmitidosPeloIdentitySaoValidadosPorOsECustomer()throws Exception{
  var g=KeyPairGenerator.getInstance("RSA");g.initialize(2048);var par=g.generateKeyPair();
  var emissor=new EmissorToken((RSAPrivateKey)par.getPrivate(),"identity-local","dgcar-local","teste",Clock.systemUTC());
  String atendente=emissor.emitir(new Identidade(UUID.randomUUID(),Perfil.ATENDENTE,null));
  String cliente=emissor.emitir(new Identidade(UUID.randomUUID(),Perfil.CLIENTE,1L));
  String mecanico=emissor.emitir(new Identidade(UUID.randomUUID(),Perfil.MECANICO,null));
  for(String servico:List.of("os","customer","execution")){
   var classes=Path.of("..","dgcar-fase4-"+servico+"-service","target","classes").toAbsolutePath();assertTrue(java.nio.file.Files.isDirectory(classes),"Compile "+servico);
   try(var loader=new URLClassLoader(new java.net.URL[]{classes.toUri().toURL()},getClass().getClassLoader())){
    Class<?> tipo=loader.loadClass("br.com.dgcar."+servico+".security.AutorizadorLocal");
    var validador=tipo.getConstructor(RSAPublicKey.class,String.class,String.class,String.class,Clock.class).newInstance(par.getPublic(),"identity-local","dgcar-local","teste",Clock.systemUTC());
    if("execution".equals(servico)){
     var autorizar=tipo.getMethod("autorizar",List.class,boolean.class);
     assertEquals("AUTORIZADO",autorizar.invoke(validador,List.of("Bearer "+atendente),false).toString());
     assertEquals("PROIBIDO",autorizar.invoke(validador,List.of("Bearer "+atendente),true).toString());
     assertEquals("AUTORIZADO",autorizar.invoke(validador,List.of("Bearer "+mecanico),true).toString());
     assertEquals("PROIBIDO",autorizar.invoke(validador,List.of("Bearer "+cliente),false).toString());
     assertEquals("NAO_AUTENTICADO",autorizar.invoke(validador,List.of("Bearer invalido"),true).toString());
    }else{
     var autorizar=tipo.getMethod("autorizar",List.class);
     assertEquals("AUTORIZADO",autorizar.invoke(validador,List.of("Bearer "+atendente)).toString());
     assertEquals("PROIBIDO",autorizar.invoke(validador,List.of("Bearer "+cliente)).toString());
     assertEquals("NAO_AUTENTICADO",autorizar.invoke(validador,List.of("Bearer invalido")).toString());
    }
   }
  }
 }
}
