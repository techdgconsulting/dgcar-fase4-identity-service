package br.com.dgcar.identity.security;

import br.com.dgcar.identity.adapter.IdentidadeRepository.Identidade;
import br.com.dgcar.identity.domain.Perfil;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/** Valida assinatura e as claims do contrato; não consulta revogação ou estado atual da conta. */
public final class ValidadorToken {
    private final RSAPublicKey chave;private final String emissor,audiencia,kid;private final Clock relogio;
    public ValidadorToken(RSAPublicKey chave,String emissor,String audiencia,String kid,Clock relogio){
        this.chave=Objects.requireNonNull(chave);this.relogio=Objects.requireNonNull(relogio);
        if(chave.getModulus().bitLength()<2048||emissor==null||emissor.isBlank()||audiencia==null||audiencia.isBlank()||kid==null||kid.isBlank())throw new IllegalArgumentException("Configuração inválida");
        this.emissor=emissor;this.audiencia=audiencia;this.kid=kid;
    }
    public Optional<Identidade> validar(String token){
        if(token==null||token.length()>8192)return Optional.empty();
        try{
            var jwt=SignedJWT.parse(token);var h=jwt.getHeader();
            if(!JWSAlgorithm.RS256.equals(h.getAlgorithm())||h.getType()==null||!"at+jwt".equals(h.getType().toString())||!kid.equals(h.getKeyID())||!jwt.verify(new RSASSAVerifier(chave)))return Optional.empty();
            var c=jwt.getJWTClaimsSet();var agora=relogio.instant();
            if(!emissor.equals(c.getIssuer())||c.getAudience()==null||!c.getAudience().contains(audiencia)||c.getIssueTime()==null||c.getExpirationTime()==null||c.getNotBeforeTime()==null)return Optional.empty();
            var emitido=c.getIssueTime().toInstant();var expira=c.getExpirationTime().toInstant();var inicio=c.getNotBeforeTime().toInstant();
            if(emitido.isAfter(agora)||inicio.isAfter(agora)||!expira.isAfter(agora)||!expira.isAfter(emitido)||Duration.between(emitido,expira).compareTo(Duration.ofMinutes(5))>0)return Optional.empty();
            UUID id=UUID.fromString(c.getSubject());UUID.fromString(c.getJWTID());Perfil perfil=Perfil.valueOf(c.getStringClaim("perfil"));Long cliente=null;
            if(perfil==Perfil.CLIENTE){Object valor=c.getClaim("clienteId");if(!(valor instanceof Number n)||n.longValue()<=0||n.doubleValue()!=n.longValue())return Optional.empty();cliente=n.longValue();}
            else if(c.getClaim("clienteId")!=null)return Optional.empty();
            return Optional.of(new Identidade(id,perfil,cliente));
        }catch(Exception e){return Optional.empty();}
    }
}
