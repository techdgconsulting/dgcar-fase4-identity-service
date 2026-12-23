package br.com.dgcar.identity.security;

import br.com.dgcar.identity.adapter.IdentidadeRepository.Identidade;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.RSAPrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Date;
import java.util.Objects;
import java.util.UUID;

public final class EmissorToken {
    private final RSAPrivateKey chave;private final String emissor,audiencia,kid;private final Clock relogio;
    public EmissorToken(RSAPrivateKey chave,String emissor,String audiencia,String kid,Clock relogio){
        this.chave=Objects.requireNonNull(chave);this.relogio=Objects.requireNonNull(relogio);
        if(chave.getModulus().bitLength()<2048||emissor==null||emissor.isBlank()||audiencia==null||audiencia.isBlank()||kid==null||kid.isBlank())throw new IllegalArgumentException("Configuração de token inválida");
        this.emissor=emissor;this.audiencia=audiencia;this.kid=kid;
    }
    public String emitir(Identidade identidade)throws JOSEException{
        Objects.requireNonNull(identidade);var agora=relogio.instant();
        var claims=new JWTClaimsSet.Builder().issuer(emissor).subject(identidade.id().toString()).audience(audiencia)
            .issueTime(Date.from(agora)).notBeforeTime(Date.from(agora)).expirationTime(Date.from(agora.plus(Duration.ofMinutes(5))))
            .jwtID(UUID.randomUUID().toString()).claim("perfil",identidade.perfil().name());
        if(identidade.clienteId()!=null)claims.claim("clienteId",identidade.clienteId());
        if(identidade.perfil()!=br.com.dgcar.identity.domain.Perfil.CLIENTE&&identidade.login()!=null&&!identidade.login().isBlank()&&identidade.login().length()<=120&&identidade.login().codePoints().noneMatch(Character::isISOControl))claims.claim("operadorLogin",identidade.login());
        var jwt=new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType("at+jwt")).keyID(kid).build(),claims.build());
        jwt.sign(new RSASSASigner(chave));return jwt.serialize();
    }
    /** Valida tokens de administrador emitidos por esta instância antes de operações de gestão. */
    public UUID gestor(java.util.List<String> headers){
        if(headers==null||headers.size()!=1||!headers.get(0).startsWith("Bearer ")||headers.get(0).length()>8200)return null;
        try{
            if(!(chave instanceof java.security.interfaces.RSAPrivateCrtKey crt))return null;
            var pub=(java.security.interfaces.RSAPublicKey)java.security.KeyFactory.getInstance("RSA").generatePublic(new java.security.spec.RSAPublicKeySpec(crt.getModulus(),crt.getPublicExponent()));
            var jwt=SignedJWT.parse(headers.get(0).substring(7));var h=jwt.getHeader();
            if(!JWSAlgorithm.RS256.equals(h.getAlgorithm())||h.getType()==null||!"at+jwt".equals(h.getType().toString())||!kid.equals(h.getKeyID())||!jwt.verify(new com.nimbusds.jose.crypto.RSASSAVerifier(pub)))return null;
            var c=jwt.getJWTClaimsSet();var now=relogio.instant();
            if(!emissor.equals(c.getIssuer())||c.getAudience()==null||!c.getAudience().contains(audiencia)||!"GESTOR".equals(c.getStringClaim("perfil"))||c.getClaim("clienteId")!=null||c.getIssueTime()==null||c.getNotBeforeTime()==null||c.getExpirationTime()==null)return null;
            var inicio=c.getIssueTime().toInstant();var fim=c.getExpirationTime().toInstant();
            if(inicio.isAfter(now)||c.getNotBeforeTime().toInstant().isAfter(now)||!fim.isAfter(now)||!fim.isAfter(inicio)||Duration.between(inicio,fim).compareTo(Duration.ofMinutes(5))>0)return null;
            UUID.fromString(c.getJWTID());return UUID.fromString(c.getSubject());
        }catch(Exception e){return null;}
    }
}
