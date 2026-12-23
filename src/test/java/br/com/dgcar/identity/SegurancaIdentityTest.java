package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.*;

import br.com.dgcar.identity.adapter.IdentidadeRepository.Identidade;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.EmissorToken;
import br.com.dgcar.identity.security.HashSenha;
import br.com.dgcar.identity.security.ValidadorToken;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SegurancaIdentityTest {
    private static final Instant AGORA = Instant.parse("2026-01-01T12:00:00Z");
    private static final Clock RELOGIO = Clock.fixed(AGORA, ZoneOffset.UTC);

    private static KeyPair chave() throws Exception {
        var gerador = KeyPairGenerator.getInstance("RSA"); gerador.initialize(2048); return gerador.generateKeyPair();
    }

    private static JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder().issuer("identity").audience("oficina")
            .subject(UUID.randomUUID().toString()).jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(AGORA)).notBeforeTime(Date.from(AGORA))
            .expirationTime(Date.from(AGORA.plusSeconds(300))).claim("perfil", "ATENDENTE");
    }

    private static String assinar(KeyPair par, JWTClaimsSet.Builder claims, String tipo, String kid) throws Exception {
        var cabecalho = new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType(tipo)).keyID(kid).build();
        var jwt = new SignedJWT(cabecalho, claims.build()); jwt.sign(new RSASSASigner(par.getPrivate())); return jwt.serialize();
    }

    @Test void carregaChavePkcs8ERejeitaFormatoInvalido(@TempDir Path diretorio) throws Exception {
        var par = chave(); Path arquivo = diretorio.resolve("privada.pem");
        Files.writeString(arquivo, "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(par.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----\n");
        assertArrayEquals(par.getPrivate().getEncoded(), IdentityApplication.lerChave(arquivo).getEncoded());
        Files.writeString(arquivo, "-----BEGIN RSA PRIVATE KEY-----\ninvalida\n-----END RSA PRIVATE KEY-----");
        assertThrows(IllegalArgumentException.class, () -> IdentityApplication.lerChave(arquivo));
        Files.writeString(arquivo, "-----BEGIN PRIVATE KEY-----\n@@@\n-----END PRIVATE KEY-----");
        assertThrows(IllegalArgumentException.class, () -> IdentityApplication.lerChave(arquivo));
    }

    @Test void validaIdentidadeAssinaturaClaimsEPrazoDoToken() throws Exception {
        var par = chave();
        var emissor = new EmissorToken((RSAPrivateKey) par.getPrivate(), "identity", "oficina", "key-1", RELOGIO);
        var validador = new ValidadorToken((RSAPublicKey) par.getPublic(), "identity", "oficina", "key-1", RELOGIO);
        var identidade = new Identidade(UUID.randomUUID(), Perfil.CLIENTE, 41L);
        assertEquals(identidade, validador.validar(emissor.emitir(identidade)).orElseThrow());
        assertTrue(validador.validar(null).isEmpty());
        assertTrue(validador.validar("x".repeat(8193)).isEmpty());
        assertTrue(validador.validar("invalido").isEmpty());
        assertTrue(validador.validar(assinar(chave(), claims(), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims(), "JWT", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims(), "at+jwt", "outra")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().notBeforeTime(Date.from(AGORA.plusSeconds(1))), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().expirationTime(Date.from(AGORA)), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().expirationTime(Date.from(AGORA.plusSeconds(301))), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().claim("perfil", "CLIENTE"), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().claim("perfil", "CLIENTE").claim("clienteId", 1.5), "at+jwt", "key-1")).isEmpty());
        assertTrue(validador.validar(assinar(par, claims().claim("clienteId", 1), "at+jwt", "key-1")).isEmpty());
    }

    @Test void incluiLoginApenasEmTokensDeOperadores() throws Exception {
        var par=chave();var emissor=new EmissorToken((RSAPrivateKey)par.getPrivate(),"identity","oficina","key-1",RELOGIO);
        var operador=new Identidade(UUID.randomUUID(),Perfil.ATENDENTE,null,"atendente.teste");var claimsOperador=SignedJWT.parse(emissor.emitir(operador)).getJWTClaimsSet();assertEquals("atendente.teste",claimsOperador.getStringClaim("operadorLogin"));
        var cliente=new Identidade(UUID.randomUUID(),Perfil.CLIENTE,41L,"documento-cliente");assertNull(SignedJWT.parse(emissor.emitir(cliente)).getJWTClaimsSet().getClaim("operadorLogin"));
        var legado=new Identidade(UUID.randomUUID(),Perfil.GESTOR,null);assertNull(SignedJWT.parse(emissor.emitir(legado)).getJWTClaimsSet().getClaim("operadorLogin"));
    }

    @Test void senhasUsamSaltERejeitamFormatoOuValorInvalido() {
        var hashes = new HashSenha(); char[] senha = "senha-forte-de-teste".toCharArray();
        String primeira = hashes.criar(senha), segunda = hashes.criar(senha);
        assertNotEquals(primeira, segunda);
        assertTrue(hashes.verificar(senha, primeira));
        assertFalse(hashes.verificar("senha-incorreta".toCharArray(), primeira));
        assertFalse(hashes.verificar(senha, "argon2id-v19-m19456-t2-p1$@@@$@@@"));
        assertFalse(hashes.verificar(senha, "outro$formato$invalido"));
        assertFalse(hashes.verificar(null, primeira));
        assertThrows(IllegalArgumentException.class, () -> hashes.criar("curta".toCharArray()));
    }
}
