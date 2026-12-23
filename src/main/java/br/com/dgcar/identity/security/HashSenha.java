package br.com.dgcar.identity.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Hash Argon2id v19, memória 19 MiB, duas iterações e um grau de paralelismo. */
public final class HashSenha {
    private static final String PREFIXO="argon2id-v19-m19456-t2-p1";
    private final SecureRandom random=new SecureRandom();
    public String criar(char[] senha){
        validar(senha);byte[] salt=new byte[16];random.nextBytes(salt);byte[] hash=derivar(senha,salt);
        try{return PREFIXO+"$"+Base64.getEncoder().encodeToString(salt)+"$"+Base64.getEncoder().encodeToString(hash);}
        finally{Arrays.fill(hash,(byte)0);}
    }
    public boolean verificar(char[] senha,String armazenado){
        if(senha==null||senha.length>1024||armazenado==null)return false;
        try{
            if(bcryptLegado(armazenado))return org.bouncycastle.crypto.generators.OpenBSDBCrypt.checkPassword(armazenado,senha);
            String[] p=armazenado.split("\\$",-1);if(p.length!=3||!PREFIXO.equals(p[0]))return false;
            byte[] salt=Base64.getDecoder().decode(p[1]),esperado=Base64.getDecoder().decode(p[2]);
            if(salt.length!=16||esperado.length!=32)return false;
            byte[] atual=derivar(senha,salt);try{return MessageDigest.isEqual(atual,esperado);}finally{Arrays.fill(atual,(byte)0);}
        }catch(IllegalArgumentException e){return false;}
    }
    /** Custos excessivos são recusados para não permitir trabalho ilimitado de autenticação. */
    public boolean bcryptLegado(String valor){return valor!=null&&valor.matches("\\$2[aby]\\$(0[4-9]|1[0-4])\\$[./A-Za-z0-9]{53}");}
    /** BCrypt não comprova bytes posteriores ao 72º; senhas curtas também precisam de troca. */
    public boolean podeAtualizarLegado(char[] senha,String armazenado){
        if(!bcryptLegado(armazenado)||senha==null||senha.length<12||senha.length>1024)return false;
        byte[] bytes=new String(senha).getBytes(StandardCharsets.UTF_8);try{return bytes.length<72;}finally{Arrays.fill(bytes,(byte)0);}
    }
    private static void validar(char[] senha){if(senha==null||senha.length<12||senha.length>1024)throw new IllegalArgumentException("Senha deve ter entre 12 e 1024 caracteres");}
    private static byte[] derivar(char[] senha,byte[] salt){
        byte[] entrada=new String(senha).getBytes(StandardCharsets.UTF_8),saida=new byte[32];
        try{
            var params=new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13).withMemoryAsKB(19456).withIterations(2).withParallelism(1).withSalt(salt).build();
            var algoritmo=new Argon2BytesGenerator();algoritmo.init(params);algoritmo.generateBytes(entrada,saida);return saida;
        }finally{Arrays.fill(entrada,(byte)0);}
    }
}
