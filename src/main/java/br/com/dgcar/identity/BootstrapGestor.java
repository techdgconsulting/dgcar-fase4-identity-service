package br.com.dgcar.identity;

import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.security.HashSenha;
import java.util.Arrays;
import org.postgresql.ds.PGSimpleDataSource;

/** Comando interativo explícito; não cria conta padrão e exige banco já migrado. */
public final class BootstrapGestor {
 private BootstrapGestor(){}
 public static void main(String[] args){
  try{
   var console=System.console();executar(args,console==null?null:new Terminal(){
    public String readLine(String prompt){return console.readLine(prompt);}
    public char[] readPassword(String prompt){return console.readPassword(prompt);}
    public void printf(String format,Object... args){console.printf(format,args);}
   },System.getenv());
  }catch(Exception e){System.err.println("Não foi possível inicializar o gestor: "+e.getClass().getSimpleName());System.exit(1);}
 }
 static void executar(String[] args,Terminal console,java.util.Map<String,String> env)throws Exception{
  char[] senha=null,confirmacao=null;
  try{
   if(args.length!=0)throw new IllegalArgumentException("O comando não aceita argumentos");
   if(console==null)throw new IllegalStateException("Terminal interativo obrigatório");
   var db=new PGSimpleDataSource();db.setURL(obrigatoria(env,"IDENTITY_JDBC_URL"));db.setUser(obrigatoria(env,"IDENTITY_DB_USER"));db.setPassword(obrigatoria(env,"IDENTITY_DB_PASSWORD"));
   String login=console.readLine("Login do primeiro gestor: ");senha=console.readPassword("Senha: ");confirmacao=console.readPassword("Confirme a senha: ");
   if(senha==null||confirmacao==null||!Arrays.equals(senha,confirmacao))throw new IllegalArgumentException("Senhas não conferem");
   new IdentidadeRepository(db,new HashSenha()).criarPrimeiroGestor(login,senha);console.printf("Primeiro gestor criado.%n");
  }
  finally{if(senha!=null)Arrays.fill(senha,'\0');if(confirmacao!=null)Arrays.fill(confirmacao,'\0');}
 }
 interface Terminal{String readLine(String prompt);char[] readPassword(String prompt);void printf(String format,Object... args);}
 private static String obrigatoria(java.util.Map<String,String> env,String chave){String valor=env.get(chave);if(valor==null||valor.isBlank())throw new IllegalArgumentException("Configuração ausente");return valor;}
}
