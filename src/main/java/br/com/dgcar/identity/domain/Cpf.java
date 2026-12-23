package br.com.dgcar.identity.domain;

/** Normalização e validação do CPF usado no acesso do cliente. */
public final class Cpf {
    private Cpf(){}
    public static String normalizar(String valor){
        if(valor==null||valor.length()>120)throw new IllegalArgumentException("CPF inválido");
        String cpf=valor.replaceAll("[^0-9]","");
        if(cpf.length()!=11||cpf.chars().distinct().count()==1)throw new IllegalArgumentException("CPF inválido");
        if(digito(cpf,9)!=cpf.charAt(9)-'0'||digito(cpf,10)!=cpf.charAt(10)-'0')throw new IllegalArgumentException("CPF inválido");
        return cpf;
    }
    private static int digito(String cpf,int tamanho){int soma=0;for(int i=0;i<tamanho;i++)soma+=(cpf.charAt(i)-'0')*(tamanho+1-i);int valor=(soma*10)%11;return valor==10?0:valor;}
}
