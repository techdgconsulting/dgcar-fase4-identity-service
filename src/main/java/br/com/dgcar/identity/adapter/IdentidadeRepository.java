package br.com.dgcar.identity.adapter;

import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.HashSenha;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;

/** Persistência local: nenhuma consulta é feita ao banco do Customer. */
public final class IdentidadeRepository {
    public enum StatusCliente { ATIVO, INATIVO, EXCLUIDO }
    public record Identidade(UUID id,Perfil perfil,Long clienteId,String login){
        public Identidade(UUID id,Perfil perfil,Long clienteId){this(id,perfil,clienteId,null);}
    }
    public record Provisionamento(UUID contaId,UUID responsavelId,java.time.Instant criadoEm,String origem){}
    private final DataSource db;private final HashSenha hash;private final String hashDummy;
    public IdentidadeRepository(DataSource db,HashSenha hash){
        this.db=Objects.requireNonNull(db);this.hash=Objects.requireNonNull(hash);
        char[] senhaDummy="verificacao-inexistente-nao-utilizavel".toCharArray();try{hashDummy=hash.criar(senhaDummy);}finally{java.util.Arrays.fill(senhaDummy,'\0');}
    }
    /** Operação interna para provisionamento; não é exposta como cadastro público. */
    public UUID criar(String login,char[] senha,Perfil perfil,Long cliente)throws SQLException{
        login=normalizar(login);Objects.requireNonNull(perfil);
        if((perfil==Perfil.CLIENTE)!=(cliente!=null)||(cliente!=null&&cliente<=0))throw new IllegalArgumentException("Vínculo de cliente inválido");
        String senhaHash=hash.criar(senha);UUID id=UUID.randomUUID();
        try(var c=db.getConnection()){c.setAutoCommit(false);try{
            if(cliente!=null)verificarClienteNaoExcluido(c,cliente);
            try(var q=c.prepareStatement("INSERT INTO identity_contas(id,login,senha_hash,perfil,cliente_id) VALUES (?,?,?,?,?)")){q.setObject(1,id);q.setString(2,login);q.setString(3,senhaHash);q.setString(4,perfil.name());q.setObject(5,cliente);q.executeUpdate();}
            c.commit();return id;
        }catch(SQLException|RuntimeException ex){c.rollback();throw ex;}}
    }
    /** Inicialização excepcional: apenas um gestor pode ser criado enquanto não existir nenhuma conta. */
    public UUID criarPrimeiroGestor(String login,char[] senha)throws SQLException{
        String nome=normalizar(login),senhaHash=hash.criar(senha);UUID id=UUID.randomUUID();
        try(var c=db.getConnection()){c.setAutoCommit(false);try{
            try(var q=c.createStatement()){q.execute("LOCK TABLE identity_contas IN EXCLUSIVE MODE");}
            try(var q=c.createStatement();var r=q.executeQuery("SELECT EXISTS(SELECT 1 FROM identity_contas)")){r.next();if(r.getBoolean(1))throw new IllegalStateException("Inicialização indisponível: já existem contas");}
            try(var q=c.prepareStatement("INSERT INTO identity_contas(id,login,senha_hash,perfil,cliente_id) VALUES (?,?,?,'GESTOR',NULL)")){q.setObject(1,id);q.setString(2,nome);q.setString(3,senhaHash);q.executeUpdate();}
            c.commit();return id;
        }catch(SQLException|RuntimeException ex){c.rollback();throw ex;}}
    }
    public boolean gestorAtivo(UUID id)throws SQLException{
        Objects.requireNonNull(id);try(var c=db.getConnection();var q=c.prepareStatement("SELECT EXISTS(SELECT 1 FROM identity_contas WHERE id=? AND perfil='GESTOR' AND ativo=true AND (bloqueado_ate IS NULL OR bloqueado_ate<=CURRENT_TIMESTAMP))")){q.setObject(1,id);try(var r=q.executeQuery()){r.next();return r.getBoolean(1);}}
    }
    /** Confirma gestor, conta e auditoria na mesma transação. */
    public UUID criarPorGestor(UUID responsavel,String login,char[] senha,Perfil perfil,Long cliente)throws SQLException{
        return criarHashPorGestor(responsavel,login,hash.criar(senha),perfil,cliente,"NOVA");
    }
    public UUID importarPorGestor(UUID responsavel,String login,String bcrypt,Perfil perfil,Long cliente)throws SQLException{
        if(!hash.bcryptLegado(bcrypt))throw new IllegalArgumentException("Hash legado inválido ou custo não suportado");
        return criarHashPorGestor(responsavel,login,bcrypt,perfil,cliente,"LEGADO_BCRYPT");
    }
    private UUID criarHashPorGestor(UUID responsavel,String login,String senhaHash,Perfil perfil,Long cliente,String origem)throws SQLException{
        Objects.requireNonNull(responsavel);login=normalizar(login);Objects.requireNonNull(perfil);
        if((perfil==Perfil.CLIENTE)!=(cliente!=null)||(cliente!=null&&cliente<=0))throw new IllegalArgumentException("Vínculo de cliente inválido");UUID id=UUID.randomUUID();
        try(var c=db.getConnection()){c.setAutoCommit(false);try{
            try(var q=c.prepareStatement("SELECT perfil,ativo,COALESCE(bloqueado_ate>CURRENT_TIMESTAMP,false) FROM identity_contas WHERE id=? FOR UPDATE")){q.setObject(1,responsavel);try(var r=q.executeQuery()){
                if(!r.next()||!"GESTOR".equals(r.getString(1))||!r.getBoolean(2)||r.getBoolean(3))throw new SecurityException("Gestor indisponível");
            }}
            if(cliente!=null)verificarClienteNaoExcluido(c,cliente);
            try(var q=c.prepareStatement("INSERT INTO identity_contas(id,login,senha_hash,perfil,cliente_id) VALUES (?,?,?,?,?)")){q.setObject(1,id);q.setString(2,login);q.setString(3,senhaHash);q.setString(4,perfil.name());q.setObject(5,cliente);q.executeUpdate();}
            try(var q=c.prepareStatement("INSERT INTO identity_provisionamentos(conta_id,responsavel_id,origem) VALUES (?,?,?)")){q.setObject(1,id);q.setObject(2,responsavel);q.setString(3,origem);q.executeUpdate();}
            c.commit();return id;
        }catch(SQLException|RuntimeException ex){c.rollback();throw ex;}}
    }
    public Provisionamento consultarProvisionamento(UUID id)throws SQLException{
        Objects.requireNonNull(id);try(var c=db.getConnection();var q=c.prepareStatement("SELECT responsavel_id,criado_em,origem FROM identity_provisionamentos WHERE conta_id=?")){q.setObject(1,id);try(var r=q.executeQuery()){return r.next()?new Provisionamento(id,r.getObject(1,UUID.class),r.getTimestamp(2).toInstant(),r.getString(3)):null;}}
    }
    /** Troca a senha somente após verificar a credencial atual e a situação da conta. */
    public boolean trocarSenha(String login,char[] atual,char[] nova)throws SQLException{
        String nome;try{nome=normalizar(login);}catch(IllegalArgumentException ex){hash.verificar(atual,hashDummy);return false;}
        // Validar a nova senha antes de modificar contadores ou adquirir bloqueios.
        String novoHash=hash.criar(nova);
        try(var c=db.getConnection()){c.setAutoCommit(false);try{
            try(var q=c.prepareStatement("""
                SELECT a.id,a.senha_hash,a.ativo,COALESCE(a.bloqueado_ate>CURRENT_TIMESTAMP,false),
                  CASE WHEN a.perfil='CLIENTE' THEN COALESCE(p.status='ATIVO',false) ELSE true END
                FROM identity_contas a LEFT JOIN identity_clientes_projecao p ON p.cliente_id=a.cliente_id
                WHERE a.login=? AND NOT a.excluida FOR UPDATE OF a
                """)){
                q.setString(1,nome);try(var r=q.executeQuery()){
                    if(!r.next()){hash.verificar(atual,hashDummy);c.commit();return false;}
                    UUID id=r.getObject(1,UUID.class);boolean valida=hash.verificar(atual,r.getString(2));
                    boolean ativa=r.getBoolean(3),bloqueada=r.getBoolean(4),clienteAtivo=r.getBoolean(5);
                    if(!valida||!ativa||bloqueada||!clienteAtivo){
                        if(!valida&&ativa&&!bloqueada)try(var u=c.prepareStatement("UPDATE identity_contas SET falhas=falhas+1,bloqueado_ate=CASE WHEN falhas+1>=5 THEN CURRENT_TIMESTAMP+INTERVAL '15 minutes' ELSE bloqueado_ate END WHERE id=?")){u.setObject(1,id);u.executeUpdate();}
                        c.commit();return false;
                    }
                    try(var u=c.prepareStatement("UPDATE identity_contas SET senha_hash=?,falhas=0,bloqueado_ate=NULL WHERE id=?")){u.setString(1,novoHash);u.setObject(2,id);u.executeUpdate();}
                    try(var u=c.prepareStatement("INSERT INTO identity_trocas_senha(conta_id) VALUES (?)")){u.setObject(1,id);u.executeUpdate();}
                    c.commit();return true;
                }
            }
        }catch(SQLException|RuntimeException ex){c.rollback();throw ex;}}
    }
    public Optional<Identidade> autenticar(String login,char[] senha)throws SQLException{return autenticar(login,senha,false);}
    public Optional<Identidade> autenticarClienteCpf(String cpf,char[] senha)throws SQLException{return autenticar(br.com.dgcar.identity.domain.Cpf.normalizar(cpf),senha,true);}
    private Optional<Identidade> autenticar(String login,char[] senha,boolean somenteCliente)throws SQLException{
        String nome;
        try{nome=normalizar(login);}catch(IllegalArgumentException e){hash.verificar(senha,hashDummy);return Optional.empty();}
        try(var c=db.getConnection()){c.setAutoCommit(false);
            try(var q=c.prepareStatement("""
                SELECT a.id,a.senha_hash,a.perfil,a.cliente_id,a.ativo,
                  COALESCE(a.bloqueado_ate>CURRENT_TIMESTAMP,false),
                  CASE WHEN a.perfil='CLIENTE' THEN COALESCE(p.status='ATIVO',false) ELSE true END
                FROM identity_contas a LEFT JOIN identity_clientes_projecao p ON p.cliente_id=a.cliente_id
                WHERE a.login=? AND NOT a.excluida AND (NOT ?::boolean OR a.perfil='CLIENTE') FOR UPDATE OF a
                """)){
                q.setString(1,nome);q.setBoolean(2,somenteCliente);
                try(var r=q.executeQuery()){
                    if(!r.next()){hash.verificar(senha,hashDummy);c.commit();return Optional.empty();}
                    UUID id=r.getObject(1,UUID.class);String hashArmazenado=r.getString(2);boolean senhaValida=hash.verificar(senha,hashArmazenado);
                    boolean ativa=r.getBoolean(5),bloqueada=r.getBoolean(6),clienteAtivo=r.getBoolean(7);
                    if(!senhaValida||!ativa||bloqueada||!clienteAtivo){
                        if(!senhaValida&&ativa&&!bloqueada)try(var u=c.prepareStatement("UPDATE identity_contas SET falhas=falhas+1,bloqueado_ate=CASE WHEN falhas+1>=5 THEN CURRENT_TIMESTAMP+INTERVAL '15 minutes' ELSE bloqueado_ate END WHERE id=?")){u.setObject(1,id);u.executeUpdate();}
                        c.commit();return Optional.empty();
                    }
                    Perfil perfil=Perfil.valueOf(r.getString(3));Long cliente=(Long)r.getObject(4);
                    if(hash.podeAtualizarLegado(senha,hashArmazenado)){
                        String novoHash=hash.criar(senha);try(var u=c.prepareStatement("UPDATE identity_contas SET falhas=0,bloqueado_ate=NULL,senha_hash=? WHERE id=?")){u.setString(1,novoHash);u.setObject(2,id);u.executeUpdate();}
                    }else try(var u=c.prepareStatement("UPDATE identity_contas SET falhas=0,bloqueado_ate=NULL WHERE id=?")){u.setObject(1,id);u.executeUpdate();}
                    c.commit();return Optional.of(new Identidade(id,perfil,cliente,nome));
                }
            }catch(SQLException|RuntimeException e){c.rollback();throw e;}
        }
    }
    public void aplicarStatus(UUID mensagem,long cliente,StatusCliente status,long versao)throws SQLException{
        Objects.requireNonNull(mensagem);Objects.requireNonNull(status);if(cliente<=0||versao<=0)throw new IllegalArgumentException("Status inválido");
        try(var c=db.getConnection()){c.setAutoCommit(false);
            try{
                bloquearCliente(c,cliente);
                try(var q=c.prepareStatement("INSERT INTO identity_status_inbox(mensagem_id,cliente_id,status,versao) VALUES (?,?,?,?) ON CONFLICT DO NOTHING")){
                    q.setObject(1,mensagem);q.setLong(2,cliente);q.setString(3,status.name());q.setLong(4,versao);
                    if(q.executeUpdate()==0){try(var v=c.prepareStatement("SELECT cliente_id=? AND status=? AND versao=? FROM identity_status_inbox WHERE mensagem_id=?")){
                        v.setLong(1,cliente);v.setString(2,status.name());v.setLong(3,versao);v.setObject(4,mensagem);try(var r=v.executeQuery()){if(!r.next()||!r.getBoolean(1))throw new IllegalArgumentException("Mensagem conflitante");}}
                        c.commit();return;}
                }
                try(var q=c.prepareStatement("""
                    INSERT INTO identity_clientes_projecao(cliente_id,status,versao) VALUES (?,?,?)
                    ON CONFLICT(cliente_id) DO UPDATE SET status=EXCLUDED.status,versao=EXCLUDED.versao
                    WHERE identity_clientes_projecao.versao<EXCLUDED.versao AND identity_clientes_projecao.status<>'EXCLUIDO' RETURNING versao
                    """)){
                    q.setLong(1,cliente);q.setString(2,status.name());q.setLong(3,versao);
                    try(var r=q.executeQuery()){if(!r.next())try(var v=c.prepareStatement("SELECT status,versao FROM identity_clientes_projecao WHERE cliente_id=?")){
                        v.setLong(1,cliente);try(var x=v.executeQuery()){if(!x.next()||(x.getLong(2)==versao&&!x.getString(1).equals(status.name())))throw new IllegalArgumentException("Versão de status conflitante");}
                    }}
                }
                if(status==StatusCliente.EXCLUIDO)try(var q=c.prepareStatement("UPDATE identity_contas SET excluida=true,ativo=false WHERE cliente_id=? AND EXISTS (SELECT 1 FROM identity_clientes_projecao WHERE cliente_id=? AND status='EXCLUIDO' AND versao=?)")){q.setLong(1,cliente);q.setLong(2,cliente);q.setLong(3,versao);q.executeUpdate();}
                c.commit();
            }catch(SQLException|RuntimeException e){c.rollback();throw e;}
        }
    }
    private static void bloquearCliente(java.sql.Connection c,long cliente)throws SQLException{try(var q=c.prepareStatement("SELECT pg_advisory_xact_lock(?)")){q.setLong(1,cliente);q.execute();}}
    private static void verificarClienteNaoExcluido(java.sql.Connection c,long cliente)throws SQLException{
        bloquearCliente(c,cliente);try(var q=c.prepareStatement("SELECT 1 FROM identity_clientes_projecao WHERE cliente_id=? AND status='EXCLUIDO'")){q.setLong(1,cliente);try(var r=q.executeQuery()){if(r.next())throw new IllegalArgumentException("Cliente excluído");}}
    }
    private static String normalizar(String login){
        if(login==null)throw new IllegalArgumentException("Login inválido");String valor=login.trim().toLowerCase(Locale.ROOT);
        if(valor.isEmpty()||valor.length()>120)throw new IllegalArgumentException("Login inválido");return valor;
    }
}
