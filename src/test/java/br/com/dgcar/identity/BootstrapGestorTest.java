package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.*;

import br.com.dgcar.identity.adapter.IdentidadeRepository;
import br.com.dgcar.identity.domain.Perfil;
import br.com.dgcar.identity.security.HashSenha;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
class BootstrapGestorTest {
    @Container static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Test void criaPrimeiroGestorSomenteComConfirmacaoEApagaSenhasDaMemoria() throws Exception {
        dataSource();
        var senha = "gestor-local-seguro".toCharArray();
        var confirmacao = "gestor-local-seguro".toCharArray();
        var terminal = new TerminalFake(senha, confirmacao);

        BootstrapGestor.executar(new String[0], terminal, ambiente());

        assertEquals("Primeiro gestor criado.", terminal.saida.toString());
        assertTrue(zerado(senha));
        assertTrue(zerado(confirmacao));
        var dataSource = dataSource();
        assertTrue(new IdentidadeRepository(dataSource, new HashSenha())
                .autenticar("gestor-inicial", "gestor-local-seguro".toCharArray()).isPresent());
    }

    @Test void rejeitaArgumentosTerminalAusenteConfiguracaoAusenteESenhasDiferentes() {
        var terminal = new TerminalFake("senha-valida-123".toCharArray(), "senha-valida-123".toCharArray());
        assertThrows(IllegalArgumentException.class,
                () -> BootstrapGestor.executar(new String[]{"--qualquer"}, terminal, ambiente()));
        assertThrows(IllegalStateException.class,
                () -> BootstrapGestor.executar(new String[0], null, ambiente()));
        assertThrows(IllegalArgumentException.class,
                () -> BootstrapGestor.executar(new String[0], terminal, Map.of()));

        var senha = "senha-valida-123".toCharArray();
        var confirmacao = "senha-divergente-123".toCharArray();
        assertThrows(IllegalArgumentException.class,
                () -> BootstrapGestor.executar(new String[0], new TerminalFake(senha, confirmacao), ambiente()));
        assertTrue(zerado(senha));
        assertTrue(zerado(confirmacao));
    }

    private static Map<String, String> ambiente() {
        return Map.of("IDENTITY_JDBC_URL", postgres.getJdbcUrl(),
                "IDENTITY_DB_USER", postgres.getUsername(),
                "IDENTITY_DB_PASSWORD", postgres.getPassword());
    }

    private static PGSimpleDataSource dataSource() {
        var source = new PGSimpleDataSource();
        source.setURL(postgres.getJdbcUrl());
        source.setUser(postgres.getUsername());
        source.setPassword(postgres.getPassword());
        Flyway.configure().dataSource(source).load().migrate();
        return source;
    }

    private static boolean zerado(char[] value) {
        for (char c : value) if (c != '\0') return false;
        return true;
    }

    private static final class TerminalFake implements BootstrapGestor.Terminal {
        private final char[] senha;
        private final char[] confirmacao;
        private final StringBuilder saida = new StringBuilder();

        private TerminalFake(char[] senha, char[] confirmacao) {
            this.senha = senha;
            this.confirmacao = confirmacao;
        }

        public String readLine(String prompt) { return "gestor-inicial"; }
        public char[] readPassword(String prompt) {
            return prompt.startsWith("Confirme") ? confirmacao : senha;
        }
        public void printf(String format, Object... args) { saida.append(String.format(format, args).trim()); }
    }
}
