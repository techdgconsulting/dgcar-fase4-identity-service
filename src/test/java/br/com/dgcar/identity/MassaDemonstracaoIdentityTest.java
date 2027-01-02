package br.com.dgcar.identity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
class MassaDemonstracaoIdentityTest {
    @Container static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine");

    @Test void incluiMassaFase3SomenteQuandoHabilitada() throws Exception {
        var db = new PGSimpleDataSource();
        db.setURL(postgres.getJdbcUrl());
        db.setUser(postgres.getUsername());
        db.setPassword(postgres.getPassword());

        assertFalse(java.util.Arrays.asList(IdentityApplication.flywayLocations(Map.of())).contains("classpath:db/demo-migration"));
        Flyway.configure().dataSource(db).locations(IdentityApplication.flywayLocations(Map.of("IDENTITY_DEMO_SEED_ENABLED", "true"))).load().migrate();

        var repository = new IdentidadeRepository(db, new HashSenha());
        var gestor = repository.autenticar("gestor1", "senha123".toCharArray()).orElseThrow();
        var atendente = repository.autenticar("atendente1", "senha123".toCharArray()).orElseThrow();
        var mecanico = repository.autenticar("mecanico1", "senha123".toCharArray()).orElseThrow();
        assertEquals(Perfil.GESTOR, gestor.perfil());
        assertEquals(Perfil.ATENDENTE, atendente.perfil());
        assertEquals(Perfil.MECANICO, mecanico.perfil());
        assertTrue(gestor.clienteId() == null && atendente.clienteId() == null && mecanico.clienteId() == null);
    }
}
