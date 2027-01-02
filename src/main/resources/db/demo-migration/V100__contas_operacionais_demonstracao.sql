-- Massa unica de usuarios sinteticos, habilitada somente em homologacao.
-- Hashes BCrypt mantidos para reproduzir a massa de demonstracao da Fase 3.
INSERT INTO identity_contas (id, login, senha_hash, perfil)
VALUES
    ('00000000-0000-4000-8000-000000000031', 'atendente1', '$2a$10$bfASOicSWcwGNT9vTrzbpeVWjlsB5NmXR4xbf4oRJqiyfMa.e1ZEK', 'ATENDENTE'),
    ('00000000-0000-4000-8000-000000000032', 'mecanico1',  '$2a$10$bfASOicSWcwGNT9vTrzbpeVWjlsB5NmXR4xbf4oRJqiyfMa.e1ZEK', 'MECANICO'),
    ('00000000-0000-4000-8000-000000000033', 'gestor1',    '$2a$10$bfASOicSWcwGNT9vTrzbpeVWjlsB5NmXR4xbf4oRJqiyfMa.e1ZEK', 'GESTOR')
ON CONFLICT (login) WHERE NOT excluida DO NOTHING;
