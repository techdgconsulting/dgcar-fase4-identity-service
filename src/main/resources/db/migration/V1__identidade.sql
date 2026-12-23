CREATE TABLE identity_clientes_projecao (
    cliente_id BIGINT PRIMARY KEY CHECK (cliente_id > 0),
    status VARCHAR(15) NOT NULL CHECK (status IN ('ATIVO','INATIVO')),
    versao BIGINT NOT NULL CHECK (versao > 0)
);
CREATE TABLE identity_status_inbox (
    mensagem_id UUID PRIMARY KEY,
    cliente_id BIGINT NOT NULL CHECK (cliente_id > 0),
    status VARCHAR(15) NOT NULL CHECK (status IN ('ATIVO','INATIVO')),
    versao BIGINT NOT NULL CHECK (versao > 0),
    recebido_em TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE identity_contas (
    id UUID PRIMARY KEY,
    login VARCHAR(120) NOT NULL UNIQUE CHECK (login = lower(login) AND length(trim(login)) > 0),
    senha_hash TEXT NOT NULL,
    perfil VARCHAR(15) NOT NULL CHECK (perfil IN ('ATENDENTE','MECANICO','GESTOR','CLIENTE')),
    cliente_id BIGINT CHECK (cliente_id > 0),
    ativo BOOLEAN NOT NULL DEFAULT true,
    falhas INTEGER NOT NULL DEFAULT 0 CHECK (falhas >= 0),
    bloqueado_ate TIMESTAMPTZ,
    CHECK ((perfil = 'CLIENTE') = (cliente_id IS NOT NULL))
);
CREATE UNIQUE INDEX identity_conta_cliente_unico ON identity_contas(cliente_id) WHERE cliente_id IS NOT NULL;
