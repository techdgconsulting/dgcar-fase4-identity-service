CREATE TABLE identity_provisionamentos (
    conta_id UUID PRIMARY KEY REFERENCES identity_contas(id),
    responsavel_id UUID NOT NULL REFERENCES identity_contas(id),
    criado_em TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
