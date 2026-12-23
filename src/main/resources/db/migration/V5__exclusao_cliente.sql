ALTER TABLE identity_clientes_projecao DROP CONSTRAINT identity_clientes_projecao_status_check;
ALTER TABLE identity_clientes_projecao ADD CONSTRAINT identity_clientes_projecao_status_check CHECK (status IN ('ATIVO','INATIVO','EXCLUIDO'));
ALTER TABLE identity_status_inbox DROP CONSTRAINT identity_status_inbox_status_check;
ALTER TABLE identity_status_inbox ADD CONSTRAINT identity_status_inbox_status_check CHECK (status IN ('ATIVO','INATIVO','EXCLUIDO'));
ALTER TABLE identity_contas ADD COLUMN excluida BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE identity_contas DROP CONSTRAINT identity_contas_login_key;
CREATE UNIQUE INDEX identity_contas_login_disponivel ON identity_contas(login) WHERE NOT excluida;
