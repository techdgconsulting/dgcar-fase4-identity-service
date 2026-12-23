ALTER TABLE identity_provisionamentos
    ADD COLUMN origem VARCHAR(20) NOT NULL DEFAULT 'NOVA' CHECK (origem IN ('NOVA','LEGADO_BCRYPT'));
