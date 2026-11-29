-- FIXTURE-RULES: DB_RLS_MISSING, DB_NO_PRIMARY_KEY, DB_FK_NO_INDEX, DB_NULLABLE_KEY_COLUMN, DB_REPEATED_COLUMNS, DB_LIST_IN_COLUMN, DB_EXCESSIVE_GRANT, DB_PLAINTEXT_SENSITIVE_COLUMN
-- T-SQL (SQL Server / Azure SQL). ms_later_migration.sql (same folder) adds a PK, an FK index and a policy.
SET ANSI_NULLS ON;
GO

CREATE TABLE dbo.ms_tenants (
    id          UNIQUEIDENTIFIER NOT NULL CONSTRAINT pk_ms_tenants PRIMARY KEY DEFAULT NEWID(),
    name        NVARCHAR(200) NOT NULL,
    created_at  DATETIME2(2) NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

-- tenant table with a filter predicate: clean
CREATE TABLE [dbo].[ms_orders] (
    [id]        INT IDENTITY(1,1) NOT NULL,
    [tenant_id] UNIQUEIDENTIFIER NOT NULL,
    [total]     DECIMAL(12,2) NOT NULL,
    CONSTRAINT [pk_ms_orders] PRIMARY KEY CLUSTERED ([id]),
    CONSTRAINT [fk_ms_orders_tenant] FOREIGN KEY ([tenant_id]) REFERENCES [dbo].[ms_tenants] ([id])
);
GO
CREATE NONCLUSTERED INDEX ix_ms_orders_tenant ON dbo.ms_orders (tenant_id) INCLUDE (total);
GO

-- tenant table: policy and FK index come from ms_later_migration.sql
CREATE TABLE dbo.ms_shipments (
    id          BIGINT IDENTITY(1,1) PRIMARY KEY,
    tenant_id   UNIQUEIDENTIFIER NOT NULL REFERENCES dbo.ms_tenants(id),
    order_id    INT NULL REFERENCES dbo.ms_orders(id), -- EXPECT: DB_NULLABLE_KEY_COLUMN
    carrier     NVARCHAR(50)
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'ix_ms_shipments_tenant')
    CREATE INDEX ix_ms_shipments_tenant ON dbo.ms_shipments (tenant_id);
GO

-- tenant table with a policy created through dynamic SQL
CREATE TABLE dbo.ms_invoices (
    id          INT IDENTITY PRIMARY KEY,
    tenant_id   UNIQUEIDENTIFIER NOT NULL,
    INDEX ix_ms_invoices_tenant NONCLUSTERED (tenant_id)
);
GO
EXEC sp_executesql N'CREATE SECURITY POLICY rls.pol_ms_invoices
    ADD FILTER PREDICATE rls.fn_tenant(tenant_id) ON dbo.ms_invoices WITH (STATE = ON);';
GO

-- tenant table without a policy while the rest of the schema has one
CREATE TABLE dbo.ms_tickets ( -- EXPECT: DB_RLS_MISSING, DB_NO_PRIMARY_KEY
    tenant_id   UNIQUEIDENTIFIER NULL, -- EXPECT: DB_NULLABLE_KEY_COLUMN
    order_id    INT NOT NULL,
    subject     NVARCHAR(200),
    created_on  DATETIME2, -- EXPECT: DB_NULLABLE_KEY_COLUMN
    CONSTRAINT fk_ms_tickets_order FOREIGN KEY (order_id) REFERENCES dbo.ms_orders(id) -- EXPECT: DB_FK_NO_INDEX
);
GO

-- PK added later by ALTER TABLE ... ADD CONSTRAINT in ms_later_migration.sql
CREATE TABLE dbo.ms_log (
    log_id      BIGINT NOT NULL,
    message     NVARCHAR(MAX)
);
GO
CREATE TABLE #tmp_work (id INT);
GO

CREATE TABLE dbo.ms_customers (
    id              INT IDENTITY(1,1) PRIMARY KEY,
    address1        NVARCHAR(200), -- EXPECT: DB_REPEATED_COLUMNS
    address2        NVARCHAR(200),
    address3        NVARCHAR(200),
    category_list   NVARCHAR(MAX), -- EXPECT: DB_LIST_IN_COLUMN
    tags_json       NVARCHAR(MAX),
    pwd             NVARCHAR(128), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    password_hash   VARBINARY(64),
    credit_card     VARCHAR(20), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    ssn             CHAR(11) ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = cek1, ENCRYPTION_TYPE = DETERMINISTIC, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256'),
    api_secret      NVARCHAR(128), -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
    secret_name     NVARCHAR(128),
    access_token    NVARCHAR(MAX) -- DPAPI protected
);
GO
ALTER TABLE dbo.ms_customers ADD refresh_token NVARCHAR(400) NULL, notes NVARCHAR(MAX) NULL; -- EXPECT: DB_PLAINTEXT_SENSITIVE_COLUMN
GO

GRANT SELECT, INSERT, UPDATE ON dbo.ms_orders TO app_user;
GRANT EXECUTE ON SCHEMA::dbo TO app_user;
GRANT CONTROL ON DATABASE::AppDb TO app_user; -- EXPECT: DB_EXCESSIVE_GRANT
GRANT DELETE ON dbo.ms_orders TO public; -- EXPECT: DB_EXCESSIVE_GRANT
ALTER ROLE db_owner ADD MEMBER [app_user]; -- EXPECT: DB_EXCESSIVE_GRANT
ALTER ROLE db_datareader ADD MEMBER [app_user];
EXEC sp_addrolemember N'db_owner', N'func-app'; -- EXPECT: DB_EXCESSIVE_GRANT
EXEC sp_addrolemember 'db_owner', 'dbo';
GO
