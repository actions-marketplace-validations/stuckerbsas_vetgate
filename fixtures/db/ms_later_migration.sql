-- Context for mssql_fixture.sql: a later migration that fixes tables created there.
ALTER TABLE dbo.ms_log ADD CONSTRAINT pk_ms_log PRIMARY KEY CLUSTERED (log_id);
GO
CREATE NONCLUSTERED INDEX ix_ms_shipments_order ON [dbo].[ms_shipments] ([order_id] ASC);
GO
CREATE SECURITY POLICY rls.pol_tenant
    ADD FILTER PREDICATE rls.fn_tenant(tenant_id) ON dbo.ms_orders,
    ADD BLOCK PREDICATE rls.fn_tenant(tenant_id) ON dbo.ms_orders,
    ADD FILTER PREDICATE rls.fn_tenant(tenant_id) ON dbo.ms_shipments
    WITH (STATE = ON);
GO
