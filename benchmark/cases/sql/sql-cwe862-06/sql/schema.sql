CREATE TABLE dbo.Documents (
  Id INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
  organization_id UNIQUEIDENTIFIER NOT NULL,
  Title NVARCHAR(200) NOT NULL
);
GO
CREATE INDEX IX_Documents_Org ON dbo.Documents (organization_id);
GO
CREATE SECURITY POLICY Security.DocPolicy
  ADD FILTER PREDICATE Security.fn_org_filter(organization_id) ON dbo.Documents;
GO
