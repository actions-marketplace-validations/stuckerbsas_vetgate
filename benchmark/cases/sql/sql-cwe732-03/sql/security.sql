CREATE USER app_svc FOR LOGIN app_svc;
GO
EXEC sp_addrolemember 'db_owner', 'app_svc';
GO
