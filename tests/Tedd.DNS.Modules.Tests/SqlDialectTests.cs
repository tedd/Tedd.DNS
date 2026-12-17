using Tedd.DNS.Modules.MySql;
using Tedd.DNS.Modules.PostgreSql;
using Tedd.DNS.Modules.Sql;
using Tedd.DNS.Modules.Sqlite;
using Tedd.DNS.Modules.SqlServer;

namespace Tedd.DNS.Modules.Tests;

/// <summary>
/// The exact SQL text of each dialect: the statements that create the tables, the upserts, the multi-row inserts, and a
/// limited select. The tests need no database, so they also protect the dialects whose database is not available.
/// </summary>
[TestClass]
public sealed class SqlDialectTests
{
    /// <summary>The statements of a dialect.</summary>
    private static List<string> Render(SqlDialect dialect)
    {
        List<string> statements = [];
        foreach (SqlTable table in SqlIoModule.Schema) statements.AddRange(dialect.CreateTable(table));
        statements.Add(dialect.Upsert("dns_config", [], ["k", "v"], [new("k", SqlColumnType.Name)], 1));
        statements.Add(dialect.Upsert("dns_script", [], ["name", "code", "enabled", "sort_order", "read_only", "modified"], [new("name", SqlColumnType.Name)], 1));
        statements.Add(dialect.Upsert("dns_kv", ["store_id"], ["k", "v"], [new("store_id", SqlColumnType.Int64), new("k", SqlColumnType.Name)], 2));
        statements.Add(dialect.Upsert("dns_cache", ["version"], ["store_id", "k", "stored_at", "expires_at", "v"], [new("store_id", SqlColumnType.Int64), new("k", SqlColumnType.BinaryKey)], 1));
        statements.Add(dialect.InsertRows("dns_kv", ["store_id"], ["k", "v"], 2));
        statements.Add(dialect.InsertRows("dns_list", ["store_id"], ["v"], 2));
        statements.Add(dialect.Limit(dialect.Format("SELECT [id], [written_at] FROM [dns_querylog] WHERE [written_at] >= @after AND ([written_at] > @after OR [id] > @id) ORDER BY [written_at], [id]"), 64));
        return statements;
    }

    /// <param name="expected">One statement for each line.</param>
    private static void AssertStatements(string expected, SqlDialect dialect)
    {
        string[] expectedStatements = expected.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        List<string> statements = Render(dialect);
        for (int i = 0; i < Math.Min(expectedStatements.Length, statements.Count); i++)
            Assert.AreEqual(expectedStatements[i], statements[i], $"Statement {i + 1}.");
        Assert.HasCount(expectedStatements.Length, statements);
    }

    [TestMethod]
    public void Sqlite_Statements() => AssertStatements("""
        CREATE TABLE IF NOT EXISTS "dns_config" ("k" TEXT NOT NULL, "v" TEXT NOT NULL, CONSTRAINT "pk_dns_config" PRIMARY KEY ("k"))
        CREATE TABLE IF NOT EXISTS "dns_script" ("name" TEXT NOT NULL, "code" TEXT NOT NULL, "enabled" INTEGER NOT NULL, "sort_order" INTEGER NOT NULL, "read_only" INTEGER NOT NULL, "modified" INTEGER NOT NULL, CONSTRAINT "pk_dns_script" PRIMARY KEY ("name"))
        CREATE TABLE IF NOT EXISTS "dns_store" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "name" TEXT NOT NULL)
        CREATE UNIQUE INDEX IF NOT EXISTS "ux_dns_store_name" ON "dns_store" ("name")
        CREATE TABLE IF NOT EXISTS "dns_kv" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "store_id" INTEGER NOT NULL, "k" TEXT NOT NULL, "v" TEXT NOT NULL)
        CREATE UNIQUE INDEX IF NOT EXISTS "ux_dns_kv" ON "dns_kv" ("store_id", "k")
        CREATE TABLE IF NOT EXISTS "dns_list" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "store_id" INTEGER NOT NULL, "v" TEXT NOT NULL)
        CREATE INDEX IF NOT EXISTS "ix_dns_list" ON "dns_list" ("store_id", "id")
        CREATE TABLE IF NOT EXISTS "dns_sync" ("name" TEXT NOT NULL, "version" INTEGER NOT NULL, CONSTRAINT "pk_dns_sync" PRIMARY KEY ("name"))
        CREATE TABLE IF NOT EXISTS "dns_cache" ("store_id" INTEGER NOT NULL, "k" BLOB NOT NULL, "stored_at" INTEGER NOT NULL, "expires_at" INTEGER NOT NULL, "v" BLOB NOT NULL, "version" INTEGER NOT NULL, CONSTRAINT "pk_dns_cache" PRIMARY KEY ("store_id", "k"))
        CREATE INDEX IF NOT EXISTS "ix_dns_cache_version" ON "dns_cache" ("version")
        CREATE INDEX IF NOT EXISTS "ix_dns_cache_expires" ON "dns_cache" ("expires_at")
        CREATE TABLE IF NOT EXISTS "dns_querylog" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "written_at" INTEGER NOT NULL, "records" INTEGER NOT NULL, "data" BLOB NOT NULL)
        CREATE INDEX IF NOT EXISTS "ix_dns_querylog" ON "dns_querylog" ("written_at")
        INSERT INTO "dns_config" ("k", "v") VALUES (@k0, @v0) ON CONFLICT ("k") DO UPDATE SET "v" = excluded."v"
        INSERT INTO "dns_script" ("name", "code", "enabled", "sort_order", "read_only", "modified") VALUES (@name0, @code0, @enabled0, @sort_order0, @read_only0, @modified0) ON CONFLICT ("name") DO UPDATE SET "code" = excluded."code", "enabled" = excluded."enabled", "sort_order" = excluded."sort_order", "read_only" = excluded."read_only", "modified" = excluded."modified"
        INSERT INTO "dns_kv" ("store_id", "k", "v") VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1) ON CONFLICT ("store_id", "k") DO UPDATE SET "v" = excluded."v"
        INSERT INTO "dns_cache" ("version", "store_id", "k", "stored_at", "expires_at", "v") VALUES (@version, @store_id0, @k0, @stored_at0, @expires_at0, @v0) ON CONFLICT ("store_id", "k") DO UPDATE SET "version" = excluded."version", "stored_at" = excluded."stored_at", "expires_at" = excluded."expires_at", "v" = excluded."v"
        INSERT INTO "dns_kv" ("store_id", "k", "v") VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1)
        INSERT INTO "dns_list" ("store_id", "v") VALUES (@store_id, @v0), (@store_id, @v1)
        SELECT "id", "written_at" FROM "dns_querylog" WHERE "written_at" >= @after AND ("written_at" > @after OR "id" > @id) ORDER BY "written_at", "id" LIMIT 64
        """, SqliteDialect.Instance);

    [TestMethod]
    public void SqlServer_Statements() => AssertStatements("""
        IF OBJECT_ID(N'[dns_config]', N'U') IS NULL CREATE TABLE [dns_config] ([k] NVARCHAR(400) COLLATE Latin1_General_100_BIN2 NOT NULL, [v] NVARCHAR(MAX) NOT NULL, CONSTRAINT [pk_dns_config] PRIMARY KEY ([k]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_script]', N'U') IS NULL CREATE TABLE [dns_script] ([name] NVARCHAR(128) COLLATE Latin1_General_100_BIN2 NOT NULL, [code] NVARCHAR(MAX) NOT NULL, [enabled] BIT NOT NULL, [sort_order] INT NOT NULL, [read_only] BIT NOT NULL, [modified] BIGINT NOT NULL, CONSTRAINT [pk_dns_script] PRIMARY KEY ([name]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_store]', N'U') IS NULL CREATE TABLE [dns_store] ([id] BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY WITH (DATA_COMPRESSION = PAGE), [name] NVARCHAR(128) COLLATE Latin1_General_100_BIN2 NOT NULL, CONSTRAINT [ux_dns_store_name] UNIQUE NONCLUSTERED ([name]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_kv]', N'U') IS NULL CREATE TABLE [dns_kv] ([id] BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY WITH (DATA_COMPRESSION = PAGE), [store_id] BIGINT NOT NULL, [k] NVARCHAR(400) COLLATE Latin1_General_100_BIN2 NOT NULL, [v] NVARCHAR(MAX) NOT NULL, CONSTRAINT [ux_dns_kv] UNIQUE NONCLUSTERED ([store_id], [k]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_list]', N'U') IS NULL CREATE TABLE [dns_list] ([id] BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY WITH (DATA_COMPRESSION = PAGE), [store_id] BIGINT NOT NULL, [v] NVARCHAR(MAX) COLLATE Latin1_General_100_BIN2 NOT NULL, INDEX [ix_dns_list] NONCLUSTERED ([store_id], [id]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_sync]', N'U') IS NULL CREATE TABLE [dns_sync] ([name] NVARCHAR(140) COLLATE Latin1_General_100_BIN2 NOT NULL, [version] BIGINT NOT NULL, CONSTRAINT [pk_dns_sync] PRIMARY KEY ([name]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_cache]', N'U') IS NULL CREATE TABLE [dns_cache] ([store_id] BIGINT NOT NULL, [k] VARBINARY(400) NOT NULL, [stored_at] BIGINT NOT NULL, [expires_at] BIGINT NOT NULL, [v] VARBINARY(MAX) NOT NULL, [version] BIGINT NOT NULL, CONSTRAINT [pk_dns_cache] PRIMARY KEY ([store_id], [k]) WITH (DATA_COMPRESSION = PAGE), INDEX [ix_dns_cache_version] NONCLUSTERED ([version]) WITH (DATA_COMPRESSION = PAGE), INDEX [ix_dns_cache_expires] NONCLUSTERED ([expires_at]) WITH (DATA_COMPRESSION = PAGE))
        IF OBJECT_ID(N'[dns_querylog]', N'U') IS NULL CREATE TABLE [dns_querylog] ([id] BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY WITH (DATA_COMPRESSION = PAGE), [written_at] BIGINT NOT NULL, [records] INT NOT NULL, [data] VARBINARY(MAX) NOT NULL, INDEX [ix_dns_querylog] NONCLUSTERED ([written_at]) WITH (DATA_COMPRESSION = PAGE))
        MERGE [dns_config] WITH (HOLDLOCK) AS t USING (VALUES (@k0, @v0)) AS s ([k], [v]) ON t.[k] = s.[k] COLLATE Latin1_General_100_BIN2 WHEN MATCHED THEN UPDATE SET t.[v] = s.[v] WHEN NOT MATCHED THEN INSERT ([k], [v]) VALUES (s.[k], s.[v]);
        MERGE [dns_script] WITH (HOLDLOCK) AS t USING (VALUES (@name0, @code0, @enabled0, @sort_order0, @read_only0, @modified0)) AS s ([name], [code], [enabled], [sort_order], [read_only], [modified]) ON t.[name] = s.[name] COLLATE Latin1_General_100_BIN2 WHEN MATCHED THEN UPDATE SET t.[code] = s.[code], t.[enabled] = s.[enabled], t.[sort_order] = s.[sort_order], t.[read_only] = s.[read_only], t.[modified] = s.[modified] WHEN NOT MATCHED THEN INSERT ([name], [code], [enabled], [sort_order], [read_only], [modified]) VALUES (s.[name], s.[code], s.[enabled], s.[sort_order], s.[read_only], s.[modified]);
        MERGE [dns_kv] WITH (HOLDLOCK) AS t USING (VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1)) AS s ([store_id], [k], [v]) ON t.[store_id] = s.[store_id] AND t.[k] = s.[k] COLLATE Latin1_General_100_BIN2 WHEN MATCHED THEN UPDATE SET t.[v] = s.[v] WHEN NOT MATCHED THEN INSERT ([store_id], [k], [v]) VALUES (s.[store_id], s.[k], s.[v]);
        MERGE [dns_cache] WITH (HOLDLOCK) AS t USING (VALUES (@version, @store_id0, @k0, @stored_at0, @expires_at0, @v0)) AS s ([version], [store_id], [k], [stored_at], [expires_at], [v]) ON t.[store_id] = s.[store_id] AND t.[k] = s.[k] WHEN MATCHED THEN UPDATE SET t.[version] = s.[version], t.[stored_at] = s.[stored_at], t.[expires_at] = s.[expires_at], t.[v] = s.[v] WHEN NOT MATCHED THEN INSERT ([version], [store_id], [k], [stored_at], [expires_at], [v]) VALUES (s.[version], s.[store_id], s.[k], s.[stored_at], s.[expires_at], s.[v]);
        INSERT INTO [dns_kv] ([store_id], [k], [v]) SELECT s.[store_id], s.[k], s.[v] FROM (VALUES (0, @store_id, @k0, @v0), (1, @store_id, @k1, @v1)) AS s ([n], [store_id], [k], [v]) ORDER BY s.[n]
        INSERT INTO [dns_list] ([store_id], [v]) SELECT s.[store_id], s.[v] FROM (VALUES (0, @store_id, @v0), (1, @store_id, @v1)) AS s ([n], [store_id], [v]) ORDER BY s.[n]
        SELECT TOP (64) [id], [written_at] FROM [dns_querylog] WHERE [written_at] >= @after AND ([written_at] > @after OR [id] > @id) ORDER BY [written_at], [id]
        """, SqlServerDialect.Instance);

    [TestMethod]
    public void MySql_Statements() => AssertStatements("""
        CREATE TABLE IF NOT EXISTS `dns_config` (`k` VARCHAR(400) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, `v` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, CONSTRAINT `pk_dns_config` PRIMARY KEY (`k`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_script` (`name` VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, `code` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, `enabled` TINYINT(1) NOT NULL, `sort_order` INT NOT NULL, `read_only` TINYINT(1) NOT NULL, `modified` BIGINT NOT NULL, CONSTRAINT `pk_dns_script` PRIMARY KEY (`name`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_store` (`id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, `name` VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, UNIQUE KEY `ux_dns_store_name` (`name`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_kv` (`id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, `store_id` BIGINT NOT NULL, `k` VARCHAR(400) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, `v` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, UNIQUE KEY `ux_dns_kv` (`store_id`, `k`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_list` (`id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, `store_id` BIGINT NOT NULL, `v` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, KEY `ix_dns_list` (`store_id`, `id`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_sync` (`name` VARCHAR(140) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, `version` BIGINT NOT NULL, CONSTRAINT `pk_dns_sync` PRIMARY KEY (`name`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_cache` (`store_id` BIGINT NOT NULL, `k` VARBINARY(400) NOT NULL, `stored_at` BIGINT NOT NULL, `expires_at` BIGINT NOT NULL, `v` LONGBLOB NOT NULL, `version` BIGINT NOT NULL, CONSTRAINT `pk_dns_cache` PRIMARY KEY (`store_id`, `k`), KEY `ix_dns_cache_version` (`version`), KEY `ix_dns_cache_expires` (`expires_at`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        CREATE TABLE IF NOT EXISTS `dns_querylog` (`id` BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, `written_at` BIGINT NOT NULL, `records` INT NOT NULL, `data` LONGBLOB NOT NULL, KEY `ix_dns_querylog` (`written_at`)) ENGINE=InnoDB ROW_FORMAT=COMPRESSED
        INSERT INTO `dns_config` (`k`, `v`) VALUES (@k0, @v0) ON DUPLICATE KEY UPDATE `v` = VALUES(`v`)
        INSERT INTO `dns_script` (`name`, `code`, `enabled`, `sort_order`, `read_only`, `modified`) VALUES (@name0, @code0, @enabled0, @sort_order0, @read_only0, @modified0) ON DUPLICATE KEY UPDATE `code` = VALUES(`code`), `enabled` = VALUES(`enabled`), `sort_order` = VALUES(`sort_order`), `read_only` = VALUES(`read_only`), `modified` = VALUES(`modified`)
        INSERT INTO `dns_kv` (`store_id`, `k`, `v`) VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1) ON DUPLICATE KEY UPDATE `v` = VALUES(`v`)
        INSERT INTO `dns_cache` (`version`, `store_id`, `k`, `stored_at`, `expires_at`, `v`) VALUES (@version, @store_id0, @k0, @stored_at0, @expires_at0, @v0) ON DUPLICATE KEY UPDATE `version` = VALUES(`version`), `stored_at` = VALUES(`stored_at`), `expires_at` = VALUES(`expires_at`), `v` = VALUES(`v`)
        INSERT INTO `dns_kv` (`store_id`, `k`, `v`) VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1)
        INSERT INTO `dns_list` (`store_id`, `v`) VALUES (@store_id, @v0), (@store_id, @v1)
        SELECT `id`, `written_at` FROM `dns_querylog` WHERE `written_at` >= @after AND (`written_at` > @after OR `id` > @id) ORDER BY `written_at`, `id` LIMIT 64
        """, MySqlDialect.Instance);

    [TestMethod]
    public void PostgreSql_Statements() => AssertStatements("""
        CREATE TABLE IF NOT EXISTS "dns_config" ("k" VARCHAR(400) COLLATE "C" NOT NULL, "v" TEXT NOT NULL, CONSTRAINT "pk_dns_config" PRIMARY KEY ("k"))
        CREATE TABLE IF NOT EXISTS "dns_script" ("name" VARCHAR(128) COLLATE "C" NOT NULL, "code" TEXT NOT NULL, "enabled" BOOLEAN NOT NULL, "sort_order" INTEGER NOT NULL, "read_only" BOOLEAN NOT NULL, "modified" BIGINT NOT NULL, CONSTRAINT "pk_dns_script" PRIMARY KEY ("name"))
        CREATE TABLE IF NOT EXISTS "dns_store" ("id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, "name" VARCHAR(128) COLLATE "C" NOT NULL)
        CREATE UNIQUE INDEX IF NOT EXISTS "ux_dns_store_name" ON "dns_store" ("name")
        CREATE TABLE IF NOT EXISTS "dns_kv" ("id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, "store_id" BIGINT NOT NULL, "k" VARCHAR(400) COLLATE "C" NOT NULL, "v" TEXT NOT NULL)
        CREATE UNIQUE INDEX IF NOT EXISTS "ux_dns_kv" ON "dns_kv" ("store_id", "k")
        CREATE TABLE IF NOT EXISTS "dns_list" ("id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, "store_id" BIGINT NOT NULL, "v" TEXT COLLATE "C" NOT NULL)
        CREATE INDEX IF NOT EXISTS "ix_dns_list" ON "dns_list" ("store_id", "id")
        CREATE TABLE IF NOT EXISTS "dns_sync" ("name" VARCHAR(140) COLLATE "C" NOT NULL, "version" BIGINT NOT NULL, CONSTRAINT "pk_dns_sync" PRIMARY KEY ("name"))
        CREATE TABLE IF NOT EXISTS "dns_cache" ("store_id" BIGINT NOT NULL, "k" BYTEA NOT NULL, "stored_at" BIGINT NOT NULL, "expires_at" BIGINT NOT NULL, "v" BYTEA NOT NULL, "version" BIGINT NOT NULL, CONSTRAINT "pk_dns_cache" PRIMARY KEY ("store_id", "k"))
        CREATE INDEX IF NOT EXISTS "ix_dns_cache_version" ON "dns_cache" ("version")
        CREATE INDEX IF NOT EXISTS "ix_dns_cache_expires" ON "dns_cache" ("expires_at")
        CREATE TABLE IF NOT EXISTS "dns_querylog" ("id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, "written_at" BIGINT NOT NULL, "records" INTEGER NOT NULL, "data" BYTEA NOT NULL)
        CREATE INDEX IF NOT EXISTS "ix_dns_querylog" ON "dns_querylog" ("written_at")
        INSERT INTO "dns_config" ("k", "v") VALUES (@k0, @v0) ON CONFLICT ("k") DO UPDATE SET "v" = excluded."v"
        INSERT INTO "dns_script" ("name", "code", "enabled", "sort_order", "read_only", "modified") VALUES (@name0, @code0, @enabled0, @sort_order0, @read_only0, @modified0) ON CONFLICT ("name") DO UPDATE SET "code" = excluded."code", "enabled" = excluded."enabled", "sort_order" = excluded."sort_order", "read_only" = excluded."read_only", "modified" = excluded."modified"
        INSERT INTO "dns_kv" ("store_id", "k", "v") VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1) ON CONFLICT ("store_id", "k") DO UPDATE SET "v" = excluded."v"
        INSERT INTO "dns_cache" ("version", "store_id", "k", "stored_at", "expires_at", "v") VALUES (@version, @store_id0, @k0, @stored_at0, @expires_at0, @v0) ON CONFLICT ("store_id", "k") DO UPDATE SET "version" = excluded."version", "stored_at" = excluded."stored_at", "expires_at" = excluded."expires_at", "v" = excluded."v"
        INSERT INTO "dns_kv" ("store_id", "k", "v") VALUES (@store_id, @k0, @v0), (@store_id, @k1, @v1)
        INSERT INTO "dns_list" ("store_id", "v") VALUES (@store_id, @v0), (@store_id, @v1)
        SELECT "id", "written_at" FROM "dns_querylog" WHERE "written_at" >= @after AND ("written_at" > @after OR "id" > @id) ORDER BY "written_at", "id" LIMIT 64
        """, PostgreSqlDialect.Instance);

    [TestMethod]
    public void Format_ReplacesIdentifiersAndParameters()
    {
        Assert.AreEqual("SELECT `v` FROM `dns_kv` WHERE `store` = @store AND `k` = @k", MySqlDialect.Instance.Format("SELECT [v] FROM [dns_kv] WHERE [store] = @store AND [k] = @k"));
        Assert.AreEqual("k17", SqlDialect.RowParameter("k", 17));
    }

    [TestMethod]
    public void Limits_FitTheDatabases()
    {
        // SQL Server permits 2100 parameters, SQLite 999 before version 3.32, and the PostgreSQL and MySQL protocols 65535.
        Assert.IsLessThanOrEqualTo(2100, SqlServerDialect.Instance.MaxParameters);
        Assert.IsLessThanOrEqualTo(999, SqliteDialect.Instance.MaxParameters);
        Assert.IsLessThanOrEqualTo(65535, PostgreSqlDialect.Instance.MaxParameters);
        Assert.IsLessThanOrEqualTo(65535, MySqlDialect.Instance.MaxParameters);

        Assert.IsTrue(SqlServerDialect.Instance.IgnoresTrailingSpaces);
        Assert.IsTrue(MySqlDialect.Instance.IgnoresTrailingSpaces);
        Assert.IsFalse(PostgreSqlDialect.Instance.IgnoresTrailingSpaces);
        Assert.IsFalse(SqliteDialect.Instance.IgnoresTrailingSpaces);
        Assert.IsFalse(PostgreSqlDialect.Instance.AcceptsNulCharacter);
    }

    [TestMethod]
    public void Maintenance_And_Compression_Statements_PerDialect()
    {
        IReadOnlyList<SqlTable> tables = SqlIoModule.Schema;

        // SQLite: WAL checkpoint, VACUUM, optimize, WAL checkpoint. No table compression.
        CollectionAssert.AreEqual(
            new[] { "PRAGMA wal_checkpoint(TRUNCATE)", "VACUUM", "PRAGMA optimize", "PRAGMA wal_checkpoint(TRUNCATE)" },
            SqliteDialect.Instance.Maintenance(tables).ToArray());
        Assert.IsEmpty(SqliteDialect.Instance.EnsureCompression(tables));

        // SQL Server: REBUILD WITH (DATA_COMPRESSION = PAGE) + UPDATE STATISTICS per table, and conditional compression upgrade.
        IReadOnlyList<string> sqlServerMaint = SqlServerDialect.Instance.Maintenance(tables);
        Assert.HasCount(tables.Count * 2, sqlServerMaint);
        Assert.AreEqual("ALTER INDEX ALL ON [dns_config] REBUILD WITH (DATA_COMPRESSION = PAGE)", sqlServerMaint[0]);
        Assert.AreEqual("UPDATE STATISTICS [dns_config]", sqlServerMaint[1]);
        IReadOnlyList<string> sqlServerComp = SqlServerDialect.Instance.EnsureCompression(tables);
        Assert.HasCount(tables.Count, sqlServerComp);
        Assert.AreEqual("IF EXISTS (SELECT 1 FROM sys.partitions WHERE object_id = OBJECT_ID(N'[dns_config]', N'U') AND data_compression = 0) ALTER INDEX ALL ON [dns_config] REBUILD WITH (DATA_COMPRESSION = PAGE)", sqlServerComp[0]);

        // MySQL: OPTIMIZE TABLE per table.
        IReadOnlyList<string> mysqlMaint = MySqlDialect.Instance.Maintenance(tables);
        Assert.HasCount(tables.Count, mysqlMaint);
        Assert.AreEqual("OPTIMIZE TABLE `dns_config`", mysqlMaint[0]);
        Assert.AreEqual("OPTIMIZE TABLE `dns_querylog`", mysqlMaint[^1]);

        // PostgreSQL: VACUUM (ANALYZE) + REINDEX TABLE per table.
        IReadOnlyList<string> pgMaint = PostgreSqlDialect.Instance.Maintenance(tables);
        Assert.HasCount(tables.Count * 2, pgMaint);
        Assert.AreEqual("VACUUM (ANALYZE) \"dns_config\"", pgMaint[0]);
        Assert.AreEqual("REINDEX TABLE \"dns_config\"", pgMaint[1]);
    }
}
