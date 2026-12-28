using Linux_Monitor_API.Services.Auth;
using Microsoft.Data.Sqlite;

namespace Linux_Monitor_API.Services.Database;

/// <summary>
/// Couche SQLite locale sécurisée ($DATA_DIR/monitor.db, chmod 600, mode WAL).
/// </summary>
public class SqliteDb
{
    public string DbPath { get; }
    private readonly string _connectionString;
    private readonly object _initLock = new();

    public SqliteDb()
    {
        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (string.IsNullOrWhiteSpace(dataDir))
            dataDir = Path.Combine(AppContext.BaseDirectory, "data");

        Directory.CreateDirectory(dataDir);
        AuthService.TrySetRestrictiveDirPermissions(dataDir);

        DbPath = Path.Combine(dataDir, "monitor.db");
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 5
        }.ToString();

        InitializeSchema();
    }

    public SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;";
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void InitializeSchema()
    {
        lock (_initLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS metrics_history (
    ts INTEGER PRIMARY KEY,
    cpu REAL NOT NULL,
    mem REAL NOT NULL,
    disk REAL NOT NULL,
    net_rx REAL NOT NULL,
    net_tx REAL NOT NULL,
    load1 REAL NOT NULL,
    temp REAL NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    ip TEXT NOT NULL,
    details TEXT NOT NULL,
    success INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_cat_ts ON audit_logs(category, ts DESC);

CREATE TABLE IF NOT EXISTS panel_sessions (
    sid TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    device_label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_panel_sessions_active ON panel_sessions(revoked, expires_at);

CREATE TABLE IF NOT EXISTS panel_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'viewer',
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'system',
    last_login_at INTEGER NULL
);

CREATE INDEX IF NOT EXISTS idx_panel_users_username ON panel_users(username);

CREATE TABLE IF NOT EXISTS ops_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    author TEXT NOT NULL,
    author_role TEXT NOT NULL DEFAULT 'admin',
    category TEXT NOT NULL DEFAULT 'note',
    message TEXT NOT NULL,
    synced_discord INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ops_notes_ts ON ops_notes(ts DESC);
";
            cmd.ExecuteNonQuery();

            EnsureRestrictivePermissions();
        }
    }

    public void EnsureRestrictivePermissions()
    {
        if (File.Exists(DbPath))
            AuthService.TrySetRestrictiveFilePermissions(DbPath);
        if (File.Exists(DbPath + "-wal"))
            AuthService.TrySetRestrictiveFilePermissions(DbPath + "-wal");
        if (File.Exists(DbPath + "-shm"))
            AuthService.TrySetRestrictiveFilePermissions(DbPath + "-shm");
    }
}
