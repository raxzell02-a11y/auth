package id.server.auth;

import java.io.File;
import java.sql.*;
import java.util.Optional;
import java.util.UUID;

public class DatabaseManager {

    private final JavaCrackAuth plugin;
    private Connection connection;
    private final String type;

    public DatabaseManager(JavaCrackAuth plugin) {
        this.plugin = plugin;
        this.type = plugin.getConfig().getString("database.type", "sqlite").toLowerCase();
    }

    public synchronized void connect() throws SQLException {
        if (connection != null && !connection.isClosed()) {
            return;
        }
        if ("mysql".equals(type)) {
            String host = plugin.getConfig().getString("database.mysql.host", "localhost");
            int port = plugin.getConfig().getInt("database.mysql.port", 3306);
            String db = plugin.getConfig().getString("database.mysql.database", "javrock_auth");
            String user = plugin.getConfig().getString("database.mysql.username", "root");
            String pass = plugin.getConfig().getString("database.mysql.password", "");
            boolean ssl = plugin.getConfig().getBoolean("database.mysql.use-ssl", false);
            String url = "jdbc:mysql://" + host + ":" + port + "/" + db
                    + "?useSSL=" + ssl + "&autoReconnect=true&characterEncoding=utf8";
            connection = DriverManager.getConnection(url, user, pass);
        } else {
            File dbFile = new File(plugin.getDataFolder(),
                    plugin.getConfig().getString("database.sqlite.file", "database.db"));
            if (!dbFile.getParentFile().exists()) {
                dbFile.getParentFile().mkdirs();
            }
            connection = DriverManager.getConnection("jdbc:sqlite:" + dbFile.getAbsolutePath());
        }
        createTables();
    }

    public synchronized Connection getConnection() throws SQLException {
        if (connection == null || connection.isClosed()) {
            connect();
        }
        return connection;
    }

    private void createTables() throws SQLException {
        String sql = "CREATE TABLE IF NOT EXISTS auth_accounts ("
                + "username VARCHAR(32) PRIMARY KEY,"
                + "uuid VARCHAR(36) NOT NULL,"
                + "account_type VARCHAR(16) NOT NULL,"
                + "password_hash VARCHAR(128),"
                + "created_at BIGINT NOT NULL,"
                + "updated_at BIGINT NOT NULL"
                + ")";
        try (Statement stmt = connection.createStatement()) {
            stmt.execute(sql);
        }
    }

    public synchronized void close() {
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
            }
        } catch (SQLException ignored) {
        }
    }

    public record AccountRecord(String username, String uuid, String accountType, String passwordHash) {}

    public synchronized Optional<AccountRecord> getAccount(String username) {
        String lower = username.toLowerCase();
        String sql = "SELECT username, uuid, account_type, password_hash FROM auth_accounts WHERE username = ?";
        try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
            ps.setString(1, lower);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(new AccountRecord(
                            rs.getString("username"),
                            rs.getString("uuid"),
                            rs.getString("account_type"),
                            rs.getString("password_hash")
                    ));
                }
            }
        } catch (SQLException e) {
            plugin.getLogger().warning("DB getAccount error: " + e.getMessage());
        }
        return Optional.empty();
    }

    public synchronized void upsertAccount(String username, String uuid, String accountType, String passwordHash) {
        String lower = username.toLowerCase();
        long now = System.currentTimeMillis();
        if ("mysql".equals(type)) {
            String sql = "INSERT INTO auth_accounts (username, uuid, account_type, password_hash, created_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?) "
                    + "ON DUPLICATE KEY UPDATE "
                    + "uuid = VALUES(uuid), "
                    + "account_type = VALUES(account_type), "
                    + "password_hash = VALUES(password_hash), "
                    + "updated_at = VALUES(updated_at)";
            try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
                ps.setString(1, lower);
                ps.setString(2, uuid);
                ps.setString(3, accountType);
                ps.setString(4, passwordHash);
                ps.setLong(5, now);
                ps.setLong(6, now);
                ps.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().warning("DB upsertAccount error: " + e.getMessage());
            }
        } else {
            String sql = "INSERT INTO auth_accounts (username, uuid, account_type, password_hash, created_at, updated_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?) "
                    + "ON CONFLICT(username) DO UPDATE SET "
                    + "uuid = excluded.uuid, "
                    + "account_type = excluded.account_type, "
                    + "password_hash = excluded.password_hash, "
                    + "updated_at = excluded.updated_at";
            try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
                ps.setString(1, lower);
                ps.setString(2, uuid);
                ps.setString(3, accountType);
                ps.setString(4, passwordHash);
                ps.setLong(5, now);
                ps.setLong(6, now);
                ps.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().warning("DB upsertAccount error: " + e.getMessage());
            }
        }
    }

    public synchronized void deleteAccount(String username) {
        String lower = username.toLowerCase();
        String sql = "DELETE FROM auth_accounts WHERE username = ?";
        try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
            ps.setString(1, lower);
            ps.executeUpdate();
        } catch (SQLException e) {
            plugin.getLogger().warning("DB deleteAccount error: " + e.getMessage());
        }
    }

    public synchronized String generateOrFetchPremiumUuid(String username, UUID mojangUuid) {
        if (mojangUuid != null) {
            return mojangUuid.toString();
        }
        return UUID.randomUUID().toString();
    }

    public String getType() {
        return type;
    }
}
