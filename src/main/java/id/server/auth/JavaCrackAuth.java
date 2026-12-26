package id.server.auth;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.SQLException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class JavaCrackAuth extends JavaPlugin implements Listener {

    private DatabaseManager db;

    private final Set<UUID> pendingLogin = ConcurrentHashMap.newKeySet();
    private final Set<UUID> pendingRegister = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Integer> failedAttempts = new ConcurrentHashMap<>();
    private final Map<UUID, BukkitTask> timeoutTasks = new ConcurrentHashMap<>();

    private final Map<String, Optional<UUID>> mojangCache = new ConcurrentHashMap<>();

    private final AtomicInteger recentJoins = new AtomicInteger(0);
    private boolean antibotMode = false;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        db = new DatabaseManager(this);
        try {
            db.connect();
            getLogger().info("Database terhubung (" + db.getType().toUpperCase() + ").");
        } catch (SQLException e) {
            getLogger().severe("Gagal menghubungkan database: " + e.getMessage());
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        Bukkit.getPluginManager().registerEvents(this, this);
        Objects.requireNonNull(getCommand("jcauth")).setExecutor(new AdminCommand(this));
        Objects.requireNonNull(getCommand("gantipass")).setExecutor(new PlayerPassCommand(this));

        Bukkit.getScheduler().runTaskTimerAsynchronously(this, () -> {
            int joins = recentJoins.getAndSet(0);
            int limit = getConfig().getInt("settings.antibot.max-joins-per-5s", 5);
            antibotMode = joins > limit;
        }, 100L, 100L);

        getLogger().info("JavaCrackAuth v5.0.0 aktif (Standalone SQLite/MySQL, tanpa FastLogin/ProtocolLib).");
    }

    @Override
    public void onDisable() {
        timeoutTasks.values().forEach(BukkitTask::cancel);
        if (db != null) {
            db.close();
        }
    }

    public DatabaseManager getDb() {
        return db;
    }

    public String color(String msg) {
        return ChatColor.translateAlternateColorCodes('&', msg);
    }

    public String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) hex.append(String.format("%02x", b));
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            return password;
        }
    }

    private boolean isBedrock(UUID uuid) {
        return uuid.getMostSignificantBits() == 0L;
    }

    public Optional<UUID> fetchMojangUuid(String username) {
        String lower = username.toLowerCase();
        if (mojangCache.containsKey(lower)) {
            return mojangCache.get(lower);
        }
        if (!getConfig().getBoolean("settings.check-mojang-api", true)) {
            return Optional.empty();
        }
        try {
            URL url = new URL("https://api.mojang.com/users/profiles/minecraft/" + username);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            if (conn.getResponseCode() == 200) {
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = reader.readLine()) != null) sb.append(line);
                    String json = sb.toString();
                    int idx = json.indexOf("\"id\"");
                    if (idx != -1) {
                        int start = json.indexOf('"', idx + 4);
                        int end = json.indexOf('"', start + 1);
                        if (start != -1 && end != -1) {
                            String raw = json.substring(start + 1, end).trim();
                            if (raw.length() == 32) {
                                String formatted = raw.substring(0, 8) + "-"
                                        + raw.substring(8, 12) + "-"
                                        + raw.substring(12, 16) + "-"
                                        + raw.substring(16, 20) + "-"
                                        + raw.substring(20, 32);
                                Optional<UUID> parsed = Optional.of(UUID.fromString(formatted));
                                mojangCache.put(lower, parsed);
                                return parsed;
                            }
                        }
                    }
                }
            }
            mojangCache.put(lower, Optional.empty());
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        String name = event.getName();
        UUID incomingUuid = event.getUniqueId();
        String lowerName = name.toLowerCase();
        String prefix = getConfig().getString("settings.bedrock-prefix", ".");

        if (getConfig().getBoolean("settings.antibot.enabled", true)) {
            recentJoins.incrementAndGet();
            if (antibotMode) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        color(getConfig().getString("messages.kick-antibot")));
                return;
            }
            int minLen = getConfig().getInt("settings.antibot.min-name-length", 3);
            int maxLen = getConfig().getInt("settings.antibot.max-name-length", 16);
            if (name.length() < minLen || name.length() > maxLen) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        color("&cUsername tidak valid."));
                return;
            }
        }

        boolean bedrock = isBedrock(incomingUuid);

        if (!bedrock && name.startsWith(prefix)) {
            event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                    color(getConfig().getString("messages.kick-dot-prefix")));
            return;
        }

        if (bedrock) {
            return;
        }

        Optional<DatabaseManager.AccountRecord> existingOpt = db.getAccount(lowerName);
        boolean isOnlineUuid = (incomingUuid.version() == 4);
        Optional<UUID> mojangUuidOpt = fetchMojangUuid(name);
        boolean autoUpgrade = getConfig().getBoolean("settings.auto-upgrade-premium-uuid", true);
        boolean kickCrackIfPremium = getConfig().getBoolean("settings.kick-crack-if-premium", true);
        boolean autoTrustMojang = getConfig().getBoolean("settings.auto-trust-mojang-name", false);

        if (isOnlineUuid) {
            String newUuid = incomingUuid.toString();
            db.upsertAccount(lowerName, newUuid, "PREMIUM", null);
            return;
        }

        if (existingOpt.isPresent()) {
            DatabaseManager.AccountRecord rec = existingOpt.get();
            if ("PREMIUM".equalsIgnoreCase(rec.accountType())) {
                if (kickCrackIfPremium) {
                    event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                            color(getConfig().getString("messages.kick-premium-taken")));
                }
                return;
            }
            if (autoUpgrade && autoTrustMojang && mojangUuidOpt.isPresent()) {
                String upgradedUuid = db.generateOrFetchPremiumUuid(lowerName, mojangUuidOpt.get());
                db.upsertAccount(lowerName, upgradedUuid, "PREMIUM", null);
                getLogger().info("Akun " + name + " otomatis di-upgrade dari CRACK ke PREMIUM dengan UUID baru: " + upgradedUuid);
            }
        } else if (autoTrustMojang && mojangUuidOpt.isPresent()) {
            String premUuid = db.generateOrFetchPremiumUuid(lowerName, mojangUuidOpt.get());
            db.upsertAccount(lowerName, premUuid, "PREMIUM", null);
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        String name = player.getName();
        UUID uuid = player.getUniqueId();
        String lowerName = name.toLowerCase();

        if (isBedrock(uuid)) {
            player.sendMessage(color("&aSelamat datang, pemain Bedrock! Masuk otomatis tanpa login."));
            return;
        }

        Optional<DatabaseManager.AccountRecord> recOpt = db.getAccount(lowerName);
        if (uuid.version() == 4 || (recOpt.isPresent() && "PREMIUM".equalsIgnoreCase(recOpt.get().accountType()))) {
            player.sendMessage(color("&aSelamat datang! Akun Java Premium terverifikasi di database (" + db.getType().toUpperCase() + ")."));
            return;
        }

        boolean registered = recOpt.isPresent() && recOpt.get().passwordHash() != null;
        if (registered) {
            pendingLogin.add(uuid);
            player.sendTitle(color("&e&lLOGIN"), color("&fKetik password kamu langsung di chat"), 10, 200, 20);
            player.sendMessage(color("&e[Auth] &fSilakan ketik &apassword &fkamu langsung di kolom chat (tanpa /login)."));
        } else {
            pendingRegister.add(uuid);
            player.sendTitle(color("&b&lREGISTER"), color("&fKetik password baru di chat"), 10, 200, 20);
            player.sendMessage(color("&b[Auth] &fAkun baru! Ketik &apassword baru &flangsung di kolom chat untuk mendaftar."));
        }

        int timeoutSec = getConfig().getInt("settings.login-timeout-seconds", 120);
        BukkitTask task = Bukkit.getScheduler().runTaskLater(this, () -> {
            if (player.isOnline() && (pendingLogin.contains(uuid) || pendingRegister.contains(uuid))) {
                player.kickPlayer(color(getConfig().getString("messages.kick-timeout")));
            }
        }, timeoutSec * 20L);
        timeoutTasks.put(uuid, task);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncPlayerChatEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        String lowerName = player.getName().toLowerCase();

        if (pendingRegister.contains(uuid)) {
            event.setCancelled(true);
            String password = event.getMessage().trim();
            if (password.length() < 4) {
                player.sendMessage(color("&c[Auth] Password minimal 4 karakter! Ketik ulang di chat:"));
                return;
            }
            db.upsertAccount(lowerName, uuid.toString(), "CRACK", hashPassword(password));
            pendingRegister.remove(uuid);
            cancelTimeout(uuid);
            Bukkit.getScheduler().runTask(this, () -> {
                player.resetTitle();
                player.sendMessage(color("&a[Auth] Registrasi berhasil disimpan ke database! Selamat bermain."));
            });
            return;
        }

        if (pendingLogin.contains(uuid)) {
            event.setCancelled(true);
            String input = event.getMessage().trim();
            Optional<DatabaseManager.AccountRecord> recOpt = db.getAccount(lowerName);
            String savedHash = recOpt.map(DatabaseManager.AccountRecord::passwordHash).orElse("");

            if (savedHash != null && hashPassword(input).equals(savedHash)) {
                pendingLogin.remove(uuid);
                failedAttempts.remove(uuid);
                cancelTimeout(uuid);
                Bukkit.getScheduler().runTask(this, () -> {
                    player.resetTitle();
                    player.sendMessage(color("&a[Auth] Login berhasil! Selamat bermain."));
                });
            } else {
                int attempts = failedAttempts.getOrDefault(uuid, 0) + 1;
                failedAttempts.put(uuid, attempts);
                int max = getConfig().getInt("settings.max-attempts", 3);

                if (attempts >= max) {
                    Bukkit.getScheduler().runTask(this, () ->
                            player.kickPlayer(color(getConfig().getString("messages.kick-wrong-pass"))));
                } else {
                    player.sendMessage(color("&c[Auth] Password salah! Sisa percobaan: " + (max - attempts)));
                }
            }
        }
    }

    @EventHandler
    public void onMove(PlayerMoveEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        if (pendingLogin.contains(uuid) || pendingRegister.contains(uuid)) {
            if (event.getFrom().getX() != event.getTo().getX() || event.getFrom().getZ() != event.getTo().getZ()) {
                event.setTo(event.getFrom());
            }
        }
    }

    @EventHandler
    public void onCommand(PlayerCommandPreprocessEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        if (pendingLogin.contains(uuid) || pendingRegister.contains(uuid)) {
            event.setCancelled(true);
            event.getPlayer().sendMessage(color("&c[Auth] Ketik password kamu langsung di chat terlebih dahulu!"));
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        pendingLogin.remove(uuid);
        pendingRegister.remove(uuid);
        failedAttempts.remove(uuid);
        cancelTimeout(uuid);
    }

    private void cancelTimeout(UUID uuid) {
        BukkitTask task = timeoutTasks.remove(uuid);
        if (task != null) task.cancel();
    }

    public void clearCache(String username) {
        mojangCache.remove(username.toLowerCase());
    }
}
