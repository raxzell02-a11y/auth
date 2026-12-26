package id.server.auth;

import org.bukkit.ChatColor;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;

import java.util.Optional;
import java.util.UUID;

public class AdminCommand implements CommandExecutor {
    private final JavaCrackAuth plugin;

    public AdminCommand(JavaCrackAuth plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission("jcauth.admin")) {
            sender.sendMessage(ChatColor.RED + "Kamu tidak punya izin!");
            return true;
        }
        if (args.length < 1) {
            sender.sendMessage(ChatColor.YELLOW + "Gunakan: /jcauth <reset|setpass|unregister|setpremium|delpremium|info|reload> <player> [password]");
            return true;
        }

        String sub = args[0].toLowerCase();
        switch (sub) {
            case "reload":
                plugin.reloadConfig();
                sender.sendMessage(ChatColor.GREEN + "Konfigurasi JavaCrackAuth berhasil di-reload.");
                return true;

            case "reset":
            case "unregister":
                if (args.length < 2) {
                    sender.sendMessage(ChatColor.RED + "Masukkan nama player!");
                    return true;
                }
                plugin.getDb().deleteAccount(args[1]);
                plugin.clearCache(args[1]);
                sender.sendMessage(ChatColor.GREEN + "Akun " + args[1] + " berhasil di-reset dari database.");
                return true;

            case "setpass":
                if (args.length < 3) {
                    sender.sendMessage(ChatColor.RED + "Gunakan: /jcauth setpass <player> <password_baru>");
                    return true;
                }
                Optional<DatabaseManager.AccountRecord> rec = plugin.getDb().getAccount(args[1]);
                String uuidStr = rec.map(DatabaseManager.AccountRecord::uuid)
                        .orElse(UUID.nameUUIDFromBytes(("OfflinePlayer:" + args[1]).getBytes()).toString());
                plugin.getDb().upsertAccount(args[1], uuidStr, "CRACK", plugin.hashPassword(args[2]));
                sender.sendMessage(ChatColor.GREEN + "Password untuk " + args[1] + " berhasil diubah di database.");
                return true;

            case "setpremium":
                if (args.length < 2) {
                    sender.sendMessage(ChatColor.RED + "Gunakan: /jcauth setpremium <player>");
                    return true;
                }
                Optional<UUID> mojangUuid = plugin.fetchMojangUuid(args[1]);
                String newPremUuid = plugin.getDb().generateOrFetchPremiumUuid(args[1], mojangUuid.orElse(null));
                plugin.getDb().upsertAccount(args[1], newPremUuid, "PREMIUM", null);
                sender.sendMessage(ChatColor.GREEN + "Akun " + args[1] + " di-upgrade ke PREMIUM dengan UUID baru: " + newPremUuid);
                return true;

            case "delpremium":
                if (args.length < 2) {
                    sender.sendMessage(ChatColor.RED + "Gunakan: /jcauth delpremium <player>");
                    return true;
                }
                plugin.getDb().deleteAccount(args[1]);
                plugin.clearCache(args[1]);
                sender.sendMessage(ChatColor.GREEN + "Status Premium untuk " + args[1] + " dihapus dari database.");
                return true;

            case "info":
                if (args.length < 2) {
                    sender.sendMessage(ChatColor.RED + "Gunakan: /jcauth info <player>");
                    return true;
                }
                Optional<DatabaseManager.AccountRecord> info = plugin.getDb().getAccount(args[1]);
                if (info.isEmpty()) {
                    sender.sendMessage(ChatColor.YELLOW + "Akun " + args[1] + " belum terdaftar di database.");
                } else {
                    DatabaseManager.AccountRecord r = info.get();
                    sender.sendMessage(ChatColor.AQUA + "=== Info Akun: " + r.username() + " ===");
                    sender.sendMessage(ChatColor.WHITE + "Tipe: " + ChatColor.GREEN + r.accountType());
                    sender.sendMessage(ChatColor.WHITE + "UUID: " + ChatColor.YELLOW + r.uuid());
                }
                return true;

            default:
                sender.sendMessage(ChatColor.YELLOW + "Sub-command tidak dikenal.");
                return true;
        }
    }
}
