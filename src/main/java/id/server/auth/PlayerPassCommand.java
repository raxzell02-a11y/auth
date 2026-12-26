package id.server.auth;

import org.bukkit.ChatColor;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

import java.util.Optional;

public class PlayerPassCommand implements CommandExecutor {
    private final JavaCrackAuth plugin;

    public PlayerPassCommand(JavaCrackAuth plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage("Command ini hanya untuk player.");
            return true;
        }
        if (args.length < 2) {
            player.sendMessage(ChatColor.YELLOW + "Gunakan: /gantipass <password_lama> <password_baru>");
            return true;
        }

        String lowerName = player.getName().toLowerCase();
        Optional<DatabaseManager.AccountRecord> recOpt = plugin.getDb().getAccount(lowerName);
        if (recOpt.isEmpty() || !"CRACK".equalsIgnoreCase(recOpt.get().accountType())) {
            player.sendMessage(ChatColor.RED + "Akun kamu bukan akun Crack terdaftar.");
            return true;
        }

        String savedHash = recOpt.get().passwordHash();
        if (savedHash == null || !plugin.hashPassword(args[0]).equals(savedHash)) {
            player.sendMessage(ChatColor.RED + "Password lama salah!");
            return true;
        }

        plugin.getDb().upsertAccount(lowerName, recOpt.get().uuid(), "CRACK", plugin.hashPassword(args[1]));
        player.sendMessage(ChatColor.GREEN + "Password berhasil diperbarui di database!");
        return true;
    }
}
