package pl.kodari.authspawn;

import org.bukkit.*;
import org.bukkit.command.*;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.*;
import org.bukkit.event.block.*;
import org.bukkit.event.entity.*;
import org.bukkit.event.inventory.*;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.lang.reflect.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public final class AuthSpawn extends JavaPlugin implements Listener, CommandExecutor, TabCompleter {
    private static final String P = "§8[§bAuthSpawn§8] §7";
    private static final int ROUNDS = 160000;
    private final SecureRandom rng = new SecureRandom();
    private final Set<UUID> logged = ConcurrentHashMap.newKeySet();
    private final Map<UUID,Long> deadlines = new ConcurrentHashMap<>();
    private File accounts;
    private Location authSpawn, lobby;
    private BukkitTask fastLoginTask;

    public void onEnable() {
        saveDefaultConfig();
        accounts = new File(getDataFolder(), "accounts");
        if (!accounts.exists()) accounts.mkdirs();
        authSpawn = loadLoc("auth-spawn"); lobby = loadLoc("lobby");
        for (String n : List.of("register","login","spawn","lobbyset")) {
            PluginCommand c = getCommand(n);
            if (c != null) { c.setExecutor(this); c.setTabCompleter(this); }
        }
        Bukkit.getPluginManager().registerEvents(this, this);
        Bukkit.getOnlinePlayers().forEach(this::startAuth);
        fastLoginTask = Bukkit.getScheduler().runTaskTimer(this, this::installFastLoginHook, 1L, 20L);
        Bukkit.getScheduler().runTaskTimer(this, () -> {
            long now = System.currentTimeMillis();
            for (Player p : Bukkit.getOnlinePlayers()) {
                Long end = deadlines.get(p.getUniqueId());
                if (end != null && now >= end) {
                    deadlines.remove(p.getUniqueId());
                    p.kickPlayer(P + "§cPrzekroczono czas logowania.");
                }
            }
        }, 20L, 20L);
        getLogger().info("AuthSpawn 2.0.0 enabled.");
    }
    public void onDisable() { if (fastLoginTask != null) fastLoginTask.cancel(); }

    private Location loadLoc(String key) {
        String w = getConfig().getString(key + ".world");
        if (w == null || Bukkit.getWorld(w) == null) return null;
        return new Location(Bukkit.getWorld(w), getConfig().getDouble(key+".x"),
            getConfig().getDouble(key+".y"), getConfig().getDouble(key+".z"),
            (float)getConfig().getDouble(key+".yaw"), (float)getConfig().getDouble(key+".pitch"));
    }
    private void saveLoc(String key, Location l) {
        getConfig().set(key+".world", l.getWorld().getName()); getConfig().set(key+".x", l.getX());
        getConfig().set(key+".y", l.getY()); getConfig().set(key+".z", l.getZ());
        getConfig().set(key+".yaw", l.getYaw()); getConfig().set(key+".pitch", l.getPitch()); saveConfig();
    }
    private File file(String name) { return new File(accounts, name.toLowerCase(Locale.ROOT)+".yml"); }
    private boolean exists(String name) { return file(name).isFile(); }
    private void startAuth(Player p) {
        logged.remove(p.getUniqueId());
        deadlines.put(p.getUniqueId(), System.currentTimeMillis()+Math.max(10,getConfig().getLong("login-timeout-seconds",60))*1000L);
        if (authSpawn != null) p.teleport(authSpawn);
        p.sendMessage(P+(exists(p.getName()) ? "Zaloguj się: /login <hasło>" : "Zarejestruj konto: /register <hasło> <powtórz>"));
    }
    @EventHandler public void join(PlayerJoinEvent e) { startAuth(e.getPlayer()); }
    @EventHandler public void quit(PlayerQuitEvent e) { logged.remove(e.getPlayer().getUniqueId()); deadlines.remove(e.getPlayer().getUniqueId()); }
    private byte[] hash(String pass, byte[] salt, int rounds) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pass.toCharArray(), salt, rounds, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    private synchronized boolean registerAccount(String name, String pass) throws Exception {
        File f=file(name); if (f.exists()) return false;
        byte[] salt=new byte[16]; rng.nextBytes(salt);
        YamlConfiguration y=new YamlConfiguration();
        y.set("salt",Base64.getEncoder().encodeToString(salt));
        y.set("hash",Base64.getEncoder().encodeToString(hash(pass,salt,ROUNDS)));
        y.set("iterations",ROUNDS); y.save(f); return true;
    }
    private boolean verify(String name,String pass) throws Exception {
        YamlConfiguration y=YamlConfiguration.loadConfiguration(file(name));
        byte[] salt=Base64.getDecoder().decode(y.getString("salt",""));
        byte[] expected=Base64.getDecoder().decode(y.getString("hash",""));
        return MessageDigest.isEqual(expected,hash(pass,salt,y.getInt("iterations",ROUNDS)));
    }
    private boolean valid(String p) { return p.length()>=8 && p.length()<=64 && !p.contains(" "); }
    private void finish(Player p) {
        logged.add(p.getUniqueId()); deadlines.remove(p.getUniqueId());
        p.sendMessage(P+"§aZalogowano pomyślnie.");
        if (getConfig().getBoolean("teleport-to-lobby",true) && lobby!=null) p.teleport(lobby);
    }
    private boolean locked(Player p) { return getConfig().getBoolean("lock-unverified-players",true) && !logged.contains(p.getUniqueId()); }

    public boolean onCommand(CommandSender s, Command c, String label, String[] a) {
        String n=c.getName().toLowerCase(Locale.ROOT);
        if (n.equals("spawn") || n.equals("lobbyset")) {
            if (!(s instanceof Player p)) { s.sendMessage("Komenda tylko dla gracza."); return true; }
            if (!p.hasPermission("authspawn.admin")) { p.sendMessage(P+"§cBrak uprawnień."); return true; }
            if (n.equals("spawn") && (a.length!=1 || !a[0].equalsIgnoreCase("register"))) { p.sendMessage(P+"Użycie: /spawn register"); return true; }
            if (n.equals("spawn")) { authSpawn=p.getLocation().clone(); saveLoc("auth-spawn",authSpawn); }
            else { lobby=p.getLocation().clone(); saveLoc("lobby",lobby); }
            p.sendMessage(P+"§aZapisano pozycję."); return true;
        }
        if (!(s instanceof Player p)) { s.sendMessage("Komenda tylko dla gracza."); return true; }
        if (logged.contains(p.getUniqueId())) { p.sendMessage(P+"Już jesteś zalogowany."); return true; }
        try {
            if (n.equals("register")) {
                if (a.length!=2) { p.sendMessage(P+"Użycie: /register <hasło> <powtórz>"); return true; }
                if (exists(p.getName())) { p.sendMessage(P+"Konto już istnieje. Użyj /login."); return true; }
                if (!valid(a[0])) { p.sendMessage(P+"Hasło musi mieć 8–64 znaki i nie może zawierać spacji."); return true; }
                if (!a[0].equals(a[1])) { p.sendMessage(P+"Hasła nie są identyczne."); return true; }
                registerAccount(p.getName(),a[0]); finish(p);
            } else if (n.equals("login")) {
                if (a.length!=1) { p.sendMessage(P+"Użycie: /login <hasło>"); return true; }
                if (!exists(p.getName()) || !verify(p.getName(),a[0])) { p.sendMessage(P+"Nieprawidłowe hasło."); return true; }
                finish(p);
            }
        } catch (Exception ex) { getLogger().severe("Account error: "+ex.getMessage()); p.sendMessage(P+"§cBłąd konta."); }
        return true;
    }
    public List<String> onTabComplete(CommandSender s,Command c,String a,String[] args) {
        return c.getName().equalsIgnoreCase("spawn") && args.length==1 ? List.of("register") : Collections.emptyList();
    }

    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void move(PlayerMoveEvent e) {
        if (locked(e.getPlayer()) && e.getTo()!=null &&
            (e.getFrom().getBlockX()!=e.getTo().getBlockX() || e.getFrom().getBlockY()!=e.getTo().getBlockY() || e.getFrom().getBlockZ()!=e.getTo().getBlockZ())) e.setTo(e.getFrom());
    }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void chat(AsyncPlayerChatEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void command(PlayerCommandPreprocessEvent e) {
        if (!locked(e.getPlayer())) return;
        String m=e.getMessage().toLowerCase(Locale.ROOT).split(" ")[0];
        if (!Set.of("/login","/l","/register","/reg").contains(m)) { e.setCancelled(true); e.getPlayer().sendMessage(P+"Dostępne są tylko /login i /register."); }
    }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void breakBlock(BlockBreakEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void place(BlockPlaceEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void interact(PlayerInteractEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void interactEntity(PlayerInteractEntityEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void drop(PlayerDropItemEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void swap(PlayerSwapHandItemsEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void consume(PlayerItemConsumeEvent e) { if (locked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void invOpen(InventoryOpenEvent e) { if (e.getPlayer() instanceof Player p && locked(p)) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void invClick(InventoryClickEvent e) { if (e.getWhoClicked() instanceof Player p && locked(p)) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void invDrag(InventoryDragEvent e) { if (e.getWhoClicked() instanceof Player p && locked(p)) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void pickup(EntityPickupItemEvent e) { if (e.getEntity() instanceof Player p && locked(p)) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void food(FoodLevelChangeEvent e) { if (e.getEntity() instanceof Player p && locked(p)) e.setCancelled(true); }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void damage(EntityDamageEvent e) { if (e.getEntity() instanceof Player p && locked(p)) e.setCancelled(true); }

    private void installFastLoginHook() {
        org.bukkit.plugin.Plugin fl=Bukkit.getPluginManager().getPlugin("FastLogin");
        if (fl==null || !fl.isEnabled()) return;
        try {
            Object core=fl.getClass().getMethod("getCore").invoke(fl);
            ClassLoader loader=fl.getClass().getClassLoader();
            Class<?> api=Class.forName("com.github.games647.fastlogin.core.hooks.AuthPlugin",true,loader);
            Method get=core.getClass().getMethod("getAuthPluginHook");
            if (get.invoke(core)!=null) { fastLoginTask.cancel(); getLogger().warning("FastLogin ma już ustawiony hook; AuthSpawn nie nadpisuje go."); return; }
            Object proxy=Proxy.newProxyInstance(api.getClassLoader(),new Class<?>[]{api},(o,m,a)->{
                switch(m.getName()) {
                    case "isRegistered": return exists((String)a[0]);
                    case "forceLogin": Player p=(Player)a[0]; if (!p.isOnline() || !exists(p.getName())) return false; finish(p); return true;
                    case "forceRegister": Player q=(Player)a[0]; if (!q.isOnline()) return false;
                        if (!exists(q.getName())) registerAccount(q.getName(),randomPassword());
                        finish(q); return true;
                    case "toString": return "AuthSpawnFastLoginHook";
                    case "hashCode": return System.identityHashCode(o);
                    case "equals": return o==a[0];
                    default: return null;
                }
            });
            core.getClass().getMethod("setAuthPluginHook",api).invoke(core,proxy);
            getLogger().info("FastLogin hook zarejestrowany."); fastLoginTask.cancel();
        } catch (ClassNotFoundException | NoSuchMethodException ex) {
            getLogger().warning("Nieobsługiwane API FastLogin: "+ex.getMessage()); fastLoginTask.cancel();
        } catch (Exception ex) { getLogger().warning("FastLogin hook error: "+ex.getMessage()); }
    }
    private String randomPassword() { byte[] b=new byte[24]; rng.nextBytes(b); return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
}
