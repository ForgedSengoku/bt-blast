import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.regex.*;

public class BtHelper {
    private static final int BOND_NONE = 10;
    private static final int BOND_BONDING = 11;
    private static final int BOND_BONDED = 12;
    private static final int PROFILE_A2DP = 2;
    private static final int PROFILE_HID_HOST = 4;
    private static final int PROFILE_LE_AUDIO = 22;
    private static final int CONNECTION_POLICY_FORBIDDEN = 0;

    private static final int STREAM_MUSIC = 3;
    private static final int KEYCODE_MEDIA_PLAY = 126;
    private static final int KEYCODE_MEDIA_PAUSE = 127;

    private static final int STATE_NONE = 0;
    private static final int STATE_STOPPED = 1;
    private static final int STATE_PAUSED = 2;
    private static final int STATE_PLAYING = 3;
    private static final int STATE_BUFFERING = 6;

    private static final int FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES = 1;
    private static final int FLAG_RETRIEVE_INTERACTIVE_WINDOWS = 0x40;
    private static final int TYPE_WINDOW_STATE_CHANGED = 0x20;
    private static final int TYPE_WINDOW_CONTENT_CHANGED = 0x800;
    private static final int ACTION_CLICK = 16;
    private static final int SOURCE_TOUCHSCREEN = 0x1002;

    private static final int MAJOR_COMPUTER = 0x0100;
    private static final int MAJOR_PHONE = 0x0200;
    private static final int MAJOR_NETWORKING = 0x0300;
    private static final int MAJOR_AUDIO_VIDEO = 0x0400;
    private static final int MAJOR_PERIPHERAL = 0x0500;
    private static final int MAJOR_IMAGING = 0x0600;
    private static final int MAJOR_WEARABLE = 0x0700;
    private static final int MAJOR_TOY = 0x0800;
    private static final int MAJOR_HEALTH = 0x0900;
    private static final int MAJOR_UNCATEGORIZED = 0x1F00;

    private static final int BT_CLASS_PROFILE_HEADSET = 0;
    private static final int BT_CLASS_PROFILE_A2DP = 1;
    private static final int BT_CLASS_PROFILE_HID = 3;

    private static final Set<Integer> ALLOWED_AUDIO_CLASSES = new HashSet<Integer>(Arrays.asList(
        0x0404, // AUDIO_VIDEO_WEARABLE_HEADSET (earbuds/headset icon)
        0x0408, // AUDIO_VIDEO_HANDSFREE (headset/earbud icon)
        0x0414, // AUDIO_VIDEO_LOUDSPEAKER (speaker icon)
        0x0418, // AUDIO_VIDEO_HEADPHONES (headphones icon)
        0x041C, // AUDIO_VIDEO_PORTABLE_AUDIO (speaker/audio icon)
        0x0420, // AUDIO_VIDEO_CAR_AUDIO (car audio icon)
        0x0428  // AUDIO_VIDEO_HIFI_AUDIO (Hi-Fi/speaker icon)
    ));

    private static final Set<Integer> BT_AUDIO_DEVICE_TYPES = new HashSet<Integer>(Arrays.asList(
        8,  // AudioDeviceInfo.TYPE_BLUETOOTH_A2DP
        23, // AudioDeviceInfo.TYPE_HEARING_AID
        26, // AudioDeviceInfo.TYPE_BLE_HEADSET
        27, // AudioDeviceInfo.TYPE_BLE_SPEAKER
        30  // AudioDeviceInfo.TYPE_BLE_BROADCAST
    ));

    private static final Pattern MAC_PATTERN = Pattern.compile("\\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\\b");
    private static final Pattern REDACTED_MAC_SUFFIX_PATTERN = Pattern.compile("(?i)xx:xx:xx:xx:([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})");
    private static final Pattern SHIM_RECORD_PATTERN = Pattern.compile("shim::legacy::record\\s+\\d+\\s+(?i)xx:xx:xx:xx:([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})\\s+\\S+\\s+cod:([0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9A-Fa-f]+).*?name:\"([^\"]*)\"");
    private static final Pattern DUMPSYS_ADDR_PATTERN = Pattern.compile("(?:address|addr)=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
    private static final ConcurrentHashMap<String, Set<String>> knownMacsBySuffix = new ConcurrentHashMap<String, Set<String>>();
    private static volatile boolean legacyLogSeeded = false;

    private static final Pattern NAME_PATTERN = Pattern.compile("Remote device name is:\\s*(.+?)\\s+type\\s*=\\s*\\d+\\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
    private static final Pattern HYPER_ALT_NAME_PATTERN = Pattern.compile("(?:deviceName|devName|mName|name)\\s*[:=]\\s*(?:\"([^\"]*)\"|([^,;\\r\\n\\]]+?)(?=\\s+(?:mac|addr|address|type|cod|rssi|bond)\\s*[:=]|[,;\\r\\n\\]]|$))");
    private static final Set<String> loggedNoAudioMacs = ConcurrentHashMap.newKeySet();
    private static final ConcurrentHashMap<String, String> lastDiscoveredNames = new ConcurrentHashMap<String, String>();
    private static final Pattern BOUNDS_PATTERN = Pattern.compile("bounds=\"\\[([0-9]+),([0-9]+)\\]\\[([0-9]+),([0-9]+)\\]\"");
    private static final Pattern BT_DEV_ROUTING_PATTERN = Pattern.compile("bt_a2dp|ble_headset|ble_speaker|ble_broadcast|hearing_aid", Pattern.CASE_INSENSITIVE);
    private static final Pattern BT_NAME_DUMP_PATTERN = Pattern.compile("mBluetoothName=([^\\r\\n]+)");
    private static final Pattern BLOCKED_NAME_PATTERN = Pattern.compile(
        "keyboard|keybd|\\bkbd\\b|mouse|trackpad|touchpad|numpad|gamepad|game\\s*pad|controller|joystick|joy-?con|dualshock|dualsense|xbox|wireless\\s+controller|pro\\s+controller|gamesir|8bitdo|backbone|razer\\s*kishi|ipega|mocute|flydigi|hori|nintendo|\\bswitch\\b|\\bps[45]\\b|\\bds[45]\\b|stylus|presenter|remote|printer|scanner|laptop|macbook|iphone|ipad|\\bwatch\\b|(^|[^a-zA-Z0-9])hid([^a-zA-Z0-9]|$)",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern HID_KW_PATTERN = BLOCKED_NAME_PATTERN;
    private static final Pattern SAFE_VOL_TEXT_PATTERN = Pattern.compile(
        "high volume|loud|hearing|safe level|safe volume|listen at high|damage your hearing|raise volume|raise above|above safe|volume warning|recommended level|sound dose|turn up the volume|\\bear(s|drum)?\\b",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SAFE_VOL_POS_BTN_PATTERN = Pattern.compile(
        "^(yes|raise|ok|okay|allow|turn up|continue|confirm|agree|raise volume|yes,? raise|turn up anyway|raise anyway)$",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern PAIR_BTN_PATTERN = Pattern.compile(
        "^(pair|pair & connect|pair &amp; connect|allow|ok|connect)$",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern CANCEL_BTN_PATTERN = Pattern.compile(
        "^(cancel|deny|decline|dismiss)$",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DENY_PERM_BTN_PATTERN = Pattern.compile(
        "^(don['\u2019]t allow|deny|no|decline)$",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern PERM_MSG_PATTERN = Pattern.compile(
        "don['\u2019]t allow|access your messages|access to messages|access your contacts|contacts and call history",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern PAIR_DIALOG_TEXT_PATTERN = Pattern.compile(
        "pair with|bluetooth pairing|confirm pairing|want to pair|pair & connect|pair &amp; connect",
        Pattern.CASE_INSENSITIVE
    );

    private static final int BLACKLIST_FAIL_THRESHOLD = 1;

    private static volatile boolean running = true;
    private static volatile boolean isHyperOs = false;
    private static volatile boolean pinCancelled = false;
    private static volatile boolean hidCancelled = false;
    private static volatile boolean pairingActive = false;
    private static volatile long volumeWarnHuntUntil = 0L;
    private static volatile DialogWatcher activeWatcher = null;

    private static Object attrSrc;
    private static Object adapter;
    private static Object a2dpProxy;
    private static Object hidProxy;
    private static Object audioService;
    private static Object sessionManager;
    private static Object mediaAudioAttrs;
    private static Class<?> baCls;
    private static Class<?> bdCls;
    private static Class<?> keyEventCls;
    private static Class<?> systemClockCls;
    private static Class<?> motionEventCls;
    private static Class<?> rectCls;

    // Permanent (session-lifetime, RAM-only) blacklist for HID / gamepad / controller / blocked peripherals
    private static final Set<String> permanentBlocked = ConcurrentHashMap.newKeySet();
    // Temporary TTL (RAM-only) blacklist for transient audio failures / PIN prompts
    private static final ConcurrentHashMap<String, Long> blacklistUntil = new ConcurrentHashMap<String, Long>();
    private static final ConcurrentHashMap<String, Integer> failCounts = new ConcurrentHashMap<String, Integer>();

    private static void log(String msg) {
        System.out.println(msg);
        System.out.flush();
    }

    private static void runWithMainLooper(final Runnable work) {
        if (isHyperOs) {
            // Preserve direct main-thread execution on HyperOS 3 / MIUI (no Looper hijack needed)
            work.run();
            return;
        }
        Thread worker = new Thread("BtHelperWorker") {
            public void run() {
                try {
                    work.run();
                    System.exit(0);
                } catch (Throwable t) {
                    t.printStackTrace(System.err);
                    System.exit(1);
                }
            }
        };
        worker.start();
        try {
            Class.forName("android.os.Looper").getMethod("loop").invoke(null);
        } catch (Throwable t) {
            t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        final String cmd = args.length > 0 ? args[0] : "scan-and-connect";
        try {
            initAndroid();
            if ("vol-get".equals(cmd)) {
                cmdVolGet();
            } else if ("vol-max".equals(cmd)) {
                cmdVolSet(-1);
            } else if ("vol-zero".equals(cmd)) {
                cmdVolSet(0);
            } else if ("list".equals(cmd)) {
                final long scanMs = args.length > 1 ? Long.parseLong(args[1]) : 4000L;
                runWithMainLooper(new Runnable() {
                    public void run() {
                        try { cmdList(scanMs); } catch (Throwable t) { throw new RuntimeException(t); }
                    }
                });
            } else if ("scan-and-connect".equals(cmd)) {
                final long scanMs = args.length > 1 ? Long.parseLong(args[1]) : 4000L;
                final Set<String> blacklist = parseBlacklist(args.length > 2 ? args[2] : "");
                runWithMainLooper(new Runnable() {
                    public void run() {
                        try { cmdScanAndConnect(scanMs, blacklist); } catch (Throwable t) { throw new RuntimeException(t); }
                    }
                });
            } else if ("disconnect-hid".equals(cmd)) {
                cmdDisconnectHid(Arrays.copyOfRange(args, 1, args.length));
            } else if ("stop".equals(cmd)) {
                cmdStop();
            } else if ("daemon".equals(cmd)) {
                final long scanMs = args.length > 1 ? parseLongOr(args[1], 4000L) : 4000L;
                final long blTtlSec = args.length > 2 ? parseLongOr(args[2], 30L) : 30L;
                final String devHint = args.length > 3 ? args[3] : "Unknown";
                final String fgHint = args.length > 4 ? args[4] : "";
                boolean watchStdinTmp = false;
                for (int i = 5; i < args.length; i++) {
                    if ("--watch-stdin".equals(args[i])) watchStdinTmp = true;
                }
                final boolean watchStdin = watchStdinTmp;
                runWithMainLooper(new Runnable() {
                    public void run() {
                        try {
                            cmdDaemon(scanMs, Math.max(1L, blTtlSec) * 1000L, devHint, fgHint, watchStdin);
                        } catch (Throwable t) {
                            throw new RuntimeException(t);
                        }
                    }
                });
            } else {
                System.err.println("Unknown command: " + cmd);
                System.exit(2);
            }
        } catch (Throwable t) {
            t.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static long parseLongOr(String s, long def) {
        try {
            return Long.parseLong(s.trim());
        } catch (Throwable ignored) {
            return def;
        }
    }

    private static Set<String> parseBlacklist(String b64) {
        Set<String> set = new HashSet<String>();
        if (b64 == null || b64.isEmpty()) return set;
        try {
            String decoded = new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
            for (String line : decoded.split("\\r?\\n")) {
                String t = line.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) set.add(t);
            }
        } catch (Throwable ignored) {}
        return set;
    }

    private static boolean isPermanentlyBlocked(String addr, String name, String extraName) {
        if (permanentBlocked.isEmpty()) return false;
        if (addr != null && !addr.isEmpty() && permanentBlocked.contains(addr.toLowerCase(Locale.ROOT))) return true;
        if (name != null && !name.isEmpty() && permanentBlocked.contains(name.toLowerCase(Locale.ROOT))) return true;
        if (extraName != null && !extraName.isEmpty() && permanentBlocked.contains(extraName.toLowerCase(Locale.ROOT))) return true;
        return false;
    }

    private static boolean isPermanentlyBlocked(String addr, String name) {
        return isPermanentlyBlocked(addr, name, null);
    }

    private static boolean permanentlyBlockDevice(String mac, String name, String extraName, String reason) {
        boolean added = false;
        if (mac != null && !mac.isEmpty()) {
            if (permanentBlocked.add(mac.toLowerCase(Locale.ROOT))) added = true;
        }
        if (name != null && !name.isEmpty() && !"Unknown".equalsIgnoreCase(name) && !"null".equalsIgnoreCase(name)) {
            if (permanentBlocked.add(name.toLowerCase(Locale.ROOT))) added = true;
        }
        if (extraName != null && !extraName.isEmpty() && !"Unknown".equalsIgnoreCase(extraName) && !"null".equalsIgnoreCase(extraName)) {
            if (permanentBlocked.add(extraName.toLowerCase(Locale.ROOT))) added = true;
        }
        if (added) {
            String label = (name != null && !name.isEmpty()) ? name : ((extraName != null && !extraName.isEmpty()) ? extraName : "Unknown");
            log("BLACKLISTED (HID/peripheral, ignored): " + label + " (" + (mac == null ? "?" : mac) + ") [" + reason + "]");
        }
        return added;
    }

    private static boolean isBlacklisted(Set<String> blacklist, String addr, String name) {
        if (isPermanentlyBlocked(addr, name)) return true;
        if (blacklist == null || blacklist.isEmpty()) return false;
        if (addr != null && blacklist.contains(addr.toLowerCase(Locale.ROOT))) return true;
        if (name != null && !name.isEmpty() && blacklist.contains(name.toLowerCase(Locale.ROOT))) return true;
        return false;
    }

    private static void pruneRamBlacklist() {
        long now = System.currentTimeMillis();
        for (Map.Entry<String, Long> e : blacklistUntil.entrySet()) {
            Long exp = e.getValue();
            if (exp != null && now >= exp.longValue()) {
                String k = e.getKey();
                if (blacklistUntil.remove(k, exp)) {
                    failCounts.remove(k);
                    log("BLACKLIST EXPIRED: '" + k + "' allowed again");
                }
            }
        }
    }

    private static void blacklistRamDevice(String mac, String name, long ttlMs) {
        long exp = System.currentTimeMillis() + ttlMs;
        if (mac != null && !mac.isEmpty()) {
            blacklistUntil.put(mac.toLowerCase(Locale.ROOT), Long.valueOf(exp));
        }
        if (name != null && !name.isEmpty() && !"Unknown".equalsIgnoreCase(name) && !"null".equalsIgnoreCase(name)) {
            blacklistUntil.put(name.toLowerCase(Locale.ROOT), Long.valueOf(exp));
        }
    }

    private static boolean recordRamFailure(String mac, String name, long ttlMs) {
        String key = (mac != null && !mac.isEmpty()) ? mac.toLowerCase(Locale.ROOT)
            : (name != null ? name.toLowerCase(Locale.ROOT) : "");
        if (key.isEmpty()) return false;
        int cnt = (failCounts.containsKey(key) ? failCounts.get(key).intValue() : 0) + 1;
        failCounts.put(key, Integer.valueOf(cnt));
        if (cnt >= BLACKLIST_FAIL_THRESHOLD) {
            blacklistRamDevice(mac, name, ttlMs);
            return true;
        }
        return false;
    }

    private static void resetRamFailure(String mac, String name) {
        if (mac != null && !mac.isEmpty()) failCounts.remove(mac.toLowerCase(Locale.ROOT));
        if (name != null && !name.isEmpty()) failCounts.remove(name.toLowerCase(Locale.ROOT));
    }

    private static Set<String> snapshotRamBlacklist() {
        pruneRamBlacklist();
        return new HashSet<String>(blacklistUntil.keySet());
    }

    private static String getSystemProp(String key) {
        try {
            Class<?> spCls = Class.forName("android.os.SystemProperties");
            Object val = spCls.getMethod("get", String.class).invoke(null, key);
            return val == null ? "" : val.toString().trim();
        } catch (Throwable ignored) {
            return runShellCmd("getprop", key).trim();
        }
    }

    private static boolean detectHyperOs() {
        String miOs = getSystemProp("ro.mi.os.version.name");
        if (!miOs.isEmpty()) return true;
        String miui = getSystemProp("ro.miui.ui.version.name");
        if (!miui.isEmpty()) return true;
        String mfg = getSystemProp("ro.product.manufacturer").toLowerCase(Locale.ROOT);
        return mfg.contains("xiaomi") || mfg.contains("redmi") || mfg.contains("poco");
    }

    private static void initAndroid() throws Exception {
        isHyperOs = detectHyperOs();

        Class<?> looperCls = Class.forName("android.os.Looper");
        try {
            looperCls.getMethod("prepareMainLooper").invoke(null);
        } catch (Throwable ignored) {}

        Class<?> bsmCls = Class.forName("android.os.BluetoothServiceManager");
        Constructor<?> bsmCtor = bsmCls.getDeclaredConstructor();
        bsmCtor.setAccessible(true);
        Class.forName("android.bluetooth.BluetoothFrameworkInitializer")
            .getMethod("setBluetoothServiceManager", bsmCls).invoke(null, bsmCtor.newInstance());

        attrSrc = Class.forName("android.content.AttributionSource$Builder")
            .getConstructor(int.class).newInstance(2000);
        attrSrc = attrSrc.getClass().getMethod("setPackageName", String.class).invoke(attrSrc, "com.android.shell");
        attrSrc = attrSrc.getClass().getMethod("build").invoke(attrSrc);

        Class<?> smCls = Class.forName("android.os.ServiceManager");
        Object b = smCls.getMethod("getService", String.class).invoke(null, "bluetooth_manager");
        Class<?> ibmCls = Class.forName("android.bluetooth.IBluetoothManager");
        Object ibm = Class.forName("android.bluetooth.IBluetoothManager$Stub")
            .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);

        baCls = Class.forName("android.bluetooth.BluetoothAdapter");
        bdCls = Class.forName("android.bluetooth.BluetoothDevice");
        Constructor<?> ctor = baCls.getDeclaredConstructor(ibmCls, Class.forName("android.content.AttributionSource"));
        ctor.setAccessible(true);
        adapter = ctor.newInstance(ibm, attrSrc);

        try { keyEventCls = Class.forName("android.view.KeyEvent"); } catch (Throwable ignored) {}
        try { systemClockCls = Class.forName("android.os.SystemClock"); } catch (Throwable ignored) {}
        try { motionEventCls = Class.forName("android.view.MotionEvent"); } catch (Throwable ignored) {}
        try { rectCls = Class.forName("android.graphics.Rect"); } catch (Throwable ignored) {}

        try {
            Class<?> aaBuilderCls = Class.forName("android.media.AudioAttributes$Builder");
            Object aaBuilder = aaBuilderCls.getConstructor().newInstance();
            aaBuilder = aaBuilderCls.getMethod("setUsage", int.class).invoke(aaBuilder, 1); // USAGE_MEDIA
            mediaAudioAttrs = aaBuilderCls.getMethod("build").invoke(aaBuilder);
        } catch (Throwable ignored) {}

        refreshAudioService();
        refreshSessionManager();
        refreshProfileProxies();
    }

    private static void refreshProfileProxies() {
        try {
            baCls.getMethod("isEnabled").invoke(adapter);
            Field mServiceField = baCls.getDeclaredField("mService");
            mServiceField.setAccessible(true);
            Object iBt = mServiceField.get(adapter);
            if (iBt == null) return;
            Class<?> iBinderCls = Class.forName("android.os.IBinder");
            Object a2dpB = iBt.getClass().getMethod("getProfile", int.class).invoke(iBt, PROFILE_A2DP);
            if (a2dpB != null) {
                a2dpProxy = Class.forName("android.bluetooth.IBluetoothA2dp$Stub")
                    .getMethod("asInterface", iBinderCls).invoke(null, a2dpB);
            }
            Object hidB = iBt.getClass().getMethod("getProfile", int.class).invoke(iBt, PROFILE_HID_HOST);
            if (hidB != null) {
                hidProxy = Class.forName("android.bluetooth.IBluetoothHidHost$Stub")
                    .getMethod("asInterface", iBinderCls).invoke(null, hidB);
            }
        } catch (Throwable ignored) {}
    }

    private static Object refreshAudioService() {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Object b = smCls.getMethod("getService", String.class).invoke(null, "audio");
            if (b != null) {
                audioService = Class.forName("android.media.IAudioService$Stub")
                    .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
            }
        } catch (Throwable ignored) {}
        return audioService;
    }

    private static Object getAudioService() throws Exception {
        if (audioService == null) refreshAudioService();
        return audioService;
    }

    private static Object refreshSessionManager() {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Object b = smCls.getMethod("getService", String.class).invoke(null, "media_session");
            if (b != null) {
                sessionManager = Class.forName("android.media.session.ISessionManager$Stub")
                    .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
            }
        } catch (Throwable ignored) {}
        return sessionManager;
    }

    private static int[] getVolumeCurMax() {
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Object ias = getAudioService();
                if (ias == null) continue;
                int cur = (Integer) ias.getClass().getMethod("getStreamVolume", int.class).invoke(ias, STREAM_MUSIC);
                int max = (Integer) ias.getClass().getMethod("getStreamMaxVolume", int.class).invoke(ias, STREAM_MUSIC);
                return new int[] { cur, max };
            } catch (Throwable t) {
                refreshAudioService();
            }
        }
        return null;
    }

    private static int[] setVolume(int target) {
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Object ias = getAudioService();
                if (ias == null) continue;
                int max = (Integer) ias.getClass().getMethod("getStreamMaxVolume", int.class).invoke(ias, STREAM_MUSIC);
                int vol = target < 0 ? max : Math.max(0, Math.min(target, max));
                ias.getClass().getMethod("setStreamVolume", int.class, int.class, int.class, String.class)
                    .invoke(ias, STREAM_MUSIC, vol, 0, "com.android.shell");
                int after = (Integer) ias.getClass().getMethod("getStreamVolume", int.class).invoke(ias, STREAM_MUSIC);
                return new int[] { after, max };
            } catch (Throwable t) {
                refreshAudioService();
            }
        }
        return null;
    }

    private static void cmdVolGet() throws Exception {
        int[] vm = getVolumeCurMax();
        if (vm == null) System.exit(1);
        log(vm[0] + " " + vm[1]);
        System.exit(0);
    }

    private static void cmdVolSet(int target) throws Exception {
        int[] vm = setVolume(target);
        if (vm == null) System.exit(1);
        log(vm[0] + " " + vm[1]);
        System.exit(0);
    }

    private static void cmdStop() throws Exception {
        dispatchMediaKey(false, null);
        setVolume(0);
        try { disconnectBlockedDevices(null); } catch (Throwable ignored) {}
        log("STOPPED: Paused media and set volume to 0");
        System.exit(0);
    }

    private static long uptimeMillis() {
        try {
            if (systemClockCls != null) {
                return (Long) systemClockCls.getMethod("uptimeMillis").invoke(null);
            }
        } catch (Throwable ignored) {}
        return System.currentTimeMillis();
    }

    private static boolean sendMediaKeyViaBinder(int keyCode) {
        if (keyEventCls == null) return false;
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Object sm = (sessionManager != null) ? sessionManager : refreshSessionManager();
                if (sm == null) return false;
                long now = uptimeMillis();
                Constructor<?> keCtor = keyEventCls.getConstructor(long.class, long.class, int.class, int.class, int.class);
                Object down = keCtor.newInstance(now, now, 0, keyCode, 0);
                Object up = keCtor.newInstance(now, now + 5L, 1, keyCode, 0);

                Method m = null;
                try {
                    m = sm.getClass().getMethod("dispatchMediaKeyEvent", String.class, boolean.class, keyEventCls, boolean.class);
                    m.invoke(sm, "com.android.shell", Boolean.FALSE, down, Boolean.FALSE);
                    m.invoke(sm, "com.android.shell", Boolean.FALSE, up, Boolean.FALSE);
                    return true;
                } catch (NoSuchMethodException e) {
                    // Fallback overload without needWakeLock
                    m = sm.getClass().getMethod("dispatchMediaKeyEvent", String.class, boolean.class, keyEventCls);
                    m.invoke(sm, "com.android.shell", Boolean.FALSE, down);
                    m.invoke(sm, "com.android.shell", Boolean.FALSE, up);
                    return true;
                }
            } catch (Throwable t) {
                refreshSessionManager();
            }
        }
        return false;
    }

    private static boolean callControllerAction(Object controller, boolean play) {
        if (controller == null) return false;
        String methodName = play ? "play" : "pause";
        try {
            Method m = controller.getClass().getMethod(methodName);
            m.invoke(controller);
            return true;
        } catch (NoSuchMethodException ignored) {
        } catch (Throwable ignored) {}
        try {
            Method m = controller.getClass().getMethod(methodName, String.class);
            m.invoke(controller, "com.android.shell");
            return true;
        } catch (Throwable ignored) {}
        return false;
    }

    private static void dispatchMediaKey(boolean play, Object controller) {
        if (sendMediaKeyViaBinder(play ? KEYCODE_MEDIA_PLAY : KEYCODE_MEDIA_PAUSE)) {
            return;
        }
        if (callControllerAction(controller, play)) {
            return;
        }
        runShellCmd("cmd", "media_session", "dispatch", play ? "play" : "pause");
    }

    private static String runShellCmd(String... cmd) {
        StringBuilder sb = new StringBuilder();
        Process p = null;
        try {
            p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                }
            }
            p.waitFor(3L, TimeUnit.SECONDS);
        } catch (Throwable ignored) {
            if (p != null) {
                try { p.destroyForcibly(); } catch (Throwable ignored2) {}
            }
        }
        return sb.toString();
    }

    private static class MediaSnapshot {
        boolean available = false;
        String pkg = "";
        int state = -1;
        boolean hasMetadata = false;
        boolean isYoutube = false;
        Object controller = null;
    }

    private static MediaSnapshot readMediaSnapshot(String fgHint) {
        MediaSnapshot snap = new MediaSnapshot();
        boolean fgYtHint = fgHint != null && !fgHint.startsWith("%") &&
            fgHint.toLowerCase(Locale.ROOT).contains("youtube");

        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Object sm = (sessionManager != null) ? sessionManager : refreshSessionManager();
                if (sm == null) break;
                Class<?> cnCls = Class.forName("android.content.ComponentName");
                Method getSessions = sm.getClass().getMethod("getSessions", cnCls, int.class);
                List<?> tokens = null;
                try {
                    tokens = (List<?>) getSessions.invoke(sm, null, Integer.valueOf(0));
                } catch (Throwable ignored) {}
                if (tokens == null || tokens.isEmpty()) {
                    try {
                        tokens = (List<?>) getSessions.invoke(sm, null, Integer.valueOf(-2));
                    } catch (Throwable ignored) {}
                }
                if (tokens == null) break;

                snap.available = true;
                MediaSnapshot first = null;
                for (Object tok : tokens) {
                    if (tok == null) continue;
                    Object ctrl = null;
                    try {
                        ctrl = tok.getClass().getMethod("getBinder").invoke(tok);
                    } catch (Throwable ignored) {
                        try {
                            Field f = tok.getClass().getDeclaredField("mBinder");
                            f.setAccessible(true);
                            ctrl = f.get(tok);
                        } catch (Throwable ignored2) {}
                    }
                    if (ctrl == null) continue;

                    String pkg = "";
                    try {
                        Object pObj = ctrl.getClass().getMethod("getPackageName").invoke(ctrl);
                        if (pObj != null) pkg = pObj.toString();
                    } catch (Throwable ignored) {}

                    int st = -1;
                    try {
                        Object ps = ctrl.getClass().getMethod("getPlaybackState").invoke(ctrl);
                        if (ps != null) {
                            st = (Integer) ps.getClass().getMethod("getState").invoke(ps);
                        }
                    } catch (Throwable ignored) {}

                    boolean hasMeta = false;
                    try {
                        Object meta = ctrl.getClass().getMethod("getMetadata").invoke(ctrl);
                        if (meta != null) {
                            int sz = (Integer) meta.getClass().getMethod("size").invoke(meta);
                            hasMeta = sz > 0;
                        }
                    } catch (Throwable ignored) {}

                    boolean isYt = pkg.toLowerCase(Locale.ROOT).contains("youtube");
                    MediaSnapshot cand = new MediaSnapshot();
                    cand.available = true;
                    cand.pkg = pkg;
                    cand.state = st;
                    cand.hasMetadata = hasMeta;
                    cand.isYoutube = isYt || fgYtHint;
                    cand.controller = ctrl;

                    if (isYt) return cand;
                    if (first == null) first = cand;
                }
                if (first != null) return first;
                return snap;
            } catch (Throwable t) {
                refreshSessionManager();
            }
        }
        return snap;
    }

    private static class BtRouteInfo {
        boolean btEnabled = false;
        boolean routed = false;
        String name = "";
    }

    private static BtRouteInfo readBtRouteInfo(String fallbackName) {
        BtRouteInfo info = new BtRouteInfo();
        try {
            info.btEnabled = (Boolean) baCls.getMethod("isEnabled").invoke(adapter);
        } catch (Throwable ignored) {
            return info;
        }
        if (!info.btEnabled) return info;

        int sA2dp = 0;
        int sLe = 0;
        try {
            sA2dp = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_A2DP);
        } catch (Throwable ignored) {}
        try {
            sLe = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_LE_AUDIO);
        } catch (Throwable ignored) {}

        if (sA2dp != 2 && sLe != 2) {
            return info;
        }

        // Verify audio routing via IAudioService.getDevicesForAttributes (fast binder call)
        boolean verified = false;
        if (mediaAudioAttrs != null) {
            try {
                Object ias = getAudioService();
                if (ias != null) {
                    List<?> devs = (List<?>) ias.getClass()
                        .getMethod("getDevicesForAttributes", mediaAudioAttrs.getClass())
                        .invoke(ias, mediaAudioAttrs);
                    if (devs != null) {
                        for (Object d : devs) {
                            if (d == null) continue;
                            int type = (Integer) d.getClass().getMethod("getType").invoke(d);
                            if (BT_AUDIO_DEVICE_TYPES.contains(Integer.valueOf(type))) {
                                verified = true;
                                break;
                            }
                        }
                    }
                    // If binder call succeeded and found no BT device, still double-check active A2DP device name below
                    if (!verified && devs != null && !devs.isEmpty()) {
                        // Stream music explicitly routed elsewhere (e.g. speaker)
                        return info;
                    }
                }
            } catch (Throwable ignored) {}
        }

        // Resolve device name from A2DP proxy
        String resolvedName = "";
        if (a2dpProxy == null) refreshProfileProxies();
        if (a2dpProxy != null) {
            try {
                Object activeDev = a2dpProxy.getClass()
                    .getMethod("getActiveDevice", attrSrc.getClass()).invoke(a2dpProxy, attrSrc);
                if (activeDev != null) {
                    resolvedName = safeName(activeDev);
                    if (resolvedName.isEmpty()) {
                        resolvedName = (String) bdCls.getMethod("getAddress").invoke(activeDev);
                    }
                    if (!verified) verified = true;
                }
            } catch (Throwable ignored) {}
            if (resolvedName.isEmpty()) {
                try {
                    List<?> conn = (List<?>) a2dpProxy.getClass()
                        .getMethod("getConnectedDevices", attrSrc.getClass()).invoke(a2dpProxy, attrSrc);
                    if (conn != null && !conn.isEmpty()) {
                        Object d0 = conn.get(0);
                        resolvedName = safeName(d0);
                        if (resolvedName.isEmpty()) {
                            resolvedName = (String) bdCls.getMethod("getAddress").invoke(d0);
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }

        if (!verified) {
            // Fallback check via dumpsys audio (only when binder check unavailable)
            String dump = runShellCmd("dumpsys", "audio");
            if (BT_DEV_ROUTING_PATTERN.matcher(dump).find()) {
                verified = true;
            }
            Matcher nm = BT_NAME_DUMP_PATTERN.matcher(dump);
            if (nm.find()) {
                String n = nm.group(1).trim();
                if (!n.isEmpty() && !"null".equalsIgnoreCase(n)) {
                    resolvedName = n;
                    verified = true;
                }
            }
        }

        if (verified) {
            info.routed = true;
            if (!resolvedName.isEmpty()) {
                info.name = resolvedName;
            } else if (fallbackName != null && !fallbackName.isEmpty() && !"Unknown".equals(fallbackName)) {
                info.name = fallbackName;
            } else {
                info.name = "Bluetooth";
            }
        }
        return info;
    }

    private static boolean hasHidConnectedFast() {
        try {
            int hidState = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_HID_HOST);
            if (hidState == 2 || hidState == 1) return true;
        } catch (Throwable ignored) {}
        if (hidProxy != null) {
            try {
                List<?> list = (List<?>) hidProxy.getClass()
                    .getMethod("getConnectedDevices", attrSrc.getClass()).invoke(hidProxy, attrSrc);
                if (list != null && !list.isEmpty()) return true;
            } catch (Throwable ignored) {}
        }
        return false;
    }

    private static String cleanDeviceName(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch >= 0x20 && ch != 0x7F) sb.append(ch);
        }
        String trimmed = sb.toString().trim();
        return "null".equalsIgnoreCase(trimmed) ? "" : trimmed;
    }

    private static String safeName(Object dev) {
        if (dev == null) return "";
        try {
            String n = cleanDeviceName((String) bdCls.getMethod("getName").invoke(dev));
            if (!n.isEmpty()) return n;
        } catch (Throwable ignored) {}
        try {
            String a = cleanDeviceName((String) bdCls.getMethod("getAlias").invoke(dev));
            if (!a.isEmpty()) return a;
        } catch (Throwable ignored) {}
        return "";
    }

    private static void rememberDiscoveredName(String mac, String name) {
        if (mac == null || mac.isEmpty()) return;
        String cleaned = cleanDeviceName(name);
        if (!cleaned.isEmpty() && !"Unknown".equalsIgnoreCase(cleaned) && !"Unnamed".equalsIgnoreCase(cleaned)) {
            lastDiscoveredNames.put(mac.toUpperCase(Locale.ROOT), cleaned);
        }
    }

    private static String resolveDisplayName(String mac, Object dev) {
        String n = safeName(dev);
        if (!n.isEmpty()) {
            rememberDiscoveredName(mac, n);
            return n;
        }
        if (mac != null) {
            String cached = lastDiscoveredNames.get(mac.toUpperCase(Locale.ROOT));
            if (cached != null && !cached.isEmpty()) return cached;
        }
        return "Unknown";
    }

    private static String parseHyperAltName(String line) {
        if (line == null) return "";
        Matcher am = HYPER_ALT_NAME_PATTERN.matcher(line);
        while (am.find()) {
            String raw = am.group(1) != null ? am.group(1) : am.group(2);
            String cand = cleanDeviceName(raw);
            if (cand.isEmpty() || "null".equalsIgnoreCase(cand) || "unknown".equalsIgnoreCase(cand) ||
                cand.startsWith("0x") || cand.startsWith("0X") || cand.contains("=") ||
                MAC_PATTERN.matcher(cand).find()) {
                continue;
            }
            return cand;
        }
        return "";
    }

    private static boolean isValidBtMac(String mac) {
        if (mac == null || mac.length() != 17) return false;
        String up = mac.toUpperCase(Locale.ROOT);
        if ("00:00:00:00:00:00".equals(up) || "02:00:00:00:00:00".equals(up) || "FF:FF:FF:FF:FF:FF".equals(up)) {
            return false;
        }
        return MAC_PATTERN.matcher(up).matches();
    }

    private static void rememberMac(String mac) {
        if (!isValidBtMac(mac)) return;
        String up = mac.toUpperCase(Locale.ROOT);
        String suffix = up.substring(up.length() - 5);
        Set<String> set = knownMacsBySuffix.get(suffix);
        if (set == null) {
            set = ConcurrentHashMap.newKeySet();
            Set<String> prev = knownMacsBySuffix.putIfAbsent(suffix, set);
            if (prev != null) set = prev;
        }
        set.add(up);
    }

    private static class ShimRecordInfo {
        String name = "";
        String cod = "";
    }

    private static Map<String, ShimRecordInfo> seedKnownMacsAndReadShim(boolean scanLogcat) {
        Map<String, ShimRecordInfo> shimBySuffix = new HashMap<String, ShimRecordInfo>();

        try {
            Set<?> bonded = (Set<?>) baCls.getMethod("getBondedDevices").invoke(adapter);
            if (bonded != null) {
                for (Object dev : bonded) {
                    rememberMac((String) bdCls.getMethod("getAddress").invoke(dev));
                }
            }
        } catch (Throwable ignored) {}

        try {
            List<?> recent = (List<?>) baCls.getMethod("getMostRecentlyConnectedDevices").invoke(adapter);
            if (recent != null) {
                for (Object dev : recent) {
                    rememberMac((String) bdCls.getMethod("getAddress").invoke(dev));
                }
            }
        } catch (Throwable ignored) {}

        // Harvest unredacted BT MACs (e.g. onAudioDevicesAdded: address=88:99:12:9B:59:21)
        // and device names/CoDs (shim::legacy::record) from dumpsys bluetooth_manager.
        String btDump = runShellCmd("dumpsys", "bluetooth_manager");
        if (!btDump.isEmpty()) {
            Matcher am = DUMPSYS_ADDR_PATTERN.matcher(btDump);
            while (am.find()) {
                rememberMac(am.group(1));
            }
            Matcher sm = SHIM_RECORD_PATTERN.matcher(btDump);
            while (sm.find()) {
                String suffix = sm.group(1).toUpperCase(Locale.ROOT);
                ShimRecordInfo info = new ShimRecordInfo();
                info.cod = sm.group(2);
                info.name = cleanDeviceName(sm.group(3));
                if (!info.name.isEmpty() || !shimBySuffix.containsKey(suffix)) {
                    shimBySuffix.put(suffix, info);
                }
            }
        }

        // Harvest unredacted BT MACs from dumpsys audio (SCO/A2DP device inventory events).
        String audioDump = runShellCmd("dumpsys", "audio");
        if (!audioDump.isEmpty()) {
            Matcher am = DUMPSYS_ADDR_PATTERN.matcher(audioDump);
            while (am.find()) {
                rememberMac(am.group(1));
            }
        }

        // One-time scan of recent Telecom / MR2 / AudioDeviceInventory logcat for previously seen full BT MACs
        if (scanLogcat || !legacyLogSeeded) {
            legacyLogSeeded = true;
            Process p = null;
            try {
                p = new ProcessBuilder("logcat", "-d", "-s",
                    "MR2ServiceImpl:I", "Telecom:I", "AS.AudioDeviceInventory:I").start();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        Matcher mm = MAC_PATTERN.matcher(line);
                        while (mm.find()) {
                            rememberMac(mm.group(1));
                        }
                    }
                }
                p.waitFor(3L, TimeUnit.SECONDS);
            } catch (Throwable ignored) {
                if (p != null) {
                    try { p.destroyForcibly(); } catch (Throwable ignored2) {}
                }
            }
        }

        return shimBySuffix;
    }

    private static boolean hasHidUuid(Object dev) {
        try {
            Object[] uuids = (Object[]) bdCls.getMethod("getUuids").invoke(dev);
            if (uuids != null) {
                for (Object u : uuids) {
                    if (u == null) continue;
                    String s = u.toString().toLowerCase(Locale.ROOT);
                    if (s.startsWith("00001124-") || s.startsWith("00001812-")) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static boolean hasAudioUuid(Object dev) {
        if (dev == null) return false;
        try {
            Object[] uuids = (Object[]) bdCls.getMethod("getUuids").invoke(dev);
            if (uuids != null) {
                for (Object u : uuids) {
                    if (u == null) continue;
                    String s = u.toString().toLowerCase(Locale.ROOT);
                    if (s.startsWith("0000110b-") || // A2DP AudioSink
                        s.startsWith("0000110d-") || // A2DP
                        s.startsWith("00001108-") || // HSP Headset
                        s.startsWith("0000111e-") || // HFP Handsfree
                        s.startsWith("0000184e-") || // LE Audio ASCS
                        s.startsWith("00001850-") || // LE Audio PACS
                        s.startsWith("00001853-") || // LE Audio CSIS
                        s.startsWith("00001855-")) { // LE Audio TMAS
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static boolean doesClassMatchProfile(Object btClass, int profile) {
        if (btClass == null) return false;
        try {
            return (Boolean) btClass.getClass().getMethod("doesClassMatch", int.class)
                .invoke(btClass, Integer.valueOf(profile));
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static int getDeviceClassInt(Object btClass) {
        if (btClass == null) return -1;
        try {
            return (Integer) btClass.getClass().getMethod("getDeviceClass").invoke(btClass);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static int getMajorClassInt(Object btClass) {
        if (btClass == null) return -1;
        try {
            return (Integer) btClass.getClass().getMethod("getMajorDeviceClass").invoke(btClass);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static String getDeviceIconLabel(Object dev, Object btClass) {
        int devCls = getDeviceClassInt(btClass);
        switch (devCls) {
            case 0x0404: return "HEADSET";
            case 0x0408: return "HANDSFREE";
            case 0x0414: return "SPEAKER";
            case 0x0418: return "HEADPHONES";
            case 0x041C: return "PORTABLE_AUDIO";
            case 0x0420: return "CAR_AUDIO";
            case 0x0428: return "HIFI_AUDIO";
            default: break;
        }
        if (doesClassMatchProfile(btClass, BT_CLASS_PROFILE_A2DP)) return "A2DP_ICON";
        if (doesClassMatchProfile(btClass, BT_CLASS_PROFILE_HEADSET)) return "HEADSET_ICON";
        if (hasAudioUuid(dev)) return "AUDIO_UUID";
        if (devCls < 0) return "NO_ICON";
        return String.format(Locale.US, "0x%04x", devCls);
    }

    private static void forbidHidPolicy(Object dev) {
        if (hidProxy == null) refreshProfileProxies();
        if (hidProxy == null) return;
        try {
            hidProxy.getClass().getMethod("setConnectionPolicy", bdCls, int.class, attrSrc.getClass())
                .invoke(hidProxy, dev, CONNECTION_POLICY_FORBIDDEN, attrSrc);
        } catch (Throwable ignored) {}
    }

    private static boolean isBlockedPeripheral(Object btClass, String name) {
        if (btClass != null) {
            if (doesClassMatchProfile(btClass, BT_CLASS_PROFILE_HID)) {
                return true;
            }
            int maj = getMajorClassInt(btClass);
            int devCls = getDeviceClassInt(btClass);
            if (maj == MAJOR_PERIPHERAL || maj == MAJOR_COMPUTER || maj == MAJOR_PHONE ||
                maj == MAJOR_IMAGING || maj == MAJOR_WEARABLE || maj == MAJOR_TOY ||
                maj == MAJOR_NETWORKING || maj == MAJOR_HEALTH) {
                return true;
            }
            // Reject non-audio A/V classes (TV, camera, VCR, set-top box, mic, gaming toy, monitor);
            // leave 0x0400 (AUDIO_VIDEO_UNCATEGORIZED) non-permanent so UUID check can decide.
            if (maj == MAJOR_AUDIO_VIDEO && devCls != 0x0400 && !ALLOWED_AUDIO_CLASSES.contains(Integer.valueOf(devCls))) {
                return true;
            }
        }

        if (name != null && !name.isEmpty() && BLOCKED_NAME_PATTERN.matcher(name).find()) {
            return true;
        }
        return false;
    }

    // Strict icon/profile-based audio detection: matches Android's Bluetooth device icon
    // (headset, handsfree, headphones, speaker, portable audio, car audio, Hi-Fi) or verified audio UUID.
    private static boolean isAudioDevice(Object dev, Object btClass, String name) {
        if (isBlockedPeripheral(btClass, name)) return false;
        if (dev != null && hasHidUuid(dev)) return false;

        int maj = getMajorClassInt(btClass);
        int devCls = getDeviceClassInt(btClass);
        if (maj == MAJOR_AUDIO_VIDEO && ALLOWED_AUDIO_CLASSES.contains(Integer.valueOf(devCls))) {
            return true;
        }
        if ((maj == MAJOR_AUDIO_VIDEO || maj == MAJOR_UNCATEGORIZED) &&
            (doesClassMatchProfile(btClass, BT_CLASS_PROFILE_A2DP) ||
             doesClassMatchProfile(btClass, BT_CLASS_PROFILE_HEADSET))) {
            return true;
        }
        if (hasAudioUuid(dev)) {
            return true;
        }
        return false;
    }

    private static void unpairDevice(Object dev) {
        try { bdCls.getMethod("disconnect").invoke(dev); } catch (Throwable ignored) {}
        try { bdCls.getMethod("cancelBondProcess").invoke(dev); } catch (Throwable ignored) {}
        try { bdCls.getMethod("removeBond").invoke(dev); } catch (Throwable ignored) {}
    }

    private static void kickDevice(Object dev, String reason, long blacklistTtlMs, String extraName) {
        try {
            String addr = (String) bdCls.getMethod("getAddress").invoke(dev);
            String name = safeName(dev);
            if (name.isEmpty() && extraName != null) name = cleanDeviceName(extraName);
            if (name.isEmpty() && addr != null) {
                String cached = lastDiscoveredNames.get(addr.toUpperCase(Locale.ROOT));
                if (cached != null) name = cached;
            }
            forbidHidPolicy(dev);
            if (hidProxy != null) {
                try {
                    hidProxy.getClass().getMethod("disconnect", bdCls, attrSrc.getClass()).invoke(hidProxy, dev, attrSrc);
                } catch (Throwable ignored) {}
            }
            unpairDevice(dev);
            permanentlyBlockDevice(addr, name, extraName, reason);
            if (blacklistTtlMs > 0L) {
                log("SECURITY: Disconnected & removed HID/peripheral " + name + " (" + addr + ") [" + reason + "] (permanently ignored)");
            } else {
                log("KICKED_HID|" + addr + "|" + name + "|" + reason);
            }
        } catch (Throwable ignored) {}
    }

    private static void kickDevice(Object dev, String reason, long blacklistTtlMs) {
        kickDevice(dev, reason, blacklistTtlMs, null);
    }

    private static boolean disconnectBlockedDevices(String[] explicitMacs, long blacklistTtlMs) throws Exception {
        refreshProfileProxies();
        boolean kickedAny = false;
        Set<String> handled = new HashSet<String>();
        Method getRemote = baCls.getMethod("getRemoteDevice", String.class);

        if (hidProxy != null) {
            try {
                List<?> hidConnected = (List<?>) hidProxy.getClass()
                    .getMethod("getConnectedDevices", attrSrc.getClass()).invoke(hidProxy, attrSrc);
                if (hidConnected != null) {
                    for (Object dev : hidConnected) {
                        String addr = (String) bdCls.getMethod("getAddress").invoke(dev);
                        if (handled.add(addr)) {
                            kickDevice(dev, "hid_host_connected", blacklistTtlMs);
                            kickedAny = true;
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (explicitMacs != null) {
            for (String mac : explicitMacs) {
                if (mac != null && MAC_PATTERN.matcher(mac).matches()) {
                    String up = mac.toUpperCase(Locale.ROOT);
                    if (handled.add(up)) {
                        Object dev = getRemote.invoke(adapter, up);
                        kickDevice(dev, "explicit_hid_input", blacklistTtlMs);
                        kickedAny = true;
                    }
                }
            }
        }

        List<Object> toInspect = new ArrayList<Object>();
        Set<?> bonded = (Set<?>) baCls.getMethod("getBondedDevices").invoke(adapter);
        if (bonded != null) toInspect.addAll(bonded);
        try {
            List<?> recent = (List<?>) baCls.getMethod("getMostRecentlyConnectedDevices").invoke(adapter);
            if (recent != null) toInspect.addAll(recent);
        } catch (Throwable ignored) {}

        for (Object dev : toInspect) {
            String addr = (String) bdCls.getMethod("getAddress").invoke(dev);
            if (!handled.add(addr)) continue;
            String name = safeName(dev);
            boolean conn = false;
            try { conn = (Boolean) bdCls.getMethod("isConnected").invoke(dev); } catch (Throwable ignored) {}
            int bond = BOND_NONE;
            try { bond = (Integer) bdCls.getMethod("getBondState").invoke(dev); } catch (Throwable ignored) {}

            // Never waste time re-inspecting already permanently-blacklisted HID devices unless actively connecting/connected
            if (isPermanentlyBlocked(addr, name) && !conn && bond != BOND_BONDING) {
                continue;
            }

            Object btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
            if (isBlockedPeripheral(btClass, name) || hasHidUuid(dev)) {
                String reason = hasHidUuid(dev) ? "hid_uuid_detected" : "blocked_peripheral";
                if (conn || bond == BOND_BONDING) {
                    // Actively connecting/connected -> kick & unpair immediately
                    kickDevice(dev, reason, blacklistTtlMs, name);
                    kickedAny = true;
                } else {
                    // Offline saved device -> ignore permanently in RAM without deleting user's saved pairing
                    permanentlyBlockDevice(addr, name, null, reason + "_saved_ignored");
                }
            }
        }
        return kickedAny;
    }

    private static boolean disconnectBlockedDevices(String[] explicitMacs) throws Exception {
        return disconnectBlockedDevices(explicitMacs, 0L);
    }

    private static void cmdDisconnectHid(String[] explicitMacs) throws Exception {
        if (!(Boolean) baCls.getMethod("isEnabled").invoke(adapter)) {
            System.exit(0);
        }
        disconnectBlockedDevices(explicitMacs, 0L);
        System.exit(0);
    }

    private static boolean ensureBluetoothEnabled() throws Exception {
        if ((Boolean) baCls.getMethod("isEnabled").invoke(adapter)) {
            refreshProfileProxies();
            return true;
        }
        log("BLUETOOTH OFF: Turning Bluetooth ON...");
        baCls.getMethod("enable").invoke(adapter);
        long deadline = System.currentTimeMillis() + 5000L;
        while (running && System.currentTimeMillis() < deadline) {
            if ((Boolean) baCls.getMethod("isEnabled").invoke(adapter)) {
                refreshProfileProxies();
                return true;
            }
            Thread.sleep(200L);
        }
        boolean en = (Boolean) baCls.getMethod("isEnabled").invoke(adapter);
        if (en) refreshProfileProxies();
        return en;
    }

    private static void cancelDiscoveryQuietly() {
        try {
            if (adapter != null) {
                baCls.getMethod("cancelDiscovery").invoke(adapter);
            }
        } catch (Throwable ignored) {}
    }

    private static class DiscoveredEntry {
        String name = "";
        boolean nameIsComplete = false;
        boolean bleAudioHint = false;
        boolean bleHidHint = false;
        String source = "classic";
    }

    private static void parseBleScanRecord(byte[] scanRecord, DiscoveredEntry entry) {
        if (scanRecord == null || scanRecord.length == 0 || entry == null) return;
        int i = 0;
        while (i < scanRecord.length) {
            int len = scanRecord[i] & 0xFF;
            if (len == 0) break;
            int next = i + 1 + len;
            if (next > scanRecord.length) break;
            int type = scanRecord[i + 1] & 0xFF;
            int dataStart = i + 2;
            int dataLen = len - 1;
            if (dataLen <= 0) {
                i = next;
                continue;
            }
            if (type == 0x09) {
                // Complete Local Name always overrides shortened/empty name
                try {
                    String n = cleanDeviceName(new String(scanRecord, dataStart, dataLen, StandardCharsets.UTF_8));
                    if (!n.isEmpty()) {
                        entry.name = n;
                        entry.nameIsComplete = true;
                    }
                } catch (Throwable ignored) {}
            } else if (type == 0x08 && !entry.nameIsComplete && entry.name.isEmpty()) {
                // Shortened Local Name used only if no complete name is known
                try {
                    String n = cleanDeviceName(new String(scanRecord, dataStart, dataLen, StandardCharsets.UTF_8));
                    if (!n.isEmpty()) entry.name = n;
                } catch (Throwable ignored) {}
            } else if (type == 0x02 || type == 0x03) {
                // 16-bit Service Class UUIDs (little-endian)
                for (int j = dataStart; j + 1 < next; j += 2) {
                    int uuid16 = (scanRecord[j] & 0xFF) | ((scanRecord[j + 1] & 0xFF) << 8);
                    if (uuid16 == 0x1124 || uuid16 == 0x1812) {
                        entry.bleHidHint = true;
                    } else if (uuid16 == 0x110B || uuid16 == 0x110D || uuid16 == 0x1108 ||
                               uuid16 == 0x111E || uuid16 == 0x184E || uuid16 == 0x1850 ||
                               uuid16 == 0x1853 || uuid16 == 0x1855) {
                        entry.bleAudioHint = true;
                    }
                }
            } else if (type == 0x19 && dataLen >= 2) {
                // BLE Appearance (little-endian)
                int appearance = (scanRecord[dataStart] & 0xFF) | ((scanRecord[dataStart + 1] & 0xFF) << 8);
                int category = appearance >> 6;
                // 0x00F = HID (0x03C0..0x03FF: keyboard, mouse, joystick, gamepad)
                if (category == 0x00F) {
                    entry.bleHidHint = true;
                } else if (appearance >= 0x0840 && appearance <= 0x087F) {
                    // Generic Media Player / Audio Sink range
                    entry.bleAudioHint = true;
                } else if (appearance >= 0x0940 && appearance <= 0x094F) {
                    // Hearing Aid / Headset / Speaker / Earbuds appearance range
                    entry.bleAudioHint = true;
                }
            }
            i = next;
        }
    }

    private static Map<String, DiscoveredEntry> runDiscoveryHyperOs(long scanMs) throws Exception {
        String sinceTs = new SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
            .format(new Date(System.currentTimeMillis() - 1000L));

        cancelDiscoveryQuietly();

        boolean started = false;
        try {
            started = (Boolean) baCls.getMethod("startDiscovery").invoke(adapter);
        } catch (Throwable ignored) {}
        if (started) {
            long end = System.currentTimeMillis() + scanMs;
            while (running && System.currentTimeMillis() < end) {
                long rem = end - System.currentTimeMillis();
                Thread.sleep(Math.min(200L, Math.max(20L, rem)));
            }
            cancelDiscoveryQuietly();
        }

        LinkedHashMap<String, DiscoveredEntry> found = new LinkedHashMap<String, DiscoveredEntry>();
        if (!running) return found;

        Process p = new ProcessBuilder("logcat", "-d", "-T", sinceTs, "-s", "HyperRemoteDevicesAdapter:D").start();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                Matcher nm = NAME_PATTERN.matcher(line);
                if (nm.find()) {
                    String devName = cleanDeviceName(nm.group(1));
                    String mac = nm.group(2).toUpperCase(Locale.ROOT);
                    DiscoveredEntry de = found.get(mac);
                    if (de == null) {
                        de = new DiscoveredEntry();
                        de.source = "hyperos_classic";
                        found.put(mac, de);
                    }
                    if (!devName.isEmpty()) {
                        de.name = devName;
                        de.nameIsComplete = true;
                        rememberDiscoveredName(mac, devName);
                    }
                    continue;
                }
                Matcher mm = MAC_PATTERN.matcher(line);
                if (mm.find()) {
                    String mac = mm.group(1).toUpperCase(Locale.ROOT);
                    DiscoveredEntry de = found.get(mac);
                    if (de == null) {
                        de = new DiscoveredEntry();
                        de.source = "hyperos_classic";
                        found.put(mac, de);
                    }
                    if (!de.nameIsComplete && de.name.isEmpty()) {
                        String alt = parseHyperAltName(line);
                        if (!alt.isEmpty()) {
                            de.name = alt;
                            rememberDiscoveredName(mac, alt);
                        }
                    }
                }
            }
        }
        p.waitFor(3L, TimeUnit.SECONDS);

        // Fill any blank discovery names from previous cache so we never revert to empty string
        for (Map.Entry<String, DiscoveredEntry> e : found.entrySet()) {
            DiscoveredEntry de = e.getValue();
            if (de.name.isEmpty()) {
                String cached = lastDiscoveredNames.get(e.getKey());
                if (cached != null && !cached.isEmpty()) de.name = cached;
            }
        }
        return found;
    }

    private static Map<String, DiscoveredEntry> runDiscovery(long scanMs) throws Exception {
        if (isHyperOs) {
            return runDiscoveryHyperOs(scanMs);
        }
        return runDiscoveryAosp(scanMs);
    }

    private static Map<String, DiscoveredEntry> runDiscoveryAosp(long scanMs) throws Exception {
        String sinceTs = new SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
            .format(new Date(System.currentTimeMillis() - 1000L));

        cancelDiscoveryQuietly();

        final LinkedHashMap<String, DiscoveredEntry> found = new LinkedHashMap<String, DiscoveredEntry>();
        final Object foundLock = new Object();

        // Start native BLE/dual-mode scan (callbacks are dispatched to main Looper pumped by runWithMainLooper;
        // safely caught & skipped on HyperOS 3/MIUI where shell BLE scanning is denied).
        Object bleCallback = null;
        Class<?> leCbCls = null;
        boolean bleStarted = false;
        try {
            leCbCls = Class.forName("android.bluetooth.BluetoothAdapter$LeScanCallback");
            bleCallback = Proxy.newProxyInstance(
                leCbCls.getClassLoader(),
                new Class<?>[] { leCbCls },
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        String mn = method.getName();
                        if ("hashCode".equals(mn)) return Integer.valueOf(System.identityHashCode(proxy));
                        if ("equals".equals(mn)) return Boolean.valueOf(proxy == (args != null && args.length > 0 ? args[0] : null));
                        if ("toString".equals(mn)) return "BtBlastLeScanCb";
                        if ("onLeScan".equals(mn) && args != null && args.length >= 3 && args[0] != null) {
                            try {
                                String addr = ((String) bdCls.getMethod("getAddress").invoke(args[0])).toUpperCase(Locale.ROOT);
                                rememberMac(addr);
                                byte[] sr = (args[2] instanceof byte[]) ? (byte[]) args[2] : null;
                                synchronized (foundLock) {
                                    DiscoveredEntry de = found.get(addr);
                                    if (de == null) {
                                        de = new DiscoveredEntry();
                                        de.source = "ble";
                                        found.put(addr, de);
                                    }
                                    String devName = safeName(args[0]);
                                    if (!devName.isEmpty() && !de.nameIsComplete) {
                                        de.name = devName;
                                    }
                                    parseBleScanRecord(sr, de);
                                }
                            } catch (Throwable ignored) {}
                        }
                        return null;
                    }
                }
            );
            bleStarted = (Boolean) baCls.getMethod("startLeScan", leCbCls).invoke(adapter, bleCallback);
        } catch (Throwable ignored) {
            bleStarted = false;
        }

        boolean started = false;
        try {
            started = (Boolean) baCls.getMethod("startDiscovery").invoke(adapter);
        } catch (Throwable ignored) {}

        try {
            if (started || bleStarted) {
                long end = System.currentTimeMillis() + scanMs;
                while (running && System.currentTimeMillis() < end) {
                    long rem = end - System.currentTimeMillis();
                    Thread.sleep(Math.min(200L, Math.max(20L, rem)));
                }
            }
        } finally {
            if (started) cancelDiscoveryQuietly();
            if (bleStarted && bleCallback != null && leCbCls != null) {
                try { baCls.getMethod("stopLeScan", leCbCls).invoke(adapter, bleCallback); } catch (Throwable ignored) {}
            }
        }

        if (!running) {
            synchronized (foundLock) {
                return new LinkedHashMap<String, DiscoveredEntry>(found);
            }
        }

        // Refresh RAM suffix -> full MAC cache from bonded, recent, dumpsys bluetooth_manager,
        // dumpsys audio, and Telecom/MR2 logcat so AOSP/Motorola redacted bt_btif_dm lines
        // ("xx:xx:xx:xx:XX:YY") resolve both bonded and previously connected unbonded devices!
        Map<String, ShimRecordInfo> shimBySuffix = seedKnownMacsAndReadShim(false);
        Set<String> reportedUnresolvedSuffixes = new HashSet<String>();
        Method getRemote = baCls.getMethod("getRemoteDevice", String.class);

        // Read both HyperOS 3 unredacted tag (HyperRemoteDevicesAdapter:D) and AOSP/Motorola tag (bt_btif_dm:I)
        Process p = new ProcessBuilder("logcat", "-d", "-T", sinceTs, "-s",
            "HyperRemoteDevicesAdapter:D", "bt_btif_dm:I").start();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = br.readLine()) != null) {
                Matcher nm = NAME_PATTERN.matcher(line);
                if (nm.find()) {
                    String devName = cleanDeviceName(nm.group(1));
                    String mac = nm.group(2).toUpperCase(Locale.ROOT);
                    rememberMac(mac);
                    synchronized (foundLock) {
                        DiscoveredEntry de = found.get(mac);
                        if (de == null) {
                            de = new DiscoveredEntry();
                            found.put(mac, de);
                        }
                        if (!devName.isEmpty()) {
                            de.name = devName;
                            de.nameIsComplete = true;
                            rememberDiscoveredName(mac, devName);
                        }
                        de.source = "classic";
                    }
                    continue;
                }
                Matcher mm = MAC_PATTERN.matcher(line);
                if (mm.find()) {
                    String mac = mm.group(1).toUpperCase(Locale.ROOT);
                    rememberMac(mac);
                    synchronized (foundLock) {
                        if (!found.containsKey(mac)) {
                            found.put(mac, new DiscoveredEntry());
                        }
                    }
                    continue;
                }
                // Motorola / AOSP redacted EIR discovery log: "EIR UUIDs for xx:xx:xx:xx:59:21:"
                if (line.contains("btif_dm_search_devices_evt") || line.contains("EIR UUIDs for")) {
                    Matcher sm = REDACTED_MAC_SUFFIX_PATTERN.matcher(line);
                    if (sm.find()) {
                        String suffix = sm.group(1).toUpperCase(Locale.ROOT);
                        Set<String> matches = knownMacsBySuffix.get(suffix);
                        ShimRecordInfo shim = shimBySuffix.get(suffix);
                        if (matches != null && !matches.isEmpty()) {
                            for (String addr : matches) {
                                Object dev = null;
                                String name = "";
                                try {
                                    dev = getRemote.invoke(adapter, addr);
                                    name = safeName(dev);
                                } catch (Throwable ignored) {}
                                if (name.isEmpty() && shim != null) name = shim.name;
                                if (shim != null && !shim.name.isEmpty() && !name.isEmpty() && !name.equalsIgnoreCase(shim.name)) {
                                    continue;
                                }
                                synchronized (foundLock) {
                                    DiscoveredEntry de = found.get(addr);
                                    if (de == null) {
                                        de = new DiscoveredEntry();
                                        de.source = "classic_suffix_resolved";
                                        found.put(addr, de);
                                    }
                                    if (!name.isEmpty() && !de.nameIsComplete) {
                                        de.name = name;
                                        de.nameIsComplete = true;
                                    }
                                }
                            }
                        } else if (shim != null && !shim.name.isEmpty() && reportedUnresolvedSuffixes.add(suffix)) {
                            log("SKIPPED (Android 15 redacted MAC, pair once in Settings): " + shim.name + " (xx:xx:xx:xx:" + suffix.toLowerCase(Locale.ROOT) + ") [cod=" + shim.cod + "]");
                        }
                    }
                }
            }
        }
        p.waitFor(3L, TimeUnit.SECONDS);

        // Fill any blank BLE names from shim::legacy::record suffix match
        synchronized (foundLock) {
            for (Map.Entry<String, DiscoveredEntry> e : found.entrySet()) {
                DiscoveredEntry de = e.getValue();
                if (de.name.isEmpty() && e.getKey().length() >= 5) {
                    String suffix = e.getKey().substring(e.getKey().length() - 5).toUpperCase(Locale.ROOT);
                    ShimRecordInfo shim = shimBySuffix.get(suffix);
                    if (shim != null && !shim.name.isEmpty()) {
                        de.name = shim.name;
                    }
                }
            }
            return new LinkedHashMap<String, DiscoveredEntry>(found);
        }
    }

    private static List<Object> buildInRangeAudioList(long scanMs, Set<String> blacklist, boolean includeBonded, boolean daemonMode, long blTtlSec) throws Exception {
        Map<String, DiscoveredEntry> discovered = runDiscovery(scanMs);

        List<Object> discoveredAudio = new ArrayList<Object>();
        Set<String> seenAddrs = new HashSet<String>();
        Method getRemote = baCls.getMethod("getRemoteDevice", String.class);

        for (Map.Entry<String, DiscoveredEntry> entry : discovered.entrySet()) {
            String mac = entry.getKey();
            DiscoveredEntry de = entry.getValue();
            String entryName = de.name;

            // Skip permanently blocked HID/gamepad/controller devices immediately WITHOUT looking at them
            if (isPermanentlyBlocked(mac, entryName)) {
                continue;
            }
            if (de.bleHidHint) {
                permanentlyBlockDevice(mac, entryName, null, "ble_hid_advertisement");
                continue;
            }
            if (isBlacklisted(blacklist, mac, entryName)) {
                if (daemonMode) {
                    log("SKIPPED (" + blTtlSec + "s RAM blacklist): " + entryName + " (" + mac + ")");
                } else {
                    log("SKIP_BLACKLISTED|" + mac + "|" + entryName);
                }
                continue;
            }
            if (entryName != null && !entryName.isEmpty() && BLOCKED_NAME_PATTERN.matcher(entryName).find()) {
                permanentlyBlockDevice(mac, entryName, null, "blocked_name_discovery");
                continue;
            }

            Object dev = getRemote.invoke(adapter, mac);
            String name = safeName(dev);
            if (isPermanentlyBlocked(mac, name, entryName)) {
                continue;
            }
            String displayName = !name.isEmpty() ? name : (!entryName.isEmpty() ? entryName : "Unknown");
            if (!"Unknown".equals(displayName)) rememberDiscoveredName(mac, displayName);
            if (isBlacklisted(blacklist, mac, displayName)) {
                if (daemonMode) {
                    log("SKIPPED (" + blTtlSec + "s RAM blacklist): " + displayName + " (" + mac + ")");
                } else {
                    log("SKIP_BLACKLISTED|" + mac + "|" + displayName);
                }
                continue;
            }

            Object btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
            if (isBlockedPeripheral(btClass, name) || isBlockedPeripheral(btClass, entryName)) {
                permanentlyBlockDevice(mac, name, entryName, "blocked_peripheral_discovery");
                continue;
            }
            if (hasHidUuid(dev)) {
                permanentlyBlockDevice(mac, name, entryName, "hid_uuid_discovery");
                continue;
            }
            boolean audioOk = isAudioDevice(dev, btClass, displayName) || de.bleAudioHint;
            if (audioOk && seenAddrs.add(mac)) {
                discoveredAudio.add(dev);
            } else if (daemonMode && seenAddrs.add(mac)) {
                // Only log named non-audio devices once per session (don't spam unnamed BLE beacons every scan)
                if (!"Unknown".equals(displayName) && loggedNoAudioMacs.add(mac.toLowerCase(Locale.ROOT))) {
                    String icon = de.bleAudioHint ? "BLE_AUDIO" : getDeviceIconLabel(dev, btClass);
                    log("SKIPPED (no audio icon [" + icon + "]): " + displayName + " (" + mac + ")");
                }
            }
        }
        Collections.shuffle(discoveredAudio);

        if (includeBonded) {
            List<Object> bondedAudio = new ArrayList<Object>();
            Set<?> bonded = (Set<?>) baCls.getMethod("getBondedDevices").invoke(adapter);
            if (bonded != null) {
                for (Object dev : bonded) {
                    String addr = ((String) bdCls.getMethod("getAddress").invoke(dev)).toUpperCase(Locale.ROOT);
                    String name = safeName(dev);
                    if (isPermanentlyBlocked(addr, name)) {
                        continue;
                    }
                    if (isBlacklisted(blacklist, addr, name)) {
                        if (seenAddrs.add(addr)) {
                            if (daemonMode) {
                                log("SKIPPED (" + blTtlSec + "s RAM blacklist): " + name + " (" + addr + ")");
                            } else {
                                log("SKIP_BLACKLISTED|" + addr + "|" + name);
                            }
                        }
                        continue;
                    }
                    Object btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
                    if (isBlockedPeripheral(btClass, name) || hasHidUuid(dev)) {
                        permanentlyBlockDevice(addr, name, null, hasHidUuid(dev) ? "hid_uuid_bonded" : "blocked_peripheral_bonded");
                        continue;
                    }
                    if (isAudioDevice(dev, btClass, name) && seenAddrs.add(addr)) {
                        bondedAudio.add(dev);
                    }
                }
            }
            Collections.shuffle(bondedAudio);
            discoveredAudio.addAll(bondedAudio);
        }
        return discoveredAudio;
    }

    private static void cmdList(long scanMs) throws Exception {
        if (!ensureBluetoothEnabled()) {
            log("BT_DISABLED");
            System.exit(1);
        }
        List<Object> list = buildInRangeAudioList(scanMs, Collections.<String>emptySet(), false, false, 0L);
        for (Object dev : list) {
            String addr = (String) bdCls.getMethod("getAddress").invoke(dev);
            String name = resolveDisplayName(addr, dev);
            Object btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
            String icon = getDeviceIconLabel(dev, btClass);
            int bond = (Integer) bdCls.getMethod("getBondState").invoke(dev);
            boolean conn = (Boolean) bdCls.getMethod("isConnected").invoke(dev);
            log("CANDIDATE|" + addr + "|" + name + "|icon=" + icon + "|bond=" + bond + "|conn=" + conn);
        }
        System.exit(0);
    }

    private static String runScanAndConnectCycle(long scanMs, Set<String> blacklist, boolean daemonMode, long blTtlMs) throws Exception {
        if (!ensureBluetoothEnabled()) {
            return "BT_ENABLE_FAILED";
        }

        disconnectBlockedDevices(null, daemonMode ? blTtlMs : 0L);

        int a2dpState = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_A2DP);
        int leAudioState = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_LE_AUDIO);
        if (a2dpState == 2 || leAudioState == 2) {
            return "ALREADY_CONNECTED";
        }

        long blTtlSec = blTtlMs / 1000L;
        List<Object> candidates = buildInRangeAudioList(scanMs, blacklist, false, daemonMode, blTtlSec);
        if (!running) return "STOPPED";
        if (candidates.isEmpty()) {
            return "NO_AUDIO_DEVICES_FOUND";
        }

        int tried = 0;
        for (Object dev : candidates) {
            if (!running) return "STOPPED";
            if (++tried > 7) break;
            String addr = (String) bdCls.getMethod("getAddress").invoke(dev);
            String name = resolveDisplayName(addr, dev);
            if (isPermanentlyBlocked(addr, name) || isBlacklisted(blacklist, addr, name)) continue;
            Object btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
            if (isBlockedPeripheral(btClass, name) || hasHidUuid(dev)) {
                permanentlyBlockDevice(addr, name, null, hasHidUuid(dev) ? "hid_uuid_pre_bond" : "blocked_peripheral_pre_bond");
                continue;
            }
            if (!isAudioDevice(dev, btClass, name)) continue;

            String icon = getDeviceIconLabel(dev, btClass);
            pinCancelled = false;
            hidCancelled = false;
            pairingActive = true;
            try {
                int bond = (Integer) bdCls.getMethod("getBondState").invoke(dev);
                if (daemonMode) {
                    log("CYCLING: Trying " + addr + "|" + name + "|icon=" + icon + "|bond=" + bond);
                } else {
                    log("TRYING|" + addr + "|" + name + "|icon=" + icon + "|bond=" + bond);
                }

                if (bond != BOND_BONDED) {
                    if (bond != BOND_BONDING) {
                        boolean initiated = (Boolean) bdCls.getMethod("createBond").invoke(dev);
                        if (!initiated) {
                            int recheck = (Integer) bdCls.getMethod("getBondState").invoke(dev);
                            if (recheck != BOND_BONDING && recheck != BOND_BONDED) {
                                reportFailure(addr, name, "createBond_failed", daemonMode, blTtlMs);
                                continue;
                            }
                        }
                    }

                    if (activeWatcher != null) activeWatcher.requestImmediateScan();

                    long bondDeadline = System.currentTimeMillis() + 15000L;
                    while (running && System.currentTimeMillis() < bondDeadline) {
                        int cur = (Integer) bdCls.getMethod("getBondState").invoke(dev);
                        if (cur == BOND_BONDED) {
                            bond = BOND_BONDED;
                            break;
                        }
                        if (cur == BOND_NONE) {
                            bond = BOND_NONE;
                            break;
                        }
                        if (pinCancelled || hidCancelled) {
                            bond = BOND_NONE;
                            break;
                        }
                        Thread.sleep(150L);
                    }
                    if (!running) return "STOPPED";
                    if (bond != BOND_BONDED) {
                        reportFailure(addr, name, "bond_failed_or_cancelled", daemonMode, blTtlMs);
                        continue;
                    }
                }

                try { bdCls.getMethod("fetchUuidsWithSdp").invoke(dev); } catch (Throwable ignored) {}
                Thread.sleep(500L);
                if (!running) return "STOPPED";
                btClass = dev.getClass().getMethod("getBluetoothClass").invoke(dev);
                if (isBlockedPeripheral(btClass, safeName(dev)) || hasHidUuid(dev)) {
                    kickDevice(dev, hasHidUuid(dev) ? "post_bond_hid_uuid" : "post_bond_hid", daemonMode ? blTtlMs : 0L);
                    continue;
                }

                forbidHidPolicy(dev);
                boolean a2dpTriggered = false;
                if (a2dpProxy != null) {
                    try {
                        a2dpTriggered = (Boolean) a2dpProxy.getClass()
                            .getMethod("connect", bdCls, attrSrc.getClass()).invoke(a2dpProxy, dev, attrSrc);
                    } catch (Throwable ignored) {}
                }
                if (!a2dpTriggered) {
                    try { bdCls.getMethod("connect").invoke(dev); } catch (Throwable ignored) {}
                }

                boolean kickedHid = false;
                long connDeadline = System.currentTimeMillis() + 2500L;
                while (running && System.currentTimeMillis() < connDeadline) {
                    if (hasHidUuid(dev) || (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_HID_HOST) == 2) {
                        if (disconnectBlockedDevices(null, daemonMode ? blTtlMs : 0L) || hasHidUuid(dev)) {
                            kickDevice(dev, "hid_detected_during_connect", daemonMode ? blTtlMs : 0L);
                            kickedHid = true;
                            break;
                        }
                    }
                    int sA2dp = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_A2DP);
                    int sLe = (Integer) baCls.getMethod("getProfileConnectionState", int.class).invoke(adapter, PROFILE_LE_AUDIO);
                    if (sA2dp == 2 || sLe == 2) {
                        if (daemonMode) resetRamFailure(addr, name);
                        return "CONNECTED|" + addr + "|" + name;
                    }
                    Thread.sleep(150L);
                }

                if (kickedHid) continue;
                reportFailure(addr, name, "connect_timeout", daemonMode, blTtlMs);
            } finally {
                pairingActive = false;
            }
        }
        return "NO_CONNECTED_AUDIO";
    }

    private static void reportFailure(String addr, String name, String reason, boolean daemonMode, long blTtlMs) {
        if (!daemonMode) {
            log("FAILED|" + addr + "|" + name + "|" + reason);
            return;
        }
        long sec = blTtlMs / 1000L;
        if (hidCancelled || isPermanentlyBlocked(addr, name)) {
            permanentlyBlockDevice(addr, name, null, "pairing_dialog_hid_blocked");
            log("FAILED (" + reason + ", permanently blacklisted HID/peripheral): " + name + " (" + addr + ")");
        } else if (pinCancelled) {
            blacklistRamDevice(addr, name, blTtlMs);
            log("FAILED (" + reason + ", " + sec + "s RAM blacklist): " + name + " (" + addr + ")");
        } else if (recordRamFailure(addr, name, blTtlMs)) {
            log("FAILED (" + reason + " -> " + sec + "s RAM blacklist): " + name + " (" + addr + ")");
        } else {
            log("FAILED (" + reason + ", will retry): " + name + " (" + addr + ")");
        }
    }

    private static void cmdScanAndConnect(long scanMs, Set<String> blacklist) throws Exception {
        String res = runScanAndConnectCycle(scanMs, blacklist, false, 0L);
        log(res);
        if (res.startsWith("CONNECTED|") || "ALREADY_CONNECTED".equals(res)) {
            System.exit(0);
        }
        System.exit(1);
    }

    private static void cmdDaemon(long scanMs, long blTtlMs, String devNameHint, String fgHint, boolean watchStdin) throws Exception {
        Runtime.getRuntime().addShutdownHook(new Thread("BtHelperShutdown") {
            public void run() {
                running = false;
                pairingActive = false;
                DialogWatcher dw = activeWatcher;
                if (dw != null) dw.shutdown();
                cancelDiscoveryQuietly();
            }
        });

        if (watchStdin) {
            Thread stdinGuard = new Thread("BtHelperStdinGuard") {
                public void run() {
                    try {
                        byte[] buf = new byte[64];
                        while (running) {
                            int n = System.in.read(buf);
                            if (n < 0) {
                                running = false;
                                cancelDiscoveryQuietly();
                                DialogWatcher dw = activeWatcher;
                                if (dw != null) dw.shutdown();
                                System.exit(0);
                            }
                        }
                    } catch (Throwable ignored) {
                        running = false;
                        System.exit(0);
                    }
                }
            };
            stdinGuard.setDaemon(true);
            stdinGuard.start();
        }

        DialogWatcher watcher = new DialogWatcher();
        activeWatcher = watcher;
        watcher.start();
        log("PLATFORM: " + (isHyperOs ? "HyperOS/MIUI (classic HyperRemoteDevicesAdapter discovery)" : "AOSP/Motorola (BLE+classic discovery)"));

        boolean inBt = false;
        boolean didInitDisc = false;
        String deviceName = (devNameHint != null && !devNameHint.isEmpty()) ? devNameHint : "Unknown";
        long lastPlaySentMs = 0L;
        long lastVolRestoreLogMs = 0L;
        long lastVolForceMs = 0L;
        long lastHidSweepMs = 0L;

        while (running) {
            long now = System.currentTimeMillis();
            if (now - lastHidSweepMs >= 1000L || hasHidConnectedFast()) {
                lastHidSweepMs = now;
                if (hasHidConnectedFast()) {
                    try { disconnectBlockedDevices(null, blTtlMs); } catch (Throwable ignored) {}
                }
            }

            BtRouteInfo bt = readBtRouteInfo(deviceName);
            if (bt.routed) {
                if (!bt.name.isEmpty()) deviceName = bt.name;

                if (!inBt) {
                    inBt = true;
                    didInitDisc = false;
                    volumeWarnHuntUntil = now + 4500L;
                    watcher.requestImmediateScan();

                    int[] vm = setVolume(-1);
                    lastVolForceMs = now;
                    lastVolRestoreLogMs = now;
                    if (vm != null && vm[0] < vm[1]) {
                        // Safe media volume warning may have popped; nudge watcher
                        watcher.requestImmediateScan();
                    }

                    MediaSnapshot ms = readMediaSnapshot(fgHint);
                    boolean shouldPlay = !ms.available || ms.isYoutube ||
                        ms.state == STATE_PAUSED || ms.state == STATE_BUFFERING ||
                        ms.state == STATE_STOPPED || ms.state == STATE_NONE;
                    if (shouldPlay && ms.state != STATE_PLAYING) {
                        dispatchMediaKey(true, ms.controller);
                        lastPlaySentMs = now;
                        log("CONNECTED to " + deviceName + " -> Sent PLAY at 100% volume");
                    } else {
                        log("CONNECTED to " + deviceName + " -> Volume 100% (no paused media session)");
                    }
                } else {
                    // Instant volume guard
                    int[] vm = getVolumeCurMax();
                    if (vm != null && vm[0] < vm[1]) {
                        boolean waitingSafeDlg = now < volumeWarnHuntUntil;
                        if (!waitingSafeDlg || now - lastVolForceMs >= 500L) {
                            int[] after = setVolume(-1);
                            lastVolForceMs = now;
                            volumeWarnHuntUntil = Math.max(volumeWarnHuntUntil, now + 3000L);
                            watcher.requestImmediateScan();
                            if (now - lastVolRestoreLogMs >= 700L) {
                                lastVolRestoreLogMs = now;
                                int targetMax = (after != null) ? after[1] : vm[1];
                                log("VOLUME RESTORED: " + vm[0] + " -> " + targetMax + " (100% on " + deviceName + ")");
                            }
                        }
                    } else if (vm != null && vm[0] >= vm[1]) {
                        volumeWarnHuntUntil = 0L;
                    }

                    // Instant anti-pause resume
                    MediaSnapshot ms = readMediaSnapshot(fgHint);
                    if (ms.state == STATE_PLAYING) {
                        lastPlaySentMs = 0L;
                    } else {
                        boolean pausedOrBuff = (ms.state == STATE_PAUSED || ms.state == STATE_BUFFERING);
                        boolean ytStopped = ms.isYoutube && (ms.state == STATE_STOPPED || ms.state == STATE_NONE) && ms.hasMetadata;
                        if ((pausedOrBuff || ytStopped) && (now - lastPlaySentMs >= 450L)) {
                            dispatchMediaKey(true, ms.controller);
                            if (ms.controller != null && now - lastPlaySentMs >= 900L && lastPlaySentMs > 0L) {
                                callControllerAction(ms.controller, true);
                            }
                            lastPlaySentMs = now;
                            log("PAUSE DETECTED: Resumed PLAY on " + deviceName);
                        }
                    }
                }

                Thread.sleep(150L);
            } else {
                if (inBt || !didInitDisc) {
                    inBt = false;
                    didInitDisc = true;
                    deviceName = "Unknown";
                    volumeWarnHuntUntil = 0L;
                    lastPlaySentMs = 0L;
                    dispatchMediaKey(false, null);
                    setVolume(0);
                    log("DISCONNECTED: Paused media and set volume to 0");
                }

                try { ensureBluetoothEnabled(); } catch (Throwable ignored) {}
                if (!running) break;

                log("DISCOVERING: Searching Bluetooth for random headphones/earbuds...");
                String res = runScanAndConnectCycle(scanMs, snapshotRamBlacklist(), true, blTtlMs);
                if (!running) break;

                if (res.startsWith("CONNECTED|")) {
                    String[] parts = res.split("\\|", 3);
                    if (parts.length >= 3 && !parts[2].isEmpty()) {
                        deviceName = parts[2];
                    }
                    // Short poll for audio routing to finish settling
                    for (int i = 0; i < 8 && running; i++) {
                        BtRouteInfo check = readBtRouteInfo(deviceName);
                        if (check.routed) break;
                        Thread.sleep(150L);
                    }
                } else if (!"ALREADY_CONNECTED".equals(res)) {
                    Thread.sleep(400L);
                }
            }
        }

        watcher.shutdown();
        cancelDiscoveryQuietly();
    }

    // ==================== Fast In-Process UI Dialog Watcher ====================
    private static class DialogWatcher {
        private volatile boolean active = true;
        private volatile boolean useUiAutomation = false;
        private Object uiAutomation = null;
        private Object handlerThread = null;
        private Thread loopThread = null;
        private final Object wakeLock = new Object();
        private final AtomicBoolean scanRequested = new AtomicBoolean(false);
        private volatile long lastTapMs = 0L;
        private volatile long lastFallbackMs = 0L;

        void start() {
            useUiAutomation = connectUiAutomation();
            loopThread = new Thread("BtHelperDialogWatcher") {
                public void run() {
                    long lastSweepMs = 0L;
                    while (active && running) {
                        try {
                            long now = System.currentTimeMillis();
                            boolean urgent = pairingActive || now < volumeWarnHuntUntil || scanRequested.getAndSet(false);
                            long minGap = urgent ? 80L : 350L;

                            if (useUiAutomation) {
                                if (urgent || (now - lastSweepMs >= minGap)) {
                                    lastSweepMs = now;
                                    scanUiAutomationWindows();
                                }
                                synchronized (wakeLock) {
                                    if (!scanRequested.get() && active && running) {
                                        wakeLock.wait(urgent ? 90L : 350L);
                                    }
                                }
                            } else {
                                if (urgent && (now - lastFallbackMs >= 500L)) {
                                    lastFallbackMs = now;
                                    fallbackTapDialog();
                                } else if (!urgent && (now - lastFallbackMs >= 1500L)) {
                                    lastFallbackMs = now;
                                    fallbackTapDialog();
                                }
                                synchronized (wakeLock) {
                                    if (!scanRequested.get() && active && running) {
                                        wakeLock.wait(urgent ? 180L : 600L);
                                    }
                                }
                            }
                        } catch (InterruptedException ignored) {
                        } catch (Throwable ignored) {}
                    }
                }
            };
            loopThread.setDaemon(true);
            loopThread.start();
        }

        void requestImmediateScan() {
            scanRequested.set(true);
            synchronized (wakeLock) {
                wakeLock.notifyAll();
            }
        }

        void shutdown() {
            active = false;
            synchronized (wakeLock) {
                wakeLock.notifyAll();
            }
            if (uiAutomation != null) {
                try {
                    uiAutomation.getClass().getMethod("disconnect").invoke(uiAutomation);
                } catch (Throwable ignored) {}
                uiAutomation = null;
            }
            if (handlerThread != null) {
                try {
                    handlerThread.getClass().getMethod("quitSafely").invoke(handlerThread);
                } catch (Throwable ignored) {}
                handlerThread = null;
            }
        }

        private boolean connectUiAutomation() {
            try {
                Class<?> htCls = Class.forName("android.os.HandlerThread");
                handlerThread = htCls.getConstructor(String.class).newInstance("UiAutoThread");
                htCls.getMethod("start").invoke(handlerThread);
                Object looper = htCls.getMethod("getLooper").invoke(handlerThread);

                Class<?> connCls = Class.forName("android.app.UiAutomationConnection");
                Object conn = connCls.getConstructor().newInstance();

                Class<?> iConnCls = Class.forName("android.app.IUiAutomationConnection");
                Class<?> uiaCls = Class.forName("android.app.UiAutomation");
                Constructor<?> ctor = uiaCls.getConstructor(Class.forName("android.os.Looper"), iConnCls);
                uiAutomation = ctor.newInstance(looper, conn);

                try {
                    uiaCls.getMethod("connect", int.class).invoke(uiAutomation, Integer.valueOf(FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES));
                } catch (NoSuchMethodException e) {
                    uiaCls.getMethod("connect").invoke(uiAutomation);
                }

                // Request interactive windows and real-time window events
                try {
                    Object info = uiaCls.getMethod("getServiceInfo").invoke(uiAutomation);
                    if (info != null) {
                        Field flagsF = info.getClass().getField("flags");
                        flagsF.setInt(info, flagsF.getInt(info) | FLAG_RETRIEVE_INTERACTIVE_WINDOWS);
                        Field evF = info.getClass().getField("eventTypes");
                        evF.setInt(info, evF.getInt(info) | TYPE_WINDOW_STATE_CHANGED | TYPE_WINDOW_CONTENT_CHANGED);
                        Field ntF = info.getClass().getField("notificationTimeout");
                        ntF.setLong(info, 20L);
                        uiaCls.getMethod("setServiceInfo", info.getClass()).invoke(uiAutomation, info);
                    }
                } catch (Throwable ignored) {}

                // Attach real-time AccessibilityEvent listener via Proxy
                try {
                    Class<?> listenerCls = Class.forName("android.app.UiAutomation$OnAccessibilityEventListener");
                    Object listener = Proxy.newProxyInstance(
                        listenerCls.getClassLoader(),
                        new Class<?>[] { listenerCls },
                        new InvocationHandler() {
                            public Object invoke(Object proxy, Method method, Object[] args) {
                                if ("onAccessibilityEvent".equals(method.getName()) && args != null && args.length == 1 && args[0] != null) {
                                    try {
                                        Object pkgObj = args[0].getClass().getMethod("getPackageName").invoke(args[0]);
                                        String pkg = pkgObj == null ? "" : pkgObj.toString();
                                        if (isInterestingPackage(pkg)) {
                                            requestImmediateScan();
                                        }
                                    } catch (Throwable ignored) {}
                                }
                                return null;
                            }
                        }
                    );
                    uiaCls.getMethod("setOnAccessibilityEventListener", listenerCls).invoke(uiAutomation, listener);
                } catch (Throwable ignored) {}

                log("UI_WATCHER: Instant UiAutomation active");
                return true;
            } catch (Throwable t) {
                log("UI_WATCHER: Fallback mode (" + t.getClass().getSimpleName() + ")");
                uiAutomation = null;
                if (handlerThread != null) {
                    try { handlerThread.getClass().getMethod("quitSafely").invoke(handlerThread); } catch (Throwable ignored) {}
                    handlerThread = null;
                }
                return false;
            }
        }

        private boolean isInterestingPackage(String pkg) {
            if (pkg == null || pkg.isEmpty()) return false;
            String lc = pkg.toLowerCase(Locale.ROOT);
            return lc.contains("systemui") || lc.equals("android") ||
                lc.contains("bluetooth") || lc.contains("settings") ||
                lc.contains("securitycenter") || lc.contains("audiomonitor");
        }

        private void scanUiAutomationWindows() {
            if (uiAutomation == null) return;
            long now = System.currentTimeMillis();
            if (now - lastTapMs < 250L) return;

            List<Object> roots = new ArrayList<Object>();
            try {
                List<?> wins = (List<?>) uiAutomation.getClass().getMethod("getWindows").invoke(uiAutomation);
                if (wins != null) {
                    for (Object w : wins) {
                        if (w == null) continue;
                        try {
                            Object r = w.getClass().getMethod("getRoot").invoke(w);
                            if (r != null) roots.add(r);
                        } catch (Throwable ignored) {}
                    }
                }
            } catch (Throwable ignored) {}

            if (roots.isEmpty()) {
                try {
                    Object r = uiAutomation.getClass().getMethod("getRootInActiveWindow").invoke(uiAutomation);
                    if (r != null) roots.add(r);
                } catch (Throwable ignored) {}
            }

            boolean acted = false;
            for (Object root : roots) {
                if (!acted) {
                    try {
                        acted = inspectRootNode(root);
                    } catch (Throwable ignored) {}
                }
                safeRecycle(root);
            }
        }

        private class NodeSnap {
            Object node;
            String cls = "";
            String text = "";
            String desc = "";
            String viewId = "";
            boolean checkable = false;
            boolean checked = false;
            boolean clickable = false;
            boolean enabled = false;
        }

        private void collectNodes(Object node, List<NodeSnap> out, StringBuilder allText, int depth) {
            if (node == null || depth > 25 || out.size() > 250) return;
            NodeSnap s = new NodeSnap();
            s.node = node;
            try {
                Object v = node.getClass().getMethod("getClassName").invoke(node);
                if (v != null) s.cls = v.toString();
            } catch (Throwable ignored) {}
            try {
                Object v = node.getClass().getMethod("getText").invoke(node);
                if (v != null) s.text = v.toString().trim();
            } catch (Throwable ignored) {}
            try {
                Object v = node.getClass().getMethod("getContentDescription").invoke(node);
                if (v != null) s.desc = v.toString().trim();
            } catch (Throwable ignored) {}
            try {
                Object v = node.getClass().getMethod("getViewIdResourceName").invoke(node);
                if (v != null) s.viewId = v.toString();
            } catch (Throwable ignored) {}
            try { s.checkable = (Boolean) node.getClass().getMethod("isCheckable").invoke(node); } catch (Throwable ignored) {}
            try { s.checked = (Boolean) node.getClass().getMethod("isChecked").invoke(node); } catch (Throwable ignored) {}
            try { s.clickable = (Boolean) node.getClass().getMethod("isClickable").invoke(node); } catch (Throwable ignored) {}
            try { s.enabled = (Boolean) node.getClass().getMethod("isEnabled").invoke(node); } catch (Throwable ignored) {}

            if (!s.text.isEmpty()) allText.append(' ').append(s.text);
            if (!s.desc.isEmpty()) allText.append(' ').append(s.desc);
            out.add(s);

            int count = 0;
            try { count = (Integer) node.getClass().getMethod("getChildCount").invoke(node); } catch (Throwable ignored) {}
            for (int i = 0; i < count; i++) {
                try {
                    Object child = node.getClass().getMethod("getChild", int.class).invoke(node, Integer.valueOf(i));
                    if (child != null) collectNodes(child, out, allText, depth + 1);
                } catch (Throwable ignored) {}
            }
        }

        private boolean inspectRootNode(Object root) {
            String pkg = "";
            try {
                Object p = root.getClass().getMethod("getPackageName").invoke(root);
                if (p != null) pkg = p.toString();
            } catch (Throwable ignored) {}

            if (!isInterestingPackage(pkg)) return false;

            List<NodeSnap> nodes = new ArrayList<NodeSnap>();
            StringBuilder allText = new StringBuilder();
            collectNodes(root, nodes, allText, 0);

            boolean acted = false;
            try {
                String fullText = allText.toString();
                String pkgLc = pkg.toLowerCase(Locale.ROOT);

                // Ignore full NotificationShade swipe-down panel for BT pairing
                boolean isSystemUi = pkgLc.contains("systemui") || pkgLc.equals("android");
                boolean isBtPkg = pkgLc.contains("bluetooth") || pkgLc.contains("settings");

                boolean hasEditText = false;
                boolean hasPairBtn = false;
                NodeSnap posBtn = null;
                NodeSnap negBtn = null;
                NodeSnap safePosBtn = null;
                NodeSnap pairBtn = null;
                NodeSnap cancelBtn = null;
                NodeSnap denyBtn = null;

                for (NodeSnap s : nodes) {
                    if (!s.enabled) continue;
                    String label = !s.text.isEmpty() ? s.text : s.desc;
                    if (s.cls.contains("EditText")) hasEditText = true;
                    if (s.viewId.endsWith("button1")) posBtn = s;
                    if (s.viewId.endsWith("button2")) negBtn = s;

                    if (!label.isEmpty()) {
                        if (PAIR_BTN_PATTERN.matcher(label).matches() &&
                            (label.toLowerCase(Locale.ROOT).contains("pair") || isBtPkg)) {
                            if (label.toLowerCase(Locale.ROOT).contains("pair")) hasPairBtn = true;
                            if (pairBtn == null) pairBtn = s;
                        }
                        if (SAFE_VOL_POS_BTN_PATTERN.matcher(label).matches() && safePosBtn == null) {
                            safePosBtn = s;
                        }
                        if (CANCEL_BTN_PATTERN.matcher(label).matches() && cancelBtn == null) {
                            cancelBtn = s;
                        }
                        if (DENY_PERM_BTN_PATTERN.matcher(label).matches() && denyBtn == null) {
                            denyBtn = s;
                        }
                    }
                }

                // 1. Android 16 / HyperOS 3 Safe Media Volume / Loud Hearing confirmation dialog
                boolean safeTextMatch = SAFE_VOL_TEXT_PATTERN.matcher(fullText).find();
                boolean looksLikeVolDialog = safeTextMatch && (isSystemUi || pkgLc.contains("settings") || pkgLc.contains("securitycenter") || pkgLc.contains("audiomonitor")) &&
                    (posBtn != null || safePosBtn != null) && !hasPairBtn;
                if (looksLikeVolDialog) {
                    NodeSnap target = (safePosBtn != null) ? safePosBtn : posBtn;
                    if (target != null && clickNodeOrInject(target.node)) {
                        lastTapMs = System.currentTimeMillis();
                        volumeWarnHuntUntil = System.currentTimeMillis() + 1000L;
                        String btnLabel = !target.text.isEmpty() ? target.text : "button1";
                        log("VOLUME_DLG: Auto-tapped '" + btnLabel + "' (" + pkg + ")");
                        acted = true;
                    }
                }

                // 2. Standalone Contacts / Messages permission dialog -> always "Don't allow"
                if (!acted && !hasPairBtn && PERM_MSG_PATTERN.matcher(fullText).find() && (isBtPkg || pkgLc.contains("permission"))) {
                    NodeSnap target = (denyBtn != null) ? denyBtn : negBtn;
                    if (target != null && clickNodeOrInject(target.node)) {
                        lastTapMs = System.currentTimeMillis();
                        log("SECURITY: Denied contacts/messages access (" + pkg + ")");
                        acted = true;
                    }
                }

                // 3. Bluetooth Pairing dialog
                if (!acted && (isBtPkg || PAIR_DIALOG_TEXT_PATTERN.matcher(fullText).find()) &&
                    (hasPairBtn || PAIR_DIALOG_TEXT_PATTERN.matcher(fullText).find()) &&
                    (posBtn != null || pairBtn != null || negBtn != null || cancelBtn != null)) {

                    // Uncheck any checked contacts/messages access checkbox first
                    for (NodeSnap s : nodes) {
                        if (s.enabled && (s.checkable || s.cls.contains("CheckBox")) && s.checked) {
                            clickNodeOrInject(s.node);
                        }
                    }

                    if (hasEditText) {
                        NodeSnap target = (cancelBtn != null) ? cancelBtn : negBtn;
                        if (target != null && clickNodeOrInject(target.node)) {
                            pinCancelled = true;
                            lastTapMs = System.currentTimeMillis();
                            log("SECURITY: Cancelled pairing-code prompt (" + pkg + ")");
                            acted = true;
                        }
                    } else if (HID_KW_PATTERN.matcher(fullText).find()) {
                        NodeSnap target = (cancelBtn != null) ? cancelBtn : negBtn;
                        if (target != null && clickNodeOrInject(target.node)) {
                            hidCancelled = true;
                            lastTapMs = System.currentTimeMillis();
                            log("SECURITY: Cancelled pairing prompt for blocked peripheral/HID (" + pkg + ")");
                            acted = true;
                        }
                    } else {
                        NodeSnap target = (pairBtn != null) ? pairBtn : posBtn;
                        if (target != null && clickNodeOrInject(target.node)) {
                            lastTapMs = System.currentTimeMillis();
                            String btnLabel = !target.text.isEmpty() ? target.text : "button1";
                            log("PAIRING: Auto-tapped '" + btnLabel + "' (" + pkg + ")");
                            acted = true;
                        }
                    }
                }
            } finally {
                for (int i = 1; i < nodes.size(); i++) {
                    safeRecycle(nodes.get(i).node);
                }
            }
            return acted;
        }

        private boolean clickNodeOrInject(Object node) {
            if (node == null) return false;
            Object cur = node;
            for (int up = 0; up < 4 && cur != null; up++) {
                boolean clickable = false;
                try { clickable = (Boolean) cur.getClass().getMethod("isClickable").invoke(cur); } catch (Throwable ignored) {}
                if (clickable) {
                    try {
                        boolean ok = (Boolean) cur.getClass().getMethod("performAction", int.class).invoke(cur, Integer.valueOf(ACTION_CLICK));
                        if (ok) {
                            if (cur != node) safeRecycle(cur);
                            return true;
                        }
                    } catch (Throwable ignored) {}
                }
                Object parent = null;
                try { parent = cur.getClass().getMethod("getParent").invoke(cur); } catch (Throwable ignored) {}
                if (cur != node) safeRecycle(cur);
                cur = parent;
            }
            if (cur != null && cur != node) safeRecycle(cur);

            // In-process touch injection fallback on node bounds (no shell fork)
            if (rectCls != null && motionEventCls != null && uiAutomation != null) {
                try {
                    Object rect = rectCls.getConstructor().newInstance();
                    node.getClass().getMethod("getBoundsInScreen", rectCls).invoke(node, rect);
                    int cx = (Integer) rectCls.getMethod("centerX").invoke(rect);
                    int cy = (Integer) rectCls.getMethod("centerY").invoke(rect);
                    if (cx > 0 && cy > 0) {
                        return injectTap(cx, cy);
                    }
                } catch (Throwable ignored) {}
            }
            return false;
        }

        private boolean injectTap(float x, float y) {
            try {
                long downTime = uptimeMillis();
                Method obtain = motionEventCls.getMethod("obtain", long.class, long.class, int.class, float.class, float.class, int.class);
                Object down = obtain.invoke(null, downTime, downTime, 0, x, y, 0);
                Object up = obtain.invoke(null, downTime, downTime + 25L, 1, x, y, 0);
                Method setSource = motionEventCls.getMethod("setSource", int.class);
                setSource.invoke(down, Integer.valueOf(SOURCE_TOUCHSCREEN));
                setSource.invoke(up, Integer.valueOf(SOURCE_TOUCHSCREEN));
                Method inject = uiAutomation.getClass().getMethod("injectInputEvent", Class.forName("android.view.InputEvent"), boolean.class);
                boolean r1 = (Boolean) inject.invoke(uiAutomation, down, Boolean.TRUE);
                boolean r2 = (Boolean) inject.invoke(uiAutomation, up, Boolean.TRUE);
                motionEventCls.getMethod("recycle").invoke(down);
                motionEventCls.getMethod("recycle").invoke(up);
                return r1 && r2;
            } catch (Throwable ignored) {
                return false;
            }
        }

        private void safeRecycle(Object node) {
            if (node == null) return;
            try { node.getClass().getMethod("recycle").invoke(node); } catch (Throwable ignored) {}
        }

        // Fallback watcher if UiAutomation is unavailable
        private void fallbackTapDialog() {
            String focus = runShellCmd("dumpsys", "window", "displays");
            boolean hasBt = focus.contains("com.xiaomi.bluetooth") || focus.contains("BluetoothPairingDialog") ||
                focus.contains("BluetoothPairing") || focus.contains("PairingActivity") ||
                focus.contains("BluetoothPermissionActivity") || focus.contains("BluetoothPermission");
            boolean hasVolCheck = System.currentTimeMillis() < volumeWarnHuntUntil &&
                (focus.contains("mCurrentFocus=") && (focus.contains("SysUI") || focus.contains("systemui") ||
                    focus.contains("AlertDialog") || focus.contains("Volume") ||
                    focus.contains("SafetyWarning") || focus.contains("CsdWarning")));
            if (!hasBt && !hasVolCheck) return;

            String xmlPath = "/data/local/tmp/bt_ui.xml";
            runShellCmd("uiautomator", "dump", "--compressed", xmlPath);
            String xml = "";
            File f = new File(xmlPath);
            if (f.exists() && f.length() > 0) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line).append('\n');
                    xml = sb.toString();
                } catch (Throwable ignored) {}
                f.delete();
            }
            if (xml.isEmpty()) return;

            String[] parts = xml.split("<");
            // 1. Safe volume dialog
            if (SAFE_VOL_TEXT_PATTERN.matcher(xml).find() && !Pattern.compile("text=\"(Pair|Pair &amp; connect|Pair & connect)\"", Pattern.CASE_INSENSITIVE).matcher(xml).find()) {
                int[] xy = findBounds(parts, SAFE_VOL_POS_BTN_PATTERN, "button1", false);
                if (xy != null) {
                    runShellCmd("input", "tap", String.valueOf(xy[0]), String.valueOf(xy[1]));
                    lastTapMs = System.currentTimeMillis();
                    log("VOLUME_DLG: Auto-tapped raise/yes (" + xy[0] + "," + xy[1] + ")");
                    return;
                }
            }

            if (!hasBt) return;

            // 2. Standalone contacts/messages permission dialog
            boolean hasPair = Pattern.compile("text=\"(Pair|Pair &amp; connect|Pair & connect)\"", Pattern.CASE_INSENSITIVE).matcher(xml).find();
            if (!hasPair && PERM_MSG_PATTERN.matcher(xml).find()) {
                int[] xy = findBounds(parts, DENY_PERM_BTN_PATTERN, "button2", false);
                if (xy != null) {
                    runShellCmd("input", "tap", String.valueOf(xy[0]), String.valueOf(xy[1]));
                    lastTapMs = System.currentTimeMillis();
                    log("SECURITY: Denied contacts/messages access (" + xy[0] + "," + xy[1] + ")");
                    return;
                }
            }

            // 3. Uncheck contacts/messages checkbox first
            for (String p : parts) {
                if (p.contains("CheckBox") && p.contains("checked=\"true\"") && p.contains("enabled=\"true\"")) {
                    int[] cxy = parseBounds(p);
                    if (cxy != null) runShellCmd("input", "tap", String.valueOf(cxy[0]), String.valueOf(cxy[1]));
                }
            }

            boolean cancelPin = xml.contains("EditText");
            boolean cancelHid = HID_KW_PATTERN.matcher(xml).find();
            int[] xy = (cancelPin || cancelHid)
                ? findBounds(parts, CANCEL_BTN_PATTERN, "button2", false)
                : findBounds(parts, PAIR_BTN_PATTERN, "button1", false);
            if (xy != null) {
                runShellCmd("input", "tap", String.valueOf(xy[0]), String.valueOf(xy[1]));
                lastTapMs = System.currentTimeMillis();
                if (cancelPin) {
                    pinCancelled = true;
                    log("SECURITY: Cancelled pairing-code prompt (" + xy[0] + "," + xy[1] + ")");
                } else if (cancelHid) {
                    hidCancelled = true;
                    log("SECURITY: Cancelled pairing prompt for blocked peripheral/HID (" + xy[0] + "," + xy[1] + ")");
                } else {
                    log("PAIRING: Auto-tapped Pair (" + xy[0] + "," + xy[1] + ")");
                }
            }
        }

        private int[] findBounds(String[] parts, Pattern textPat, String idSuffix, boolean requireClickable) {
            Pattern textAttr = Pattern.compile("text=\"([^\"]*)\"");
            for (String p : parts) {
                if (!p.contains("enabled=\"true\"")) continue;
                boolean matchId = p.contains("clickable=\"true\"") && p.contains("resource-id=\"") && p.contains(idSuffix + "\"");
                boolean matchText = false;
                if (!requireClickable || p.contains("clickable=\"true\"")) {
                    Matcher tm = textAttr.matcher(p);
                    if (tm.find() && textPat.matcher(tm.group(1)).matches()) {
                        matchText = true;
                    }
                }
                if (matchId || matchText) {
                    int[] xy = parseBounds(p);
                    if (xy != null) return xy;
                }
            }
            return null;
        }

        private int[] parseBounds(String nodeStr) {
            Matcher bm = BOUNDS_PATTERN.matcher(nodeStr);
            if (!bm.find()) return null;
            int x1 = Integer.parseInt(bm.group(1));
            int y1 = Integer.parseInt(bm.group(2));
            int x2 = Integer.parseInt(bm.group(3));
            int y2 = Integer.parseInt(bm.group(4));
            return new int[] { (x1 + x2) / 2, (y1 + y2) / 2 };
        }
    }
}
