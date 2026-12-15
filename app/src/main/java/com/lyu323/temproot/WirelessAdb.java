package com.lyu323.temproot;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Handler;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.FileReader;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * 内置无线调试状态机 v8。
 *
 * 修复 v7 的 ECONNREFUSED：mDNS 缓存下来的 pairingPort 是「与设备配对」弹窗打开期间
 * 的临时监听端口，弹窗一关 adbd 立即停止监听，再拿旧端口去连必然 Connection refused。
 * 现在：
 *  - 每次配对前从 /proc/net/tcp(6) 读当前真正 LISTEN 的本机端口（不依赖 mDNS 缓存）
 *  - 候选 = 最新解析出的 pairing 端口 + 所有高位 LISTEN 端口（排除连接端口）
 *  - 每个候选先 127.0.0.1 再 wlan IP，2.5s 快速失败即换下一个
 *  - 握手成功但 SPAKE2 失败 → 明确判「配对码错误」，不再误报端口问题
 */
public class WirelessAdb {

    public interface Log { void onLog(String s); }
    public interface PairCallback { void onPaired(boolean ok); }

    public static final String TYPE_PAIRING = "_adb-tls-pairing._tcp";
    public static final String TYPE_CONNECT = "_adb-tls-connect._tcp";

    private static WirelessAdb INSTANCE;
    public static synchronized WirelessAdb get(Context c) {
        if (INSTANCE == null) INSTANCE = new WirelessAdb(c.getApplicationContext());
        return INSTANCE;
    }

    private final Context ctx;
    private final Handler h = new Handler(Looper.getMainLooper());
    private Log log;
    private PairCallback pairCb;
    public volatile int pairingPort = -1, connectPort = -1;
    public volatile long pairingSeenAt = 0, connectSeenAt = 0;
    public volatile String pairingHost = "127.0.0.1", connectHost = "127.0.0.1";
    public volatile boolean paired = false, connected = false;
    public volatile String lastResult = "";
    private AdbKey key;
    private NsdManager nsd;
    private NsdManager.DiscoveryListener pairListener, connListener;
    private volatile boolean discovering;

    private WirelessAdb(Context c) { ctx = c; }

    public void setLog(Log l) { log = l; }
    public void setPairCallback(PairCallback c) { pairCb = c; }
    public void firePaired(final boolean ok) {
        if (pairCb != null) h.post(new Runnable() {
            public void run() { try { pairCb.onPaired(ok); } catch (Throwable ignored) {} }
        });
    }
    private void say(final String s) {
        if (log != null) h.post(new Runnable() { public void run() { try { log.onLog(s); } catch (Throwable ignored) {} } });
    }

    public AdbKey key() {
        if (key == null) try { key = new AdbKey(ctx, "airoot"); } catch (Throwable t) { say("密钥生成失败：" + t); }
        return key;
    }

    public void forceDiscovery() {
        stopDiscovery();
        pairingPort = -1; connectPort = -1;
        startDiscovery();
    }

    public void startDiscovery() {
        if (discovering) return;
        discovering = true;
        try {
            nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
            pairListener = listener(TYPE_PAIRING, true);
            connListener = listener(TYPE_CONNECT, false);
            nsd.discoverServices(TYPE_PAIRING, NsdManager.PROTOCOL_DNS_SD, pairListener);
            nsd.discoverServices(TYPE_CONNECT, NsdManager.PROTOCOL_DNS_SD, connListener);
            say("mDNS 搜索已启动（配对服务 + 连接服务），同时启用 /proc/net/tcp 实扫兜底");
        } catch (Throwable t) { say("mDNS 启动失败：" + t); discovering = false; }
    }

    public void stopDiscovery() {
        discovering = false;
        try {
            if (nsd != null && pairListener != null) nsd.stopServiceDiscovery(pairListener);
            if (nsd != null && connListener != null) nsd.stopServiceDiscovery(connListener);
        } catch (Throwable ignored) {}
    }

    private NsdManager.DiscoveryListener listener(String type, final boolean isPair) {
        return new NsdManager.DiscoveryListener() {
            public void onDiscoveryStarted(String t) { }
            public void onDiscoveryStopped(String t) { }
            public void onServiceFound(NsdServiceInfo info) {
                try { nsd.resolveService(info, resolve(isPair)); } catch (Throwable ignored) {}
            }
            public void onServiceLost(NsdServiceInfo info) { if (isPair) pairingPort = -1; }
            public void onStartDiscoveryFailed(String t, int e) { say("mDNS 搜索失败 " + t + " err=" + e); }
            public void onStopDiscoveryFailed(String t, int e) { }
        };
    }

    private NsdManager.ResolveListener resolve(final boolean isPair) {
        return new NsdManager.ResolveListener() {
            public void onResolveFailed(NsdServiceInfo i, int e) { }
            public void onServiceResolved(NsdServiceInfo i) {
                int p = i.getPort();
                if (p <= 0) return;
                String host = "127.0.0.1";
                try {
                    InetAddress a = i.getHost();
                    if (a != null && (a.isLoopbackAddress() || isLocal(a)))
                        host = a.getHostAddress();
                } catch (Throwable ignored) {}
                if (isPair) {
                    pairingPort = p; pairingSeenAt = System.currentTimeMillis(); pairingHost = host;
                    say("✔ 实时发现配对端口 " + p + "（" + host + "）；请在系统弹窗显示期间完成配对");
                } else {
                    connectPort = p; connectSeenAt = System.currentTimeMillis(); connectHost = host;
                    say("✔ 实时发现 ADB 连接端口 " + p + "（" + host + "）");
                }
            }
        };
    }

    private static boolean isLocal(InetAddress a) {
        try {
            for (Enumeration<NetworkInterface> e = NetworkInterface.getNetworkInterfaces(); e.hasMoreElements();) {
                for (Enumeration<InetAddress> x = e.nextElement().getInetAddresses(); x.hasMoreElements();) {
                    if (x.nextElement().getHostAddress().equals(a.getHostAddress())) return true;
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    /** 本机所有 LISTEN 的 TCP 端口（读 /proc/net/tcp + tcp6，普通 App 可读） */
    public List<Integer> listeningPorts() {
        List<Integer> r = new ArrayList<Integer>();
        for (String f : new String[]{"/proc/net/tcp", "/proc/net/tcp6"}) {
            BufferedReader br = null;
            try {
                br = new BufferedReader(new FileReader(f));
                String l; br.readLine();
                while ((l = br.readLine()) != null) {
                    String[] a = l.trim().split("\\s+");
                    if (a.length < 4 || !a[3].equalsIgnoreCase("0A")) continue; // 0A = LISTEN
                    int c = a[1].lastIndexOf(':');
                    if (c < 0) continue;
                    int p = Integer.parseInt(a[1].substring(c + 1), 16);
                    if (p > 1024 && !r.contains(p)) r.add(p);
                }
            } catch (Throwable ignored) {}
            finally { if (br != null) try { br.close(); } catch (Exception ignored) {} }
        }
        Collections.sort(r);
        return r;
    }

    public List<String> hostCandidates() {
        List<String> r = new ArrayList<String>();
        // mDNS 广播出来的地址优先（adbd pairing server 常只绑该地址或 [::] ）
        if (!pairingHost.equals("127.0.0.1")) r.add(pairingHost);
        r.add("127.0.0.1");
        r.add("::1");
        r.add("localhost");
        try {
            for (Enumeration<NetworkInterface> e = NetworkInterface.getNetworkInterfaces(); e.hasMoreElements();) {
                for (Enumeration<InetAddress> x = e.nextElement().getInetAddresses(); x.hasMoreElements();) {
                    InetAddress a = x.nextElement();
                    if (a instanceof java.net.Inet4Address && !a.isLoopbackAddress()
                            && !r.contains(a.getHostAddress())) r.add(a.getHostAddress());
                }
            }
        } catch (Throwable ignored) {}
        return r;
    }

    /** 用通知栏输入的配对码完成配对：实扫端口 + 多地址 + 快速失败重试 */
    public boolean pair(String code) {
        if (code == null || code.trim().length() < 4) {
            lastResult = "配对码无效，请输入系统弹窗显示的 6 位 WLAN 配对码"; return false;
        }
        AdbKey k = key();
        if (k == null) { lastResult = "密钥不可用"; return false; }
        forceDiscovery();
        // 给 mDNS 一点时间拿到最新端口（不阻塞太久，实扫兜底）
        for (int i = 0; i < 6 && pairingPort <= 0; i++) {
            try { Thread.sleep(300); } catch (Exception ignored) {}
        }
        List<Integer> ports = new ArrayList<Integer>();
        if (pairingPort > 0) ports.add(pairingPort);
        for (int p : listeningPorts()) {
            if (p != connectPort && p != pairingPort && p >= 30000 && p <= 60000
                    && !ports.contains(p)) ports.add(p);
        }
        if (ports.isEmpty()) {
            lastResult = "本机没有监听中的配对端口：请打开「开发者选项 → 无线调试 → 使用配对码配对设备」，保持弹窗不关再试";
            say("✘ " + lastResult);
            return false;
        }
        say("配对候选端口 " + ports + "（来自 mDNS + /proc/net/tcp 实扫）");
        boolean handshake = false;
        for (int p : ports) {
            for (String host : hostCandidates()) {
                try {
                    say("→ 尝试 " + host + ":" + p);
                    boolean ok = new AdbPairingClient(host, p, code, k, 2500).start();
                    if (ok) {
                        paired = true; pairingPort = p;
                        lastResult = "配对成功（" + host + ":" + p + "），ADB 已信任本应用密钥";
                        say("✔ " + lastResult);
                        // 配对后连接端口常变化，重新发现再验证
                        forceDiscovery();
                        for (int i = 0; i < 10 && connectPort <= 0; i++) {
                            try { Thread.sleep(300); } catch (Exception ignored) {}
                        }
                        testConnect();
                        return true;
                    }
                } catch (Throwable t) {
                    String m = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
                    say("· " + host + ":" + p + " → " + m);
                    if (m.contains("配对码错误") || m.contains("SPAKE2") || m.contains("PeerInfo") || m.contains("decrypt")) {
                        handshake = true;
                        say("✘ " + host + ":" + p + " 握手成功但密钥协商失败：配对码可能错误");
                    }
                    if (m.contains("TLS exporter") || m.contains("exporter")) {
                        lastResult = "TLS 密钥导出不可用（需 Android 11+ Conscrypt）；本版提权无需此通道，可忽略配对失败";
                    }
                }
            }
        }
        if (lastResult.startsWith("TLS 密钥导出不可用")) { say("✘ " + lastResult); return false; }
        lastResult = handshake
                ? "配对码错误：端口与 TLS 握手都正常，请重新打开「使用配对码配对设备」拿新码"
                : "可选通道配对未完成（系统弹窗关闭后 adbd 不再监听配对端口，且 /proc/net/tcp 对普通 App 有 UID 过滤）。"
                  + "本版提权已不依赖此通道，可直接回「一键提权」；需要备用通道时保持弹窗打开再点通知的「重新搜索」";
        say("✘ " + lastResult);
        return false;
    }

    /** 第 4 步：验证连接可用（连接端口也用实扫兜底） */
    public boolean testConnect() {
        AdbKey k = key();
        if (k == null) return false;
        List<Integer> ports = new ArrayList<Integer>();
        if (connectPort > 0) ports.add(connectPort);
        for (int p : listeningPorts()) if (p != pairingPort && !ports.contains(p) && p >= 30000) ports.add(p);
        for (int p : ports) {
            for (String host : hostCandidates()) {
                AdbClient c = null;
                try {
                    c = new AdbClient(host, p, k, true);
                    c.connect();
                    String id = c.shell("id", 6000).trim();
                    if (id.contains("uid=2000") || id.contains("shell") || id.contains("uid=0")) {
                        connected = true; connectPort = p; connectHost = host;
                        lastResult = "ADB shell 通道已就绪（" + host + ":" + p + "）：" + id.replace('\n', ' ');
                        say("✔ " + lastResult);
                        return true;
                    }
                } catch (Throwable ignored) {
                } finally { if (c != null) c.close(); }
            }
        }
        lastResult = "连接验证未通过（尚未配对或无线调试已关闭）";
        say("✘ " + lastResult);
        return false;
    }

    /** 以 shell(uid=2000) 权限执行任意命令 */
    public String shell(String cmd, int timeoutMs) {
        AdbKey k = key();
        if (k == null) return "密钥不可用";
        List<Integer> ports = new ArrayList<Integer>();
        if (connectPort > 0) ports.add(connectPort);
        for (int p : listeningPorts()) if (!ports.contains(p) && p >= 30000) ports.add(p);
        for (int p : ports) {
            for (String host : hostCandidates()) {
                AdbClient c = null;
                try {
                    c = new AdbClient(host, p, k, true);
                    c.connect();
                    String r = c.shell(cmd, timeoutMs);
                    if (!r.startsWith("[")) { connectPort = p; connectHost = host; connected = true; return r; }
                } catch (Throwable ignored) {
                } finally { if (c != null) c.close(); }
            }
        }
        return "未建立 ADB shell 通道";
    }

    public String[] status() {
        return new String[]{
                "① 检测 ADB 端口：" + (connectPort > 0 ? "✔ " + connectPort : "等待无线调试开启"),
                "② 检测配对状态：" + (paired ? "✔ 已配对" : (pairingPort > 0 ? "配对端口 " + pairingPort + "，等通知栏输码" : "等系统弹出配对码")),
                "③ 连接 ADB 服务：" + (connectPort > 0 ? "端口已就绪" : "等待中"),
                "④ 验证连接状态：" + (connected ? "✔ shell 可用" : "等待中"),
                (lastResult.isEmpty() ? "提示：开发者选项 → 无线调试 → 使用配对码配对设备（保持弹窗不关）" : lastResult)
        };
    }
}
