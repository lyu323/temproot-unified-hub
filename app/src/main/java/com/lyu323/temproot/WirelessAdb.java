package com.lyu323.temproot;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Handler;
import android.os.Looper;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Enumeration;

/** 内置无线调试状态机：mDNS 发现端口 → 配对 → TLS ADB 连接 → shell 通道。 */
public class WirelessAdb {

    public interface Log { void onLog(String s); }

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
    public volatile int pairingPort = -1, connectPort = -1;
    public volatile boolean paired = false, connected = false;
    public volatile String lastResult = "";
    private AdbKey key;
    private NsdManager nsd;
    private NsdManager.DiscoveryListener pairListener, connListener;
    private boolean discovering;

    private WirelessAdb(Context c) { ctx = c; }

    public void setLog(Log l) { log = l; }
    private void say(String s) {
        if (log != null) h.post(new Runnable() { public void run() { try { log.onLog(s); } catch (Throwable ignored) {} } });
    }

    public AdbKey key() {
        if (key == null) try { key = new AdbKey(ctx, "airoot"); } catch (Throwable t) { say("密钥生成失败：" + t); }
        return key;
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
            say("mDNS 搜索已启动：配对服务 + 连接服务");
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
            public void onDiscoveryStarted(String t) { say("搜索 " + t); }
            public void onDiscoveryStopped(String t) { }
            public void onServiceFound(NsdServiceInfo info) {
                try { nsd.resolveService(info, resolve(isPair)); } catch (Throwable ignored) {}
            }
            public void onServiceLost(NsdServiceInfo info) { }
            public void onStartDiscoveryFailed(String t, int e) { say("搜索失败 " + t + " err=" + e); }
            public void onStopDiscoveryFailed(String t, int e) { }
        };
    }

    private NsdManager.ResolveListener resolve(final boolean isPair) {
        return new NsdManager.ResolveListener() {
            public void onResolveFailed(NsdServiceInfo i, int e) { }
            public void onServiceResolved(NsdServiceInfo i) {
                int p = i.getPort();
                if (p <= 0) return;
                // 只接受本机广播的服务，避免连到局域网其它设备
                try {
                    InetAddress host = i.getHost();
                    boolean local = host.isLoopbackAddress() || isLocal(host);
                    if (!local) return;
                } catch (Throwable ignored) {}
                if (isPair) { pairingPort = p; say("✔ 发现配对端口 " + p); }
                else { connectPort = p; say("✔ 发现 ADB 连接端口 " + p); testConnect(); }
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

    /** 用通知栏输入的配对码完成配对 */
    public boolean pair(String code) {
        if (pairingPort <= 0) { lastResult = "尚未发现配对端口，请打开「开发者选项 → 无线调试 → 使用配对码配对设备」"; return false; }
        AdbKey k = key();
        if (k == null) { lastResult = "密钥不可用"; return false; }
        try {
            say("正在用配对码连接 127.0.0.1:" + pairingPort + " …");
            boolean ok = new AdbPairingClient("127.0.0.1", pairingPort, code, k).start();
            paired = ok;
            lastResult = ok ? "配对成功，ADB 已信任本应用密钥" : "配对失败";
            say(ok ? "✔ " + lastResult : "✘ " + lastResult);
            if (ok && connectPort > 0) testConnect();
            return ok;
        } catch (Throwable t) {
            lastResult = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
            say("✘ 配对失败：" + lastResult);
            return false;
        }
    }

    /** 第 4 步：验证连接可用 */
    public boolean testConnect() {
        if (connectPort <= 0) return false;
        AdbKey k = key();
        if (k == null) return false;
        AdbClient c = null;
        try {
            c = new AdbClient("127.0.0.1", connectPort, k, true);
            c.connect();
            String id = c.shell("id", 6000).trim();
            connected = id.contains("uid=2000") || id.contains("shell") || !id.isEmpty();
            lastResult = connected ? "ADB shell 通道已就绪：" + id.replace('\n', ' ') : "连接无输出";
            say(connected ? "✔ " + lastResult : "✘ " + lastResult);
            return connected;
        } catch (Throwable t) {
            lastResult = "连接失败：" + t.getMessage();
            say("✘ " + lastResult);
            return false;
        } finally { if (c != null) c.close(); }
    }

    /** 以 shell(uid=2000) 权限执行任意命令 */
    public String shell(String cmd, int timeoutMs) {
        if (connectPort <= 0) return "未发现 ADB 连接端口";
        AdbKey k = key();
        if (k == null) return "密钥不可用";
        AdbClient c = null;
        try {
            c = new AdbClient("127.0.0.1", connectPort, k, true);
            c.connect();
            return c.shell(cmd, timeoutMs);
        } catch (Throwable t) {
            return "执行失败：" + t.getMessage();
        } finally { if (c != null) c.close(); }
    }

    public String[] status() {
        return new String[]{
                "① 检测 ADB 端口：" + (connectPort > 0 ? "✔ " + connectPort : (pairingPort > 0 ? "配对端口 " + pairingPort + "，连接端口待发现" : "等待中")),
                "② 检测配对状态：" + (paired ? "✔ 已配对" : "等待通知栏输入配对码"),
                "③ 连接 ADB 服务：" + (connectPort > 0 ? "端口已就绪" : "等待中"),
                "④ 验证连接状态：" + (connected ? "✔ shell 可用" : "等待中"),
                lastResult.isEmpty() ? "提示：开发者选项 → 无线调试 → 使用配对码配对设备" : lastResult
        };
    }
}
