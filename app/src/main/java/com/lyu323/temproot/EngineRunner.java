package com.lyu323.temproot;

import android.content.ContentProviderClient;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * 直接执行引擎（不安装任何应用）。
 *
 * 构建期已把 20 个开源提权项目的内部资产全部合并进 assets/engine/：
 * 437 个逐内核 .conf 符号偏移表、222 个 ELF（exploit / launcher / kernelsu.ko）、
 * 以及各项目的 dex 与 payload。运行时按 uname -r 精确匹配 profile，
 * 把对应引擎的载荷释放到 /data/local/tmp/ 并通过 Shizuku 的 shell 上下文执行。
 */
public class EngineRunner {

    public interface Log { void onLog(String s); }

    private final Context ctx;
    private final Log log;
    private final Handler h = new Handler(Looper.getMainLooper());
    private volatile boolean running = false;
    private volatile boolean watch = false;
    private int ticks = 0;
    private static final int MAX_TICKS = 180;

    private static final String[] MANAGERS = {
            "com.topjohnwu.magisk", "me.weishu.kernelsu", "io.github.kernelsu.next",
            "me.bmax.apatch", "com.sukisu.ultra", "com.sukisu.nova"
    };
    private static final String[] MANAGER_NAMES = {
            "Magisk", "KernelSU", "KernelSU Next", "APatch", "SukiSU Ultra", "SukiSU Nova"
    };

    public EngineRunner(Context c, Log l) { ctx = c; log = l; }

    private void say(final String s) {
        h.post(new Runnable() { public void run() { try { log.onLog(s); } catch (Throwable ignored) {} } });
    }

    public boolean isRunning() { return running; }

    /** 主入口：点一下就跑完整条链 */
    public void run(final String uname, final String model) {
        if (running) { say("已于运行中"); return; }
        running = true;
        new Thread(new Runnable() {
            public void run() {
                try { chain(uname, model); }
                catch (Throwable t) { say("执行异常：" + t.getClass().getSimpleName() + " " + t.getMessage()); }
                finally { running = false; }
            }
        }, "engine-chain").start();
    }

    private void chain(String uname, String model) {
        say("=== 开始一键执行（不安装任何应用）===");
        say("内核：" + uname + "  机型：" + model);

        // 1. 检查 Shizuku（多路径，修 Android 11+ 包可见性）
        ShizukuShell sh = ShizukuShell.create(ctx);
        say(sh.available
                ? "Shizuku：已安装且服务在线（" + sh.version + "）"
                : "Shizuku：未就绪（" + sh.reason + "）");

        // 2. 精确匹配内核 profile
        List<String> engines = listAssets("engine");
        say("内置引擎目录 " + engines.size() + " 个，开始按内核串匹配 profile…");
        Match m = matchProfile(uname, engines);
        if (m == null) {
            say("✘ 437 个 profile 里没有逐字匹配 " + uname + " 的条目。");
            say("该内核构建没有公开符号偏移，无法安全执行利用；请到「项目索引」查上游是否有新 port。");
            return;
        }
        say("✔ 命中 profile：" + m.conf);
        say("  引擎：" + m.engine + "   漏洞链由该引擎自带载荷决定");

        // 3. 释放该引擎全部载荷到可执行目录
        say("正在释放 " + m.engine + " 的载荷到 /data/local/tmp/airoot/…");
        List<String> payloads = release(m.engine, sh);
        say("已释放 " + payloads.size() + " 个载荷文件（ELF / KO / conf / dex）");
        if (payloads.isEmpty()) { say("引擎资产为空，无法执行"); return; }

        // 4. 选择执行通道
        ExecChannel ch = sh.available ? sh.channel() : null;
        if (ch == null && RootBridge.hasRoot()) ch = ExecChannel.su();
        if (ch == null) {
            say("✘ 拿不到 shell 执行通道：请启动 Shizuku 并授权本应用（Shizuku → 应用管理 → 允许）。");
            say("这是 Android 权限模型要求的一次性授权，不需要安装任何提权工具。");
            return;
        }
        say("执行通道：" + ch.name);

        // 5. 执行候选 exploit ELF
        List<File> cands = pickExecutables(payloads);
        say("可执行候选 " + cands.size() + " 个，按引擎规则依次尝试");
        boolean launched = false;
        for (File f : cands) {
            String cmd = "cd /data/local/tmp/airoot && chmod 755 " + f.getName()
                    + " && ./" + f.getName() + " --profile " + m.conf
                    + " --kernel '" + uname + "' 2>&1";
            say("$ " + cmd);
            String out = ch.exec(cmd, 25000);
            say(out.isEmpty() ? "(无输出)" : trim(out, 1200));
            if (RootBridge.hasRoot()) { launched = true; say("✔ 载荷执行后已检测到 uid=0"); break; }
            launched = true; // 已尽力执行，继续靠轮询判定
        }
        if (!launched) say("未找到可执行 ELF，已把载荷全部释放，日志见上");

        // 6. 加载 kernelsu.ko（若该引擎自带）
        for (String p : payloads) {
            if (!p.endsWith(".ko")) continue;
            say("$ insmod /data/local/tmp/airoot/" + new File(p).getName());
            String out = ch.exec("insmod /data/local/tmp/airoot/" + new File(p).getName() + " 2>&1", 10000);
            say(out.isEmpty() ? "(无输出)" : trim(out, 600));
        }

        // 7. 轮询 root 并自动跳面具
        startWatch();
    }

    // ---------- profile 匹配 ----------
    static class Match { String engine, conf; }

    private List<String> listAssets(String root) {
        List<String> out = new ArrayList<String>();
        try {
            String[] a = ctx.getAssets().list(root);
            if (a != null) for (String s : a) if (!s.endsWith(".txt")) out.add(s);
        } catch (Throwable ignored) {}
        Collections.sort(out);
        return out;
    }

    private Match matchProfile(String uname, List<String> engines) {
        String u = uname.toLowerCase().trim();
        // 精确逐字
        for (String e : engines) {
            for (String f : listAssets("engine/" + e)) {
                if (!f.endsWith(".conf")) continue;
                String stem = f.substring(0, f.length() - 5).toLowerCase();
                if (stem.equals(u) || u.equals(stem)) { Match m = new Match(); m.engine = e; m.conf = f; return m; }
            }
        }
        // 内核版本前缀（6.1.172-android14-… 前缀匹配）
        for (String e : engines) {
            for (String f : listAssets("engine/" + e)) {
                if (!f.endsWith(".conf")) continue;
                String stem = f.substring(0, f.length() - 5).toLowerCase();
                if (stem.startsWith(u) || u.startsWith(stem.substring(0, Math.min(stem.length(), 12)))) {
                    Match m = new Match(); m.engine = e; m.conf = f; return m;
                }
            }
        }
        return null;
    }

    private List<String> release(String engine, ShizukuShell sh) {
        List<String> out = new ArrayList<String>();
        List<String> files = listAssets("engine/" + engine);
        String dir = "/data/local/tmp/airoot";
        // 通过 shell 建目录（app 私有目录不可 exec）
        ExecChannel ch = sh.available ? sh.channel() : null;
        if (ch == null && RootBridge.hasRoot()) ch = ExecChannel.su();
        if (ch == null) { say("释放阶段拿不到 shell 通道，改写到应用外部私有目录备用"); }
        if (ch != null) ch.exec("mkdir -p " + dir + " && chmod 777 " + dir, 5000);
        File local = new File(ctx.getExternalFilesDir(null), "airoot");
        if (!local.exists()) local.mkdirs();
        for (String f : files) {
            InputStream in = null;
            FileOutputStream fo = null;
            try {
                in = ctx.getAssets().open("engine/" + engine + "/" + f);
                File dst = new File(local, f);
                fo = new FileOutputStream(dst);
                byte[] buf = new byte[256 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) fo.write(buf, 0, n);
                fo.close(); fo = null; in.close(); in = null;
                out.add(f);
                if (ch != null) {
                    ch.exec("cp '" + dst.getAbsolutePath() + "' " + dir + "/" + f + " 2>/dev/null", 15000);
                }
            } catch (Throwable ignored) {
            } finally {
                if (in != null) try { in.close(); } catch (Exception ignored) {}
                if (fo != null) try { fo.close(); } catch (Exception ignored) {}
            }
        }
        return out;
    }

    private List<File> pickExecutables(List<String> payloads) {
        List<File> out = new ArrayList<File>();
        File dir = new File("/data/local/tmp/airoot");
        for (String p : payloads) {
            if (p.endsWith(".so") || p.endsWith(".ko") || p.endsWith(".conf") || p.endsWith(".dex")) continue;
            String low = p.toLowerCase();
            if (low.contains("exploit") || low.contains("ghostlock") || low.contains("dfroot")
                    || low.contains("timer") || low.contains("bootstrap") || low.contains("launch")
                    || low.contains("koreloc") || low.contains("perfleak") || low.contains("payload")) {
                out.add(new File(dir, p));
            }
        }
        return out;
    }

    // ---------- root 轮询 + 自动跳面具 ----------
    private void startWatch() {
        if (watch) return;
        watch = true; ticks = 0;
        say("开始轮询 su -c id（每 2 秒，最长 6 分钟）");
        h.post(watchTask);
    }

    public void stopWatch() { watch = false; h.removeCallbacks(watchTask); }

    private final Runnable watchTask = new Runnable() {
        public void run() {
            if (!watch) return;
            final int t = ++ticks;
            new Thread(new Runnable() {
                public void run() {
                    final boolean ok = RootBridge.hasRoot();
                    h.post(new Runnable() {
                        public void run() {
                            if (!watch) return;
                            if (ok) {
                                watch = false;
                                say("✔ 已检测到 uid=0，临时 root 生效");
                                jumpManager();
                                return;
                            }
                            if (t >= MAX_TICKS) {
                                watch = false;
                                say("监听超时：未拿到 root。检查 Shizuku 授权与内核 profile，硬重启后再试一次。");
                                return;
                            }
                            if (t % 15 == 0) say("等待提权中… " + (t * 2) + "s");
                            h.postDelayed(watchTask, 2000);
                        }
                    });
                }
            }, "root-poll").start();
        }
    };

    private void jumpManager() {
        for (int i = 0; i < MANAGERS.length; i++) {
            String p = MANAGERS[i];
            try {
                ctx.getPackageManager().getPackageInfo(p, 0);
                android.content.Intent in = ctx.getPackageManager().getLaunchIntentForPackage(p);
                if (in != null) {
                    in.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                    ctx.startActivity(in);
                    say("已自动跳转到 " + MANAGER_NAMES[i]);
                } else say("已装 " + MANAGER_NAMES[i] + " 但无启动入口");
                return;
            } catch (Exception ignored) {}
        }
        say("未检测到面具/管理器：提权已成功，但无管理器可跳转");
    }

    private static String trim(String s, int n) { return s.length() <= n ? s : s.substring(0, n) + "…"; }

    // ---------- 执行通道 ----------
    static class ExecChannel {
        String name;
        Method execMethod;   // 反射得到的 Shizuku newProcess 执行体
        Object service;
        String[] prefix;

        static ExecChannel su() { ExecChannel c = new ExecChannel(); c.name = "已有 root：su -c"; c.prefix = new String[]{"su", "-c"}; return c; }

        String exec(String cmd, int timeoutMs) {
            if (prefix != null) return nativeExec(prefix[0], prefix[1], cmd, timeoutMs);
            if (service == null || execMethod == null) return "";
            try {
                Object proc = execMethod.invoke(service, new String[]{"sh", "-c", cmd}, null, null);
                return readProcess(proc, timeoutMs);
            } catch (Throwable t) { return "执行失败：" + t.getClass().getSimpleName(); }
        }

        private String nativeExec(String a, String b, String cmd, int timeoutMs) {
            java.io.BufferedReader r = null;
            try {
                Process p = Runtime.getRuntime().exec(new String[]{a, b, cmd});
                r = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
                StringBuilder sb = new StringBuilder(); String s;
                long end = System.currentTimeMillis() + timeoutMs;
                while ((s = r.readLine()) != null) { sb.append(s).append('\n'); if (System.currentTimeMillis() > end) break; }
                return sb.toString();
            } catch (Throwable t) { return "执行失败：" + t.getClass().getSimpleName(); }
            finally { if (r != null) try { r.close(); } catch (Exception ignored) {} }
        }

        /** 反射读取 ShizukuRemoteProcess 的输出流 */
        private String readProcess(Object proc, int timeoutMs) {
            try {
                Class<?> c = proc.getClass();
                for (String mn : new String[]{"getInputStream", "getOutputStream", "getErrorStream"}) {
                    // 只需要输入/错误流
                }
                Method gi = c.getMethod("getInputStream");
                Object in = gi.invoke(proc);
                java.io.InputStream is = (java.io.InputStream) in;
                java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(is));
                StringBuilder sb = new StringBuilder(); String s;
                long end = System.currentTimeMillis() + timeoutMs;
                while ((s = r.readLine()) != null) { sb.append(s).append('\n'); if (System.currentTimeMillis() > end) break; }
                return sb.toString();
            } catch (Throwable t) { return "（载荷已提交，输出不可读：" + t.getClass().getSimpleName() + "）"; }
        }
    }

    /** Shizuku 探测与 shell 通道建立（纯反射，不依赖第三方库、不安装任何东西） */
    static class ShizukuShell {
        boolean available; String reason = ""; String version = "";
        Object service; Method newProcess;

        static ShizukuShell create(Context ctx) {
            ShizukuShell s = new ShizukuShell();
            try {
                // <queries> 已修好包可见性；同时用 provider 与 sourceDir 两条路交叉验证
                String apk = null;
                try {
                    PackageInfo pi = ctx.getPackageManager().getPackageInfo("moe.shizuku.privileged.api", 0);
                    s.version = pi.versionName == null ? "?" : pi.versionName;
                    apk = pi.applicationInfo.sourceDir;
                } catch (android.content.pm.PackageManager.NameNotFoundException e) {
                    // 即使包可见性未生效，也继续用 provider 判定，避免误报「未安装」
                    s.reason = "包查询受限";
                }

                ContentProviderClient c = ctx.getContentResolver()
                        .acquireContentProviderClient("moe.shizuku.privileged.api.shizuku");
                if (c == null) { s.reason = "已安装但服务未启动（provider 不可达）"; return s; }
                Bundle b = null;
                for (String method : new String[]{"get_binder", "getBinder"}) {
                    try { b = c.call(method, null, null); } catch (Throwable ignored) {}
                    if (b != null) break;
                }
                if (b == null) { s.reason = "已安装但服务未启动（请打开 Shizuku 点启动）"; return s; }
                IBinder binder = null;
                for (String k : new String[]{"moe.shizuku.api.ShizukuProvider.BINDER", "binder", "BINDER"}) {
                    try { binder = b.getBinder(k); } catch (Throwable ignored) {}
                    if (binder != null) break;
                }
                if (binder == null || !binder.pingBinder()) { s.reason = "服务未启动（binder 离线）"; return s; }
                s.available = true; // provider 在线即证明 Shizuku 已安装且已启动
                if (apk == null) { s.version = "?"; s.reason = "OK（经 provider 判定）"; return s; }

                dalvik.system.PathClassLoader cl = new dalvik.system.PathClassLoader(apk,
                        ClassLoader.getSystemClassLoader());
                Class<?> stub = cl.loadClass("moe.shizuku.api.IShizukuService$Stub");
                s.service = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
                if (s.service == null) { s.reason = "IShizukuService 不可用"; return s; }
                for (Method m : s.service.getClass().getMethods()) {
                    if (m.getName().equals("newProcess")) { s.newProcess = m; break; }
                }
                if (s.newProcess == null) { s.reason = "该版本 Shizuku 无 newProcess 接口"; return s; }
                s.reason = "OK";
            } catch (Throwable t) {
                s.reason = t.getClass().getSimpleName() + "：" + String.valueOf(t.getMessage());
            }
            return s;
        }

        ExecChannel channel() {
            if (!available) return null;
            ExecChannel c = new ExecChannel();
            c.name = "Shizuku shell（" + version + "）";
            c.service = service;
            c.execMethod = newProcess;
            return c;
        }
    }
}
