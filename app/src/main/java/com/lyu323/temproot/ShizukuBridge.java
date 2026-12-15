package com.lyu323.temproot;

import android.content.ContentProviderClient;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import java.io.File;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

/**
 * Shizuku 统一接入层（v5.0 重写）。
 *
 * 修复 v4.0 的问题：
 * 1) 直接 acquireContentProviderClient 撞到 moe.shizuku.manager.ShizukuManagerProvider，
 *    该 provider 要求 signature 级的 INTERACT_ACROSS_USERS_FULL，第三方必抛 SecurityException。
 *    → 改为遍历官方 ShizukuProvider 的多个 authority，用 ContentResolver.call() 取 binder，
 *      并对每个候选单独 catch SecurityException，绝不因单个 provider 失败就判「未安装」。
 * 2) 从没调用过 Shizuku.requestPermission，所以「没有弹窗、无法获取授权」。
 *    → 反射加载 Shizuku 自带的 moe.shizuku.api.Shizuku，调 requestPermission(requestCode)
 *      触发官方授权界面，再轮询 checkSelfPermission 拿结果。
 * 3) 旧版包名 moe.shizuku.manager 与新版 moe.shizuku.privileged.api 同时支持。
 *
 * 全程反射，不依赖任何第三方库，不安装任何应用。
 */
public class ShizukuBridge {

    public interface Callback { void onLog(String s); }

    private static final String[] PKGS = {
            "moe.shizuku.privileged.api",   // Shizuku 13+
            "moe.shizuku.manager",          // 旧版 Shizuku Manager
    };
    private static final String[] AUTHORITIES = {
            "moe.shizuku.privileged.api.shizuku",
            "moe.shizuku.manager.shizuku",
            "moe.shizuku.api.shizuku",
    };
    private static final String[] CALL_METHODS = { "get_binder", "getBinder", "send_binder" };
    private static final String[] BINDER_KEYS = {
            "moe.shizuku.api.ShizukuProvider.BINDER", "binder", "BINDER",
            "moe.shizuku.api.ShizukuService.BINDER"
    };

    private final Context ctx;
    private final Callback cb;
    private final Handler h = new Handler(Looper.getMainLooper());

    public boolean installed, serviceOnline, granted;
    public String pkg = "", version = "", reason = "", authority = "";
    public Object service;          // IShizukuService
    public Method newProcess;       // newProcess(String[], String[], String)
    private Class<?> shizukuClass;  // moe.shizuku.api.Shizuku
    private Method checkPerm, requestPerm;
    private ClassLoader shizukuLoader;
    private String apkPath = "";
    private int permGrantedConstant = 0; // PackageManager.PERMISSION_GRANTED

    public ShizukuBridge(Context c, Callback l) { ctx = c; cb = l; probe(); }

    private void say(String s) {
        h.post(new Runnable() { public void run() { /* 由外部 log 统一处理 */ } });
        if (cb != null) try { cb.onLog(s); } catch (Throwable ignored) {}
    }

    public void probe() {
        installed = false; serviceOnline = false; granted = false;
        reason = ""; service = null; newProcess = null;
        StringBuilder errs = new StringBuilder();

        // 1. 包存在性（QUERY_ALL_PACKAGES 已声明；同时交叉用 provider 判定）
        for (String p : PKGS) {
            try {
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(p, 0);
                installed = true; pkg = p;
                version = pi.versionName == null ? "?" : pi.versionName;
                apkPath = pi.applicationInfo.sourceDir;
                break;
            } catch (Exception ignored) {}
        }

        // 2. 遍历官方 ShizukuProvider 拿 binder，逐个 catch SecurityException
        IBinder binder = null;
        for (String auth : AUTHORITIES) {
            for (String method : CALL_METHODS) {
                ContentProviderClient client = null;
                try {
                    client = ctx.getContentResolver().acquireContentProviderClient(auth);
                    if (client == null) continue;
                    Bundle b = client.call(method, null, null);
                    if (b == null) continue;
                    for (String k : BINDER_KEYS) {
                        try { binder = b.getBinder(k); } catch (Throwable ignored) {}
                        if (binder != null) break;
                    }
                    if (binder != null && binder.pingBinder()) {
                        authority = auth; serviceOnline = true; break;
                    }
                } catch (SecurityException se) {
                    // 关键修复：不再把 INTERACT_ACROSS_USERS_FULL 的失败当成「没装 Shizuku」
                    errs.append(auth).append(" 需跨用户权限（已跳过）；");
                } catch (Throwable ignored) {
                } finally {
                    if (client != null) try { client.release(); } catch (Throwable ignored) {}
                }
            }
            if (serviceOnline) break;
        }
        // ContentResolver.call 备用路径（部分 ROM 上 acquire 被拦但 call 可用）
        if (!serviceOnline) {
            for (String auth : AUTHORITIES) {
                for (String method : CALL_METHODS) {
                    try {
                        Bundle b = ctx.getContentResolver().call(
                                Uri.parse("content://" + auth), method, null, null);
                        if (b == null) continue;
                        for (String k : BINDER_KEYS) {
                            try { binder = b.getBinder(k); } catch (Throwable ignored) {}
                            if (binder != null) break;
                        }
                        if (binder != null && binder.pingBinder()) {
                            authority = auth; serviceOnline = true; break;
                        }
                    } catch (SecurityException se) {
                        errs.append(auth).append(" call 需跨用户权限（已跳过）；");
                    } catch (Throwable ignored) {}
                }
                if (serviceOnline) break;
            }
        }

        if (!installed && serviceOnline) { installed = true; pkg = PKGS[0]; version = "?"; }
        if (!installed) { reason = "未安装 Shizuku"; return; }
        if (!serviceOnline) {
            reason = "已安装 " + pkg + " " + version + "，但服务未启动" +
                    (errs.length() > 0 ? "（" + errs + "）" : "") +
                    "；请打开 Shizuku 点「启动」，或用无线调试启动";
            return;
        }

        // 3. 反射加载 Shizuku 自带的 api 类
        if (apkPath != null && apkPath.length() > 0) {
            try {
                shizukuLoader = new dalvik.system.PathClassLoader(apkPath, ClassLoader.getSystemClassLoader());
                shizukuClass = shizukuLoader.loadClass("moe.shizuku.api.Shizuku");
                for (Method m : shizukuClass.getDeclaredMethods()) {
                    if (m.getName().equals("checkSelfPermission") && m.getParameterTypes().length == 0) checkPerm = m;
                    if (m.getName().equals("requestPermission") && m.getParameterTypes().length == 1) requestPerm = m;
                    if (m.getName().equals("newProcess")) newProcess = m;
                }
                if (checkPerm != null) checkPerm.setAccessible(true);
                if (requestPerm != null) requestPerm.setAccessible(true);
                if (newProcess != null) newProcess.setAccessible(true);
            } catch (Throwable t) {
                errs.append("api类加载 ").append(t.getClass().getSimpleName()).append("；");
            }
        }
        // 4. IShizukuService 兜底
        try {
            Class<?> stub = (shizukuLoader != null ? shizukuLoader : ClassLoader.getSystemClassLoader())
                    .loadClass("moe.shizuku.api.IShizukuService$Stub");
            service = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (service != null && newProcess == null) {
                for (Method m : service.getClass().getMethods())
                    if (m.getName().equals("newProcess")) { newProcess = m; break; }
            }
        } catch (Throwable t) {
            errs.append("Stub ").append(t.getClass().getSimpleName()).append("；");
        }

        granted = checkGranted();
        reason = "OK（" + pkg + " " + version + " / " + authority + "）"
                + (granted ? " 已授权" : " 待授权") + (errs.length() > 0 ? " · " + errs : "");
    }

    /** 是否已有 Shizuku API 权限 */
    public boolean checkGranted() {
        if (checkPerm != null) {
            try {
                Object r = checkPerm.invoke(null);
                return r instanceof Integer && (Integer) r == PackageManager.PERMISSION_GRANTED;
            } catch (Throwable ignored) {}
        }
        if (service != null) {
            for (String mn : new String[]{"checkSelfPermission", "checkPermission"}) {
                try {
                    for (Method m : service.getClass().getMethods()) {
                        if (!m.getName().equals(mn)) continue;
                        Object r = m.getParameterTypes().length == 0
                                ? m.invoke(service) : m.invoke(service, "moe.shizuku.permission.API_V23");
                        if (r instanceof Integer) return (Integer) r == PackageManager.PERMISSION_GRANTED;
                        if (r instanceof Boolean) return (Boolean) r;
                    }
                } catch (Throwable ignored) {}
            }
        }
        // 无 API 可用时，用一次真实 shell 调用探测（能跑通就是已授权）
        return canExecShell();
    }

    /** 主动弹官方授权界面。返回是否成功发起 */
    public boolean requestPermission(final Runnable onGranted) {
        if (!serviceOnline) { say("Shizuku 服务未启动，无法发起授权；先去 Shizuku 点「启动」"); return false; }
        if (granted) { say("Shizuku 已授权，无需再弹窗"); if (onGranted != null) onGranted.run(); return true; }
        boolean sent = false;
        if (requestPerm != null) {
            try {
                requestPerm.invoke(null, 9527);
                sent = true;
                say("已调用 Shizuku.requestPermission，弹出官方授权界面，请点「允许」");
            } catch (Throwable t) {
                say("requestPermission 反射失败：" + t.getClass().getSimpleName());
            }
        }
        if (!sent && service != null) {
            try {
                for (Method m : service.getClass().getMethods()) {
                    if (m.getName().equals("requestPermission")) {
                        m.invoke(service, m.getParameterTypes().length == 1 ? 9527 : new Object[]{});
                        sent = true;
                        say("已通过 IShizukuService 发起授权");
                        break;
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (!sent) {
            say("该 Shizuku 版本没有自动授权接口，请到 Shizuku → 应用管理 → 找到本应用 → 允许");
            openShizuku();
            return false;
        }
        // 轮询授权结果（最多 90 秒），避免依赖 listener 接口签名差异
        new Thread(new Runnable() {
            public void run() {
                for (int i = 0; i < 45; i++) {
                    try { Thread.sleep(2000); } catch (Exception ignored) {}
                    probe();
                    if (granted) {
                        say("✔ Shizuku 授权已获取，可继续执行提权");
                        if (onGranted != null) h.post(onGranted);
                        return;
                    }
                }
                say("授权等待超时：请在 Shizuku 授权弹窗点「允许」，或到 应用管理 手动允许");
            }
        }, "shizuku-perm-poll").start();
        return true;
    }

    public void openShizuku() {
        try {
            android.content.Intent i = ctx.getPackageManager().getLaunchIntentForPackage(pkg);
            if (i != null) { i.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK); ctx.startActivity(i); }
        } catch (Throwable ignored) {}
    }

    /** 是否能真的执行 shell 命令 */
    public boolean canExecShell() {
        ExecChannel c = channel();
        if (c == null) return false;
        String out = c.exec("echo SHIZUKU_OK", 4000);
        return out.contains("SHIZUKU_OK");
    }

    public ExecChannel channel() {
        if (!serviceOnline) return null;
        if (newProcess == null) return null;
        ExecChannel c = new ExecChannel();
        c.name = "Shizuku shell（" + version + "）";
        c.service = service;
        c.method = newProcess;
        c.viaShizuku = true;
        return c;
    }

    public String summary() {
        if (!installed) return "○ 未安装 Shizuku";
        if (!serviceOnline) return "○ " + reason;
        if (!granted) return "○ 已安装且服务在线，但未授权本应用（点「一键申请 Shizuku 授权」弹窗）";
        return "✔ 已安装、服务在线、已授权（" + version + "）";
    }

    /** 执行通道 */
    public static class ExecChannel {
        public String name;
        Object service;
        Method method;
        boolean viaShizuku;
        String[] suPrefix;

        public static ExecChannel su() {
            ExecChannel c = new ExecChannel();
            c.name = "已有 root：su -c";
            c.suPrefix = new String[]{"su", "-c"};
            return c;
        }

        public String exec(String cmd, int timeoutMs) {
            if (suPrefix != null) return nativeExec(suPrefix[0], suPrefix[1], cmd, timeoutMs);
            if (service == null || method == null) return "";
            try {
                Object[] args;
                int n = method.getParameterTypes().length;
                if (n == 3) args = new Object[]{new String[]{"sh", "-c", cmd}, null, null};
                else if (n == 1) args = new Object[]{new String[]{"sh", "-c", cmd}};
                else return "";
                Object proc = method.invoke(service, args);
                return readProcess(proc, timeoutMs);
            } catch (Throwable t) {
                return "执行失败：" + t.getClass().getSimpleName() + " " + t.getMessage();
            }
        }

        private String readProcess(Object proc, int timeoutMs) {
            try {
                java.io.InputStream is = null;
                for (String mn : new String[]{"getInputStream", "getErrorStream"}) {
                    try {
                        Method m = proc.getClass().getMethod(mn);
                        Object o = m.invoke(proc);
                        if (o instanceof java.io.InputStream) { is = (java.io.InputStream) o; break; }
                    } catch (Throwable ignored) {}
                }
                if (is == null) return "（载荷已提交，输出流不可读）";
                java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(is));
                StringBuilder sb = new StringBuilder(); String s;
                long end = System.currentTimeMillis() + timeoutMs;
                while ((s = r.readLine()) != null) {
                    sb.append(s).append('\n');
                    if (System.currentTimeMillis() > end) break;
                }
                return sb.toString();
            } catch (Throwable t) { return "（载荷已提交：" + t.getClass().getSimpleName() + "）"; }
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
    }
}
