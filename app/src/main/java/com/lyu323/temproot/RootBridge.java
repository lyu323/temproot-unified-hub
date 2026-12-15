package com.lyu323.temproot;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

/**
 * 一键链路的自动化核心：
 * 自动打开 loader 并尝试触发其提权入口 → 后台轮询 root 状态 → 成功后自动跳面具/管理器。
 */
public class RootBridge {

    public interface Callback {
        void onLog(String s);
        void onRootSuccess(String managerPkg, String managerName);
        void onTimeout();
    }

    /** 常见「面具」/ root 管理器，按优先级 */
    public static final String[][] MANAGERS = {
            {"Magisk", "com.topjohnwu.magisk"},
            {"KernelSU", "me.weishu.kernelsu"},
            {"KernelSU Next", "io.github.kernelsu.next"},
            {"APatch", "me.bmax.apatch"},
            {"SukiSU Ultra", "com.sukisu.ultra"},
            {"SukiSU Nova", "com.sukisu.nova"},
    };

    private final Context ctx;
    private final Callback cb;
    private final Handler h = new Handler(Looper.getMainLooper());
    private boolean watching = false;
    private int ticks = 0;
    private static final int MAX_TICKS = 180; // 每 2 秒一次 = 6 分钟

    public RootBridge(Context c, Callback callback) {
        ctx = c;
        cb = callback;
    }

    private void log(String s) {
        if (cb != null) try { cb.onLog(s); } catch (Throwable ignored) {}
    }

    public boolean installed(String pkg) {
        try { ctx.getPackageManager().getPackageInfo(pkg, 0); return true; }
        catch (Exception e) { return false; }
    }

    public String version(String pkg) {
        try {
            PackageInfo p = ctx.getPackageManager().getPackageInfo(pkg, 0);
            return p.versionName == null ? "?" : p.versionName;
        } catch (Exception e) { return ""; }
    }

    /** 返回第一个已安装的管理器，没有则 null */
    public String[] firstManager() {
        for (String[] m : MANAGERS) if (installed(m[1])) return m;
        return null;
    }

    public int managerCount() {
        int n = 0;
        for (String[] m : MANAGERS) if (installed(m[1])) n++;
        return n;
    }

    /** 检查是否已拿到 root：su -c id 返回 uid=0 */
    public static boolean hasRoot() {
        Process p = null;
        BufferedReader r = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
            r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String s = r.readLine();
            if (s != null && (s.contains("uid=0") || s.contains("u:r:ksu") || s.contains("u:r:magisk")))
                return true;
            p.waitFor();
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            if (r != null) try { r.close(); } catch (Exception ignored) {}
            if (p != null) try { p.destroy(); } catch (Exception ignored) {}
        }
    }

    /** 只读列出已装模块（临时 root 下可能为空，属正常） */
    public static List<String> modules() {
        List<String> out = new ArrayList<String>();
        File d = new File("/data/adb/modules");
        File[] fs = d.listFiles();
        if (fs == null) return out;
        for (File f : fs) {
            if (!f.isDirectory()) continue;
            String desc = "";
            File prop = new File(f, "module.prop");
            BufferedReader r = null;
            try {
                r = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(prop)));
                String line;
                while ((line = r.readLine()) != null) {
                    if (line.startsWith("name=")) { desc = line.substring(5).trim(); break; }
                }
            } catch (Throwable ignored) {
            } finally { if (r != null) try { r.close(); } catch (Exception ignored) {} }
            out.add(f.getName() + (desc.isEmpty() ? "" : "  ·  " + desc));
        }
        java.util.Collections.sort(out);
        return out;
    }

    /**
     * 自动打开官方 loader，并尽力直接触发其提权入口。
     * 官方工具多数把「Run / 开始提权」放在导出 Activity 里；能找到就直接 startActivity，
     * 找不到则退回 launcher intent。Shizuku 授权仍由系统弹窗完成（Android 权限模型所限）。
     */
    public void autoTrigger(String pkg) {
        if (pkg == null || pkg.equals("—")) return;
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg,
                    PackageManager.GET_ACTIVITIES | PackageManager.GET_RECEIVERS);
            String best = null;
            if (pi.activities != null) {
                for (android.content.pm.ActivityInfo a : pi.activities) {
                    if (!a.exported) continue;
                    String n = a.name.toLowerCase();
                    int score = 0;
                    if (n.contains("run") || n.contains("root") || n.contains("start")
                            || n.contains("exploit") || n.contains("execute")) score += 5;
                    if (n.contains("main")) score += 3;
                    if (score > 0 && (best == null || score > 5)) best = a.name;
                }
            }
            if (best != null) {
                Intent i = new Intent();
                i.setClassName(pkg, best);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ctx.startActivity(i);
                log("已直接调用官方提权入口 " + best.substring(best.lastIndexOf('.') + 1));
                return;
            }
        } catch (Throwable t) {
            log("提权入口探测跳过：" + t.getClass().getSimpleName());
        }
        launchByPkg(pkg);
        log("已打开官方工具，若弹出 Shizuku 授权请点允许");
    }

    public void launchByPkg(String pkg) {
        if (pkg == null || pkg.equals("—")) return;
        try {
            Intent i = ctx.getPackageManager().getLaunchIntentForPackage(pkg);
            if (i != null) { i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); ctx.startActivity(i); }
        } catch (Throwable ignored) {}
    }

    /** 开始轮询 root 状态，成功自动跳面具 */
    public void startWatch() {
        if (watching) return;
        watching = true;
        ticks = 0;
        log("开始监听提权结果（每 2 秒检测 su -c id，最长 6 分钟）");
        h.post(watchTask);
    }

    public void stopWatch() {
        watching = false;
        h.removeCallbacks(watchTask);
    }

    public boolean isWatching() { return watching; }

    private final Runnable watchTask = new Runnable() {
        @Override
        public void run() {
            if (!watching) return;
            ticks++;
            final int tick = ticks;
            // su -c id 可能阻塞数秒，放后台线程执行，避免主线程 ANR
            new Thread(new Runnable() {
                public void run() {
                    final boolean rooted = hasRoot();
                    h.post(new Runnable() {
                        public void run() {
                            if (!watching) return;
                            if (rooted) {
                                watching = false;
                                log("✔ 已检测到 uid=0，临时 root 生效");
                                String[] m = firstManager();
                                if (m != null) {
                                    log("正在自动跳转到 " + m[0]);
                                    launchByPkg(m[1]);
                                    if (cb != null) cb.onRootSuccess(m[1], m[0]);
                                } else {
                                    log("未检测到面具/管理器，可到「面具管理」页一键安装 SukiSU Nova");
                                    if (cb != null) cb.onRootSuccess(null, null);
                                }
                                return;
                            }
                            if (tick >= MAX_TICKS) {
                                watching = false;
                                log("监听超时：未拿到 root。检查 Shizuku 授权、内核串是否被支持，硬重启后再试一次。");
                                if (cb != null) cb.onTimeout();
                                return;
                            }
                            if (tick % 15 == 0) log("等待提权中… 已检测 " + tick + " 次（" + (tick * 2) + "s）");
                            h.postDelayed(watchTask, 2000);
                        }
                    });
                }
            }, "root-watch").start();
        }
    };
}
