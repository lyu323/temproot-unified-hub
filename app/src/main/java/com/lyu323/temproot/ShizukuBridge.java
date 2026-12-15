package com.lyu323.temproot;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;

/**
 * Shizuku 接入层 v6.0 —— 官方机制的正确实现，零第三方依赖。
 *
 * 之前 v4/v5 一直失败的根因（两个）：
 *  A) 去 acquire Shizuku 自己那侧需要 INTERACT_ACROSS_USERS_FULL 的 provider，第三方必被拒；
 *  B) 没有声明 moe.shizuku.manager.permission.API_V23，Shizuku server 的 BinderSender
 *     根本不会把 binder 送过来，因此「服务未启动 / 无法授权 / 没有弹窗」。
 *
 * 现在：Manifest 声明该权限 + com.lyu323.temproot.shizuku provider，
 * server 通过 call("sendBinder") 主动注入 binder；本类直接按 IShizukuService.aidl
 * 的显式 transaction code 手工 transact，连 Stub 类都不需要加载。
 *
 * IShizukuService.aidl 的 code：
 *   2 getVersion / 3 getUid / 4 checkPermission(String) / 7 newProcess
 *   8 getSELinuxContext / 14 requestPermission(int) / 15 checkSelfPermission
 */
public class ShizukuBridge {

    public interface Callback { void onLog(String s); }

    private static final String IFACE = "moe.shizuku.server.IShizukuService";
    private static final String[] PKGS = {"moe.shizuku.privileged.api", "moe.shizuku.manager"};

    private final Context ctx;
    private final Callback cb;
    private final Handler h = new Handler(Looper.getMainLooper());

    public boolean installed, serviceOnline, granted;
    public String pkg = "", version = "", reason = "";

    public ShizukuBridge(Context c, Callback l) { ctx = c; cb = l; probe(); }

    private void say(final String s) {
        h.post(new Runnable() { public void run() { if (cb != null) try { cb.onLog(s); } catch (Throwable ignored) {} } });
    }

    private IBinder binder() {
        IBinder b = ShizukuClientProvider.getBinder();
        return (b != null && b.pingBinder()) ? b : null;
    }

    /** 手工 AIDL 调用 */
    private Parcel transact(int code, ParcelWriter w) {
        IBinder b = binder();
        if (b == null) return null;
        Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(IFACE);
            if (w != null) w.write(data);
            boolean ok = b.transact(code, data, reply, 0);
            if (!ok) return null;
            reply.readException();
            return reply; // 调用方负责 recycle
        } catch (Throwable t) {
            return null;
        } finally {
            data.recycle();
        }
    }
    private interface ParcelWriter { void write(Parcel p); }

    public void probe() {
        installed = false; serviceOnline = false; granted = false; version = "";
        for (String p : PKGS) {
            try {
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(p, 0);
                installed = true; pkg = p;
                version = pi.versionName == null ? "?" : pi.versionName;
                break;
            } catch (Exception ignored) {}
        }
        IBinder b = binder();
        if (b != null) {
            serviceOnline = true;
            if (!installed) { installed = true; pkg = PKGS[0]; }
            int v = getVersion();
            if (v > 0) version += " / API " + v;
            granted = checkSelfPermission() || canExecShell();
            reason = "OK（" + pkg + " " + version + "）" + (granted ? " 已授权本应用" : " 待授权本应用");
        } else {
            reason = installed
                    ? "已安装 " + pkg + " " + version + "，但 binder 尚未送达。请确认 Shizuku 服务已启动（无线调试/adb 启动），然后切到本 App 前台一次让 BinderSender 注入。"
                    : "未安装 Shizuku";
        }
    }

    public int getVersion() {
        Parcel r = transact(2, null);
        if (r == null) return -1;
        try { return r.readInt(); } finally { r.recycle(); }
    }

    public int getUid() {
        Parcel r = transact(3, null);
        if (r == null) return -1;
        try { return r.readInt(); } finally { r.recycle(); }
    }

    public String getSELinuxContext() {
        Parcel r = transact(8, null);
        if (r == null) return "";
        try { return r.readString(); } finally { r.recycle(); }
    }

    /** checkSelfPermission() = 15，返回 boolean */
    public boolean checkSelfPermission() {
        Parcel r = transact(15, null);
        if (r == null) return false;
        try { return r.readInt() != 0; } finally { r.recycle(); }
    }

    /** checkPermission(String) = 4，0 = PERMISSION_GRANTED */
    public boolean checkPermission(String perm) {
        Parcel r = transact(4, new ParcelWriter() {
            public void write(Parcel p) { p.writeString(perm); }
        });
        if (r == null) return false;
        try { return r.readInt() == 0; } finally { r.recycle(); }
    }

    /**
     * requestPermission(int) = 14 —— 官方授权弹窗入口。
     * 这是之前「没有弹窗、无法获取授权」的直接修复。
     */
    public boolean requestPermission(final Runnable onGranted) {
        if (!serviceOnline) {
            say("Shizuku binder 未送达，无法发起授权。请先在 Shizuku 里点「通过无线调试启动」，再切回本 App 前台一次。");
            return false;
        }
        if (granted) { say("Shizuku 已授权本应用，无需再弹窗"); if (onGranted != null) onGranted.run(); return true; }
        final int REQ = 9527;
        Parcel r = transact(14, new ParcelWriter() {
            public void write(Parcel p) { p.writeInt(REQ); }
        });
        if (r != null) r.recycle();
        say("已调用 IShizukuService.requestPermission → 弹出 Shizuku 官方授权界面，请点「始终允许」");
        new Thread(new Runnable() {
            public void run() {
                for (int i = 0; i < 60; i++) {
                    try { Thread.sleep(1500); } catch (Exception ignored) {}
                    probe();
                    if (granted) {
                        say("✔ Shizuku 授权已获取，shell 通道可用");
                        if (onGranted != null) h.post(onGranted);
                        return;
                    }
                }
                say("授权等待超时：请在弹窗点「始终允许」，或到 Shizuku → 应用管理 手动允许本应用");
            }
        }, "shizuku-perm-poll").start();
        return true;
    }

    /** newProcess(String[] cmd, String[] env, String dir) = 7 */
    public IBinder newProcess(String[] cmd) {
        Parcel r = transact(7, new ParcelWriter() {
            public void write(Parcel p) {
                p.writeStringArray(cmd);
                p.writeStringArray(null);
                p.writeString(null);
            }
        });
        if (r == null) return null;
        try { return r.readStrongBinder(); } finally { r.recycle(); }
    }

    /** IRemoteProcess.getInputStream = 2 / getErrorStream = 3（AIDL 自动编号从 1 起） */
    private static ParcelFileDescriptor remoteFd(IBinder proc, int code) {
        if (proc == null) return null;
        Parcel d = Parcel.obtain(), r = Parcel.obtain();
        try {
            d.writeInterfaceToken("moe.shizuku.server.IRemoteProcess");
            proc.transact(code, d, r, 0);
            r.readException();
            return ParcelFileDescriptor.CREATOR.createFromParcel(r);
        } catch (Throwable t) { return null; }
        finally { d.recycle(); r.recycle(); }
    }

    public boolean canExecShell() {
        ExecChannel c = channel();
        if (c == null) return false;
        return c.exec("echo SHIZUKU_SHELL_OK", 5000).contains("SHIZUKU_SHELL_OK");
    }

    public ExecChannel channel() {
        if (!serviceOnline) return null;
        ExecChannel c = new ExecChannel();
        c.name = "Shizuku shell（" + version + "）";
        c.bridge = this;
        return c;
    }

    public String summary() {
        if (!installed) return "○ 未安装 Shizuku";
        if (!serviceOnline) return "○ " + reason;
        if (!granted) return "○ 已在线但未授权本应用（点「一键申请 Shizuku 授权」弹官方弹窗）";
        return "✔ 已安装、服务在线、已授权（" + version + "）";
    }

    /** 执行通道：基于官方 newProcess 的真实 shell 权限 */
    public static class ExecChannel {
        public String name;
        ShizukuBridge bridge;
        String[] suPrefix;

        public static ExecChannel su() {
            ExecChannel c = new ExecChannel();
            c.name = "已有 root：su -c";
            c.suPrefix = new String[]{"su", "-c"};
            return c;
        }

        public String exec(String cmd, int timeoutMs) {
            if (suPrefix != null) return nativeExec(cmd, timeoutMs);
            if (bridge == null) return "";
            IBinder proc = bridge.newProcess(new String[]{"sh", "-c", cmd});
            if (proc == null) return "newProcess 失败（可能未授权）";
            ParcelFileDescriptor pfd = remoteFd(proc, 2); // getInputStream
            if (pfd == null) pfd = remoteFd(proc, 3);
            if (pfd == null) return "（载荷已提交，输出流不可读）";
            BufferedReader r = null;
            try {
                r = new BufferedReader(new InputStreamReader(new FileInputStream(pfd.getFileDescriptor())));
                StringBuilder sb = new StringBuilder(); String s;
                long end = System.currentTimeMillis() + timeoutMs;
                while ((s = r.readLine()) != null) {
                    sb.append(s).append('\n');
                    if (System.currentTimeMillis() > end) break;
                }
                return sb.toString();
            } catch (Throwable t) { return "（载荷已提交：" + t.getClass().getSimpleName() + "）"; }
            finally {
                if (r != null) try { r.close(); } catch (Exception ignored) {}
                try { pfd.close(); } catch (Exception ignored) {}
            }
        }

        private String nativeExec(String cmd, int timeoutMs) {
            BufferedReader r = null;
            try {
                Process p = Runtime.getRuntime().exec(new String[]{suPrefix[0], suPrefix[1], cmd});
                r = new BufferedReader(new InputStreamReader(p.getInputStream()));
                StringBuilder sb = new StringBuilder(); String s;
                long end = System.currentTimeMillis() + timeoutMs;
                while ((s = r.readLine()) != null) { sb.append(s).append('\n'); if (System.currentTimeMillis() > end) break; }
                return sb.toString();
            } catch (Throwable t) { return "执行失败：" + t.getClass().getSimpleName(); }
            finally { if (r != null) try { r.close(); } catch (Exception ignored) {} }
        }
    }
}
