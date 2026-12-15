package com.lyu323.temproot;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.provider.Settings;

import java.io.File;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Enumeration;
import java.util.List;

/** 内置无线调试 / ADB 权限获取（v5.0 新增）。全部经已有 shell 通道执行，不安装任何应用。 */
public class AdbBridge {

    public interface Log { void onLog(String s); }

    private final Context ctx;
    private final Log log;
    private ShizukuBridge.ExecChannel ch;

    public AdbBridge(Context c, Log l) { ctx = c; log = l; }

    private void say(String s) { if (log != null) try { log.onLog(s); } catch (Throwable ignored) {} }

    public void setChannel(ShizukuBridge.ExecChannel c) { ch = c; }

    public boolean hasShell() { return ch != null; }

    /** 逐项检测 ADB 相关状态 */
    public String[] status() {
        String[] out = new String[6];
        out[0] = "adb_enabled=" + (ch == null ? "需shell" : get("settings get global adb_enabled"));
        out[1] = "adb.tcp.port=" + (ch == null ? "需shell" : get("getprop service.adb.tcp.port"));
        out[2] = "adb.tls=" + (ch == null ? "需shell" : get("getprop persist.adb.tls_server.enable"));
        out[3] = "usb.config=" + (ch == null ? "需shell" : get("getprop sys.usb.config"));
        out[4] = "kptr_restrict=" + (ch == null ? "需shell" : get("cat /proc/sys/kernel/kptr_restrict"));
        out[5] = "本机IP=" + localIp();
        return out;
    }

    private String get(String cmd) {
        String s = ch.exec(cmd, 6000).trim();
        return s.isEmpty() ? "(空)" : s.replace('\n', ' ');
    }

    public static String localIp() {
        try {
            for (Enumeration<NetworkInterface> e = NetworkInterface.getNetworkInterfaces(); e.hasMoreElements();) {
                NetworkInterface n = e.nextElement();
                for (Enumeration<InetAddress> a = n.getInetAddresses(); a.hasMoreElements();) {
                    InetAddress i = a.nextElement();
                    if (!i.isLoopbackAddress() && i instanceof Inet4Address) return i.getHostAddress();
                }
            }
        } catch (Throwable ignored) {}
        return "未知";
    }

    /** 一键开启 ADB over TCP 5555 与全局 adb 调试 */
    public boolean enableAdbTcp(int port) {
        if (ch == null) { say("✘ 无 shell 通道：先获取 Shizuku 授权或已有 root"); return false; }
        String p = String.valueOf(port);
        String[] cmds = {
                "settings put global adb_enabled 1",
                "settings put global adb_wifi_enabled 1",
                "setprop persist.adb.tls_server.enable 1",
                "setprop service.adb.tcp.port " + p,
                "setprop sys.usb.config adb",
                "stop adbd",
                "start adbd"
        };
        say("=== 开启无线 ADB（端口 " + p + "）===");
        for (String c : cmds) {
            say("$ " + c);
            String o = ch.exec(c, 6000).trim();
            if (!o.isEmpty()) say("  " + o.replace('\n', ' '));
        }
        String chk = get("getprop service.adb.tcp.port");
        say("校验 service.adb.tcp.port=" + chk);
        return p.equals(chk);
    }

    public boolean disableAdbTcp() {
        if (ch == null) return false;
        for (String c : new String[]{"setprop service.adb.tcp.port -1", "stop adbd", "start adbd"}) {
            say("$ " + c);
            String o = ch.exec(c, 6000).trim();
            if (!o.isEmpty()) say("  " + o.replace('\n', ' '));
        }
        return true;
    }

    /** 用 shell 给自己授予运行时权限（ADB 权限自检） */
    public String pmGrant(String perm) {
        if (ch == null) return "无 shell 通道";
        String c = "pm grant " + ctx.getPackageName() + " " + perm;
        String o = ch.exec(c, 8000).trim();
        say("$ " + c + (o.isEmpty() ? "  → 已执行" : "  → " + o.replace('\n', ' ')));
        return o;
    }

    /** 尝试从 /proc/kallsyms 读取符号地址，判断能否现场校准 profile */
    public String kallsymsProbe() {
        if (ch == null) return "无 shell 通道";
        String kp = get("cat /proc/sys/kernel/kptr_restrict");
        String out = ch.exec("grep -E ' (commit_creds|prepare_kernel_cred|__kmalloc|copy_from_user|avc_denied|selinux_enforcing|init_task|kthread_create_on_node|freezer_...)' /proc/kallsyms | head -20", 8000);
        if (out.contains("commit_creds") || out.contains("prepare_kernel_cred")) {
            return "可读（kptr_restrict=" + kp + "）\n" + out.trim();
        }
        return "不可读（kptr_restrict=" + kp + "）：" + (out.isEmpty() ? "无输出" : out.trim());
    }

    /** 现场生成 profile：把 kallsyms 符号写入 /data/local/tmp/airoot/local.conf */
    public String calibrate(String uname) {
        if (ch == null) return "无 shell 通道";
        String out = ch.exec("cat /proc/kallsyms 2>/dev/null | grep -E ' (commit_creds|prepare_kernel_cred|__kmalloc|kfree|copy_from_user|selinux_enforcing|init_task|avc_denied|do_execve|sys_call_table|ptmx_fops|modprobe_path|poweroff_cmd|__register_chrdev|cgroup_procs_write_handler|posix_cpu_timer|futex|ep_poll_callback|udp_sendmsg|pipe_buffer|seq_operations)'", 20000);
        if (!out.contains("commit_creds")) return "kallsyms 不可读，无法现场校准（需 root 或 kernel.kptr_restrict=0）";
        StringBuilder conf = new StringBuilder();
        conf.append("# 现场校准 profile · ").append(uname).append('\n');
        conf.append("# 由 /proc/kallsyms 在本机生成，非上游预置偏移\n");
        int n = 0;
        for (String line : out.split("\n")) {
            String[] a = line.trim().split("\\s+");
            if (a.length >= 3) {
                conf.append(a[2]).append('=').append(a[0]).append('\n');
                n++;
            }
        }
        conf.append("# symbols=").append(n).append('\n');
        String path = "/data/local/tmp/airoot/local-" + uname.replace('/', '_') + ".conf";
        // 通过 shell 写文件
        String esc = conf.toString().replace("'", "'\\''");
        ch.exec("mkdir -p /data/local/tmp/airoot; printf '%s' '" + esc + "' > " + path, 10000);
        String chk = ch.exec("wc -c < " + path, 5000).trim();
        say("现场校准：写入 " + n + " 个符号 → " + path + "（" + chk + " 字节）");
        return "已生成 " + path + "（" + n + " 符号，非瞎猜偏移）";
    }

    // ---- 系统页面跳转 ----
    public void openDeveloperSettings() {
        try {
            Intent i = new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(i);
        } catch (Throwable t) {
            try { ctx.startActivity(new Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
            catch (Throwable ignored) {}
        }
    }

    public void openWirelessDebug() {
        // Android 11+ 无线调试子页（部分 ROM 支持该 action，失败则回落开发者选项）
        String[] acts = {
                "android.settings.ADB_WIFI_SETTINGS",
                "com.android.settings.action.ADB_WIFI_SETTINGS",
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
        };
        for (String a : acts) {
            try {
                Intent i = new Intent(a).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                ctx.startActivity(i);
                return;
            } catch (Throwable ignored) {}
        }
    }

    public static String pairCommand(String ip, String port, String code) {
        return "adb pair " + ip + ":" + port + (code.isEmpty() ? "" : " " + code);
    }
    public static String connectCommand(String ip, int port) { return "adb connect " + ip + ":" + port; }
    public static String shizukuStartCommand() {
        return "adb shell sh /storage/emulated/0/Android/data/moe.shizuku.privileged.api/start.sh";
    }

    /**
     * 由内核串推 KMI（与 DirtyFragX 的 8 个 prebuilt .ko 命名对齐）。
     * 例：5.10.246-gki + Android 16 → android12-5.10（截图日志 "Using KMI: android12-5.10"）
     */
    public static String kmiOf(String uname, String androidRelease) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(\\d+)\\.(\\d+)\\.(\\d+)").matcher(uname);
        int a = 6, b = 1;
        if (m.find()) { a = Integer.parseInt(m.group(1)); b = Integer.parseInt(m.group(2)); }
        String kv = a + "." + b;
        // KMI 由内核大版本决定，与 Android 版本无关（GKI 冻结）
        if (kv.equals("5.10")) return "android12-5.10";
        if (kv.equals("5.15")) return "android13-5.15";
        if (kv.equals("6.1"))  return "android14-6.1";
        if (kv.equals("6.6"))  return "android15-6.6";
        if (kv.equals("6.12")) return "android16-6.12";
        if (kv.equals("6.18")) return "android17-6.18";
        return "android12-5.10";
    }

    /** 系统里是否存在可用的 adb 可执行文件（部分工程机/开发机自带） */
    public String localAdbBinary() {
        String[] paths = {"/system/bin/adb", "/system/xbin/adb", "/vendor/bin/adb",
                "/apex/com.android.adbd/bin/adb", ctx.getFilesDir() + "/adb"};
        for (String p : paths) {
            File f = new File(p);
            if (f.exists() && f.canExecute()) return p;
        }
        return null;
    }

    /**
     * 内置无线调试链路：用系统无线调试页的配对端口/配对码，
     * 若本机有 adb 可执行文件则直接 pair → connect → 启动 Shizuku server；
     * 否则生成完整命令并给出直达系统页面的引导。
     */
    public String wirelessBootstrap(String pairPort, String code) {
        String ip = localIp();
        StringBuilder r = new StringBuilder();
        r.append("本机 IP：").append(ip).append('\n');
        String bin = localAdbBinary();
        if (bin != null && ch != null && !code.isEmpty() && !pairPort.isEmpty()) {
            String[] cmds = {
                    bin + " pair " + ip + ":" + pairPort + " " + code,
                    bin + " connect " + ip + ":" + portOf(ch),
                    "sh /storage/emulated/0/Android/data/moe.shizuku.privileged.api/start.sh"
            };
            r.append("检测到本机 adb：").append(bin).append("\n");
            for (String c : cmds) {
                say("$ " + c);
                String o = ch.exec(c, 20000).trim();
                r.append("· ").append(c).append(" → ").append(o.isEmpty() ? "已执行" : o.replace('\n', ' ')).append('\n');
            }
            r.append("已下发；切回本 App 前台，BinderSender 会把 Shizuku binder 送到内置 provider。");
        } else {
            r.append("本机没有可供 App 直接调用的 adb 客户端二进制。\n");
            r.append("Android 限制：无线调试开关要 signature 级 WRITE_SECURE_SETTINGS，");
            r.append("配对用 SPAKE2 + TLS 证书由系统 adbd 持有，普通 App 无法自行完成握手。\n");
            r.append("因此内置流程为「直达系统页 → 填配对码 → 一键复制命令 → 检测 binder 到达」：\n");
            r.append("  1. ").append(AdbBridge.pairCommand(ip, pairPort.isEmpty() ? "<配对端口>" : pairPort,
                    code.isEmpty() ? "<6位配对码>" : code)).append('\n');
            r.append("  2. ").append(AdbBridge.connectCommand(ip, 5555)).append('\n');
            r.append("  3. ").append(AdbBridge.shizukuStartCommand()).append('\n');
            r.append("或在 Shizuku 里点「通过无线调试启动」→ 输入配对码 → 切回本 App 前台即可自动获得 binder。");
        }
        return r.toString();
    }

    private int portOf(ShizukuBridge.ExecChannel c) {
        String p = c.exec("getprop service.adb.tcp.port", 5000).trim();
        try { return Integer.parseInt(p); } catch (Exception e) { return 5555; }
    }
}
