package com.lyu323.temproot;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;

/** 自动获取必要权限：能自动申请的全部自动，系统不允许自动的给出一键直达设置页。 */
public class PermBridge {

    public interface Log { void onLog(String s); }

    private final Activity a;
    private final Log cb;
    private static final int REQ_NOTIFY = 8801, REQ_IGNORE_BATTERY = 8802;

    public PermBridge(Activity act, Log l) { a = act; cb = l; }
    private void say(String s) { if (cb != null) try { cb.onLog(s); } catch (Throwable ignored) {} }

    public boolean notification() {
        if (Build.VERSION.SDK_INT < 33) return true;
        return a.checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                == PackageManager.PERMISSION_GRANTED;
    }
    public boolean batteryOk() {
        try {
            PowerManager p = (PowerManager) a.getSystemService(Context.POWER_SERVICE);
            return Build.VERSION.SDK_INT < 23 || p.isIgnoringBatteryOptimizations(a.getPackageName());
        } catch (Throwable t) { return false; }
    }
    public boolean devOptions() {
        try {
            return Settings.Global.getInt(a.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0;
        } catch (Throwable t) { return false; }
    }
    public boolean adbEnabled() {
        try {
            return Settings.Global.getInt(a.getContentResolver(), Settings.Global.ADB_ENABLED, 0) != 0;
        } catch (Throwable t) { return false; }
    }

    public String[] status() {
        return new String[]{
                (notification() ? "✔" : "✘") + " 通知权限（通知栏输入配对码必需）",
                (batteryOk() ? "✔" : "✘") + " 忽略电池优化（防止前台服务被杀）",
                (devOptions() ? "✔" : "✘") + " 开发者选项",
                (adbEnabled() ? "✔" : "✘") + " USB 调试 / ADB 开关",
                "○ 无线调试 + 配对弹窗（仅系统可开，一键直达）",
                "○ 前台服务 / 包可见性（安装即授予）"
        };
    }

    /** 启动即自动申请通知权限（唯一运行时弹窗），不打断用户 */
    public void requestNotifications() {
        if (!notification() && Build.VERSION.SDK_INT >= 33) {
            say("[权限] 自动申请通知权限");
            try { a.requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIFY); }
            catch (Throwable ignored) {}
        }
    }

    /** 一键：自动申请所有可自动授予的权限（不自动跳设置页） */
    public void auto() {
        if (!notification() && Build.VERSION.SDK_INT >= 33) {
            say("[权限] 自动申请 POST_NOTIFICATIONS");
            try { a.requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIFY); }
            catch (Throwable t) { say("[权限] 通知权限申请失败：" + t); }
        }
        if (!batteryOk() && Build.VERSION.SDK_INT >= 23) {
            say("[权限] 自动申请忽略电池优化");
            try {
                Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                i.setData(Uri.parse("package:" + a.getPackageName()));
                a.startActivityForResult(i, REQ_IGNORE_BATTERY);
            } catch (Throwable t) {
                try { a.startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)); }
                catch (Throwable ignored) {}
            }
        }
    }

    public void openDev() {
        try { a.startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); }
        catch (Throwable t) {
            try { a.startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Throwable ignored) {}
        }
    }

    public void openWireless() {
        try { a.startActivity(new Intent("com.android.settings.APPLICATION_DEVELOPMENT_SETTINGS")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
        catch (Throwable t) { openDev(); }
        // Android 11+ 无线调试页有独立 action
        try { a.startActivity(new Intent("android.settings.ADB_WIRELESS_SETTINGS")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); }
        catch (Throwable ignored) {}
    }

    public void openNotificationSettings() {
        try {
            Intent i = new Intent("android.settings.APP_NOTIFICATION_SETTINGS");
            i.putExtra("app_package", a.getPackageName());
            a.startActivity(i);
        } catch (Throwable ignored) {}
    }

    public boolean allEssential() { return notification() && batteryOk() && devOptions() && adbEnabled(); }
}
