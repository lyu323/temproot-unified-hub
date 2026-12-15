package com.lyu323.temproot;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/** 内置无线调试激活服务：通知栏直接输入 6 位配对码（等价 Shizuku「通过无线调试启动」）。 */
public class WirelessAdbService extends Service {

    private static final String CH = "adb_pairing";
    private static final int NID = 7;
    private static final String KEY_CODE = "pairing_code";
    public static final String ACTION_START = "start";
    public static final String ACTION_REPLY = "reply";
    public static final String ACTION_STOP = "stop";
    private static final int FLAG_MUTABLE = 1 << 25; // Android 12+

    public static Intent start(Context c) { return new Intent(c, WirelessAdbService.class).setAction(ACTION_START); }

    private NotificationManager nm;

    @Override public void onCreate() {
        super.onCreate();
        nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        // API 26+ 渠道，反射创建以兼容低编译 SDK
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                Object ch = Class.forName("android.app.NotificationChannel")
                        .getConstructor(String.class, CharSequence.class, int.class)
                        .newInstance(CH, "无线调试配对", 4);
                try { ch.getClass().getMethod("setSound", android.net.Uri.class, android.media.AudioAttributes.class)
                        .invoke(ch, null, null); } catch (Throwable ignored) {}
                NotificationManager.class.getMethod("createNotificationChannel",
                        Class.forName("android.app.NotificationChannel")).invoke(nm, ch);
            } catch (Throwable ignored) {}
        }
    }

    @Override public int onStartCommand(Intent i, int flags, int id) {
        String a = i == null ? ACTION_START : i.getAction();
        if (ACTION_STOP.equals(a)) { stopForeground(true); stopSelf(); return START_NOT_STICKY; }
        WirelessAdb w = WirelessAdb.get(this);
        if (ACTION_START.equals(a)) w.forceDiscovery(); else w.startDiscovery();
        Notification n;
        if (ACTION_REPLY.equals(a)) {
            CharSequence code = RemoteInput.getResultsFromIntent(i) == null ? ""
                    : RemoteInput.getResultsFromIntent(i).getCharSequence(KEY_CODE);
            final String c = code == null ? "" : code.toString().trim();
            n = working();
            new Thread(new Runnable() {
                public void run() {
                    boolean ok = w.pair(c);
                    w.firePaired(ok);
                    try { nm.notify(NID, result(ok, ok ? "ADB 通道已就绪，自动继续提权" : w.lastResult)); } catch (Throwable ignored) {}
                    stopForeground(true);
                    stopSelf();
                }
            }, "adb-pair").start();
        } else {
            n = searching(w);
        }
        try { startForeground(NID, n); } catch (Throwable t) { try { nm.notify(NID, n); } catch (Throwable ignored) {} }
        return START_REDELIVER_INTENT;
    }

    private Notification.Builder base(String title, String text) {
        Notification.Builder b = new Notification.Builder(this);
        if (Build.VERSION.SDK_INT >= 26) {
            try { b.getClass().getMethod("setChannelId", String.class).invoke(b, CH); }
            catch (Throwable ignored) {}
        }
        return b.setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(title).setContentText(text).setOngoing(true);
    }

    private PendingIntent replyIntent() {
        Intent i = new Intent(this, WirelessAdbService.class).setAction(ACTION_REPLY);
        int f = (Build.VERSION.SDK_INT >= 31 ? FLAG_MUTABLE : 0) | PendingIntent.FLAG_UPDATE_CURRENT;
        // API 26+ 用 getForegroundService，保证后台/锁屏下也能被通知栏触发
        try {
            return (PendingIntent) PendingIntent.class
                    .getMethod("getForegroundService", Context.class, int.class, Intent.class, int.class)
                    .invoke(null, this, 1, i, f);
        } catch (Throwable t) {
            return PendingIntent.getService(this, 1, i, f);
        }
    }

    private Notification searching(final WirelessAdb w) {
        RemoteInput ri = new RemoteInput.Builder(KEY_CODE).setLabel("输入 6 位 WLAN 配对码").build();
        Notification.Action act = new Notification.Action.Builder(null, "输入配对码", replyIntent())
                .addRemoteInput(ri).build();
        String txt = w.pairingPort > 0
                ? "可选通道 · 配对端口 " + w.pairingPort + " · 点下方输入配对码（提权本身不需要）"
                : "可选通道 · 请打开「使用配对码配对设备」并保持弹窗不关（提权本身不需要）";
        Notification.Builder nb = base("无线调试激活", txt).addAction(act);
        // 重新搜索：mDNS 服务发现重启，拿到最新配对端口
        try {
            PendingIntent rp = PendingIntent.getService(this, 3,
                    new Intent(this, WirelessAdbService.class).setAction(ACTION_START),
                    (Build.VERSION.SDK_INT >= 31 ? FLAG_MUTABLE : 0) | PendingIntent.FLAG_UPDATE_CURRENT);
            nb.addAction(new Notification.Action.Builder(null, "重新搜索", rp).build());
        } catch (Throwable ignored) {}
        return nb.build();
    }

    private Notification working() {
        return base("正在配对…", "正在完成 SPAKE2 握手与 ADB 授权，请稍候").build();
    }

    private Notification result(boolean ok, String msg) {
        Notification.Builder b = new Notification.Builder(this);
        if (Build.VERSION.SDK_INT >= 26) {
            try { b.getClass().getMethod("setChannelId", String.class).invoke(b, CH); } catch (Throwable ignored) {}
        }
        String text = msg == null ? "" : msg;
        b.setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(ok ? "✔ 无线调试已激活" : "✘ 配对失败")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text));
        Intent open = getPackageManager().getLaunchIntentForPackage(getPackageName());
        if (open != null) b.setContentIntent(PendingIntent.getActivity(this, 2, open,
                Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_IMMUTABLE : 0));
        return b.setOngoing(false).build();
    }

    @Override public IBinder onBind(Intent i) { return null; }
}
