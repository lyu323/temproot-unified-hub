package com.lyu323.temproot;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.IntentSender;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 临时 Root 一键提权引擎 v7.0.0
 *
 * 把收集到的开源提权项目官方原包全部内置在 assets/loaders/，
 * 自动读取本机内核串与机型，自动匹配该内核对应的 loader，
 * 一键调起系统安装器安装内置原包，或一键启动已装 loader。
 *
 * 本 APK 不编写、不内嵌任何自行实现的内核漏洞利用代码。
 */
public class MainActivity extends Activity {

    private static final String[] TABS = {
            "激活与授权", "提权", "日志"
    };
    private static final String AUTHORITY = "com.lyu323.temproot.files";
    private static final String ACTION_INSTALL_DONE = "com.lyu323.temproot.INSTALL_DONE";
    private static final int FLAG_IMMUTABLE = 67108864; // Android 12+ 显式要求
    private String pendingPkg = "";
    private Loader pendingLoader = null;
    private RootBridge bridge;
    private EngineRunner engine;
    private final List<String> logs = new ArrayList<String>();

    private static final int C_BG = Color.parseColor("#F4F6FB");
    private static final int C_CARD = Color.WHITE;
    private static final int C_MAIN = Color.parseColor("#2962FF");
    private static final int C_DARK = Color.parseColor("#122A63");
    private static final int C_TEXT = Color.parseColor("#1B2437");
    private static final int C_SUB = Color.parseColor("#6B7688");
    private static final int C_OK = Color.parseColor("#16A34A");
    private static final int C_WARN = Color.parseColor("#EA8A00");
    private static final int C_BAD = Color.parseColor("#DC2626");
    private static final int C_LINE = Color.parseColor("#E4E9F2");
    private PermBridge perm;
    private boolean pendingAutoRoot = false;
    private TextView logView = null;

    private LinearLayout page;
    private int current = 0;
    private final List<DbEntry> db = new ArrayList<DbEntry>();
    private final List<Loader> loaders = new ArrayList<Loader>();
    private String uname = "", procVersion = "", brand = "", model = "";
    private List<Loader> ranked = new ArrayList<Loader>();
    private String manualQuery = "";

    static class DbEntry {
        String brand, keys, tool, repo, cve, status, note;
    }

    static class Loader {
        String file, cn, brands, keys, cve, pkg, pre, status, note;
        long size;
        int score;
        String reason = "";
        boolean fixed = false;
        boolean builtIn = false;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            loadDb();
            readDevice();
            loadLoaders();
            ranked = adapt();
            bridge = new RootBridge(this, bridgeCb);
            engine = new EngineRunner(this, new EngineRunner.Log() {
                public void onLog(String s) { addLog(s); }
            });
            perm = new PermBridge(this, new PermBridge.Log() {
                public void onLog(String s) { addLog(s); }
            });
            WirelessAdb.get(this).setPairCallback(new WirelessAdb.PairCallback() {
                public void onPaired(boolean ok) {
                    if (!ok) { toast("配对失败，看通知与日志"); return; }
                    toast("无线调试已激活");
                    if (pendingAutoRoot) {
                        pendingAutoRoot = false;
                        if (engine != null) { engine.run(uname, Build.MODEL); select(2); }
                    }
                }
            });
            perm.requestNotifications();
            try { registerReceiver(installReceiver, new IntentFilter(ACTION_INSTALL_DONE)); }
            catch (Throwable ignored) {}
            buildUi();
        } catch (Throwable t) {
            setContentView(fallback(t));
        }
    }

    @Override
    protected void onDestroy() {
        try { unregisterReceiver(installReceiver); } catch (Throwable ignored) {}
        try { if (bridge != null) bridge.stopWatch(); } catch (Throwable ignored) {}
        super.onDestroy();
    }

    private final RootBridge.Callback bridgeCb = new RootBridge.Callback() {
        public void onLog(String s) { addLog(s); }
        public void onRootSuccess(String pkg, String name) {
            addLog(pkg == null ? "已拿到 root，但没装面具/管理器" : "已自动跳转到 " + name);
            toast(pkg == null ? "提权成功！到「面具管理」页安装管理器" : "提权成功！已自动打开 " + name);
            try { if (current == 3) select(3); } catch (Throwable ignored) {}
        }
        public void onTimeout() { toast("提权未成功，请看「面具管理」页的日志"); }
    };

    private void addLog(String s) {
        logs.add(s);
        if (logs.size() > 300) logs.remove(0);
        renderLog();
    }
    private void renderLog() {
        try {
            if (current == 2 && logView != null)
                logView.setText(logs.isEmpty() ? "等待执行…" : join(logs.toArray(new String[logs.size()]), "\n"));
        } catch (Throwable ignored) {}
    }

    private final BroadcastReceiver installReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            String pkg = i.getStringExtra("target_pkg");
            if (pkg == null) pkg = pendingPkg;
            if (status == PackageInstaller.STATUS_SUCCESS) {
                toast("已就绪，开始执行引擎");
                if (engine != null) engine.run(uname, Build.MODEL);
                try { select(1); } catch (Throwable ignored) {}
            } else if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = i.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    try { confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(confirm); }
                    catch (Throwable ignored) {}
                }
            } else {
                String msg = i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
                toast("会话安装未完成：" + (msg == null ? "状态码 " + status : msg) + "，改走系统安装界面");
                if (pendingLoader != null) installViaIntent(pendingLoader);
            }
        }
    };

    private View fallback(Throwable t) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackgroundColor(C_BG);
        l.setPadding(24, 40, 24, 24);
        TextView tv = new TextView(this);
        tv.setText("初始化失败：" + t.getClass().getSimpleName() + "\n" + String.valueOf(t.getMessage()));
        tv.setTextColor(C_BAD);
        tv.setTextSize(16);
        l.addView(tv);
        return l;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);

        android.graphics.drawable.GradientDrawable hg = new android.graphics.drawable.GradientDrawable(
                android.graphics.drawable.GradientDrawable.Orientation.TL_BR,
                new int[]{C_DARK, C_MAIN});
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.VERTICAL);
        head.setBackgroundDrawable(hg);
        head.setPadding(dp(20), dp(20), dp(20), dp(18));
        TextView title = new TextView(this);
        title.setText("临时 Root 工作台");
        title.setTextColor(Color.WHITE);
        title.setTextSize(21);
        title.setTypeface(null, Typeface.BOLD);
        head.addView(title);
        TextView sub = new TextView(this);
        sub.setText("内置无线调试 · 一键提权 · v8.0.0");
        sub.setTextColor(Color.parseColor("#C9D8FF"));
        sub.setTextSize(12);
        sub.setPadding(0, dp(3), 0, 0);
        head.addView(sub);
        root.addView(head);

        final LinearLayout tabRow = new LinearLayout(this);
        tabRow.setOrientation(LinearLayout.HORIZONTAL);
        tabRow.setBackgroundColor(C_CARD);
        for (int i = 0; i < TABS.length; i++) {
            final int idx = i;
            LinearLayout col = new LinearLayout(this);
            col.setOrientation(LinearLayout.VERTICAL);
            col.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            TextView tv = new TextView(this);
            tv.setText(TABS[i]); tv.setGravity(android.view.Gravity.CENTER);
            tv.setTextSize(14); tv.setPadding(dp(4), dp(12), dp(4), dp(9));
            tv.setTextColor(i == 0 ? C_MAIN : C_SUB);
            tv.setTypeface(null, i == 0 ? Typeface.BOLD : Typeface.NORMAL);
            col.addView(tv);
            View bar = new View(this);
            bar.setBackgroundColor(i == 0 ? C_MAIN : Color.TRANSPARENT);
            col.addView(bar, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(3)));
            col.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { select(idx); } });
            tabRow.addView(col);
        }
        root.addView(tabRow);

        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(14), dp(12), dp(14), dp(28));
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.addView(page);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);
        select(0);
    }

    private void select(int idx) {
        current = idx;
        logView = null;
        try {
            LinearLayout tabRow = (LinearLayout) ((LinearLayout) page.getParent().getParent()).getChildAt(1);
            for (int i = 0; i < tabRow.getChildCount(); i++) {
                LinearLayout col = (LinearLayout) tabRow.getChildAt(i);
                TextView tv = (TextView) col.getChildAt(0);
                tv.setTextColor(i == idx ? C_MAIN : C_SUB);
                tv.setTypeface(null, i == idx ? Typeface.BOLD : Typeface.NORMAL);
                col.getChildAt(1).setBackgroundColor(i == idx ? C_MAIN : Color.TRANSPARENT);
            }
        } catch (Throwable ignored) {}
        page.removeAllViews();
        try {
            if (idx == 0) pageActivate();
            else if (idx == 1) pageRoot();
            else pageExecLog();
        } catch (Throwable t) {
            page.addView(label("页面加载失败：" + t.getClass().getSimpleName(), 14, C_BAD));
        }
    }

    // ---------- 0 激活与授权 ----------
    private void pageActivate() {
        final WirelessAdb w = WirelessAdb.get(this);
        card("权限自检", join(perm.status(), "\n"), 12, C_TEXT);
        Button pa = button("自动获取必要权限", C_LINE);
        pa.setTextColor(C_MAIN);
        pa.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            perm.auto(); toast("已自动申请，稍后点刷新"); } });
        page.addView(pa);

        Button go = button("① 一键激活无线调试", C_MAIN);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                perm.auto();
                try {
                    Intent svc = WirelessAdbService.start(MainActivity.this);
                    if (Build.VERSION.SDK_INT >= 26) {
                        try { android.content.Context.class.getMethod("startForegroundService", Intent.class)
                                .invoke(MainActivity.this, svc); }
                        catch (Throwable t) { startService(svc); }
                    } else startService(svc);
                    toast("下拉通知栏，点输入配对码");
                } catch (Throwable t) { toast("启动失败：" + t.getMessage()); }
            }
        });
        page.addView(go);
        steps(w.status());
        Button dev = button("打开开发者选项 / 无线调试页", C_LINE);
        dev.setTextColor(C_TEXT);
        dev.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { perm.openWireless(); } });
        page.addView(dev);
        Button rf = button("刷新状态", C_LINE);
        rf.setTextColor(C_SUB);
        rf.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { select(0); } });
        page.addView(rf);
        card("配对码在哪", "开发者选项 → 无线调试 → 使用配对码配对设备；保持弹窗不关，下拉通知栏输入 6 位码。", 12, C_SUB);
    }

    // ---------- 1 提权 ----------
    private void pageRoot() {
        final WirelessAdb w = WirelessAdb.get(this);
        boolean rooted = RootBridge.hasRoot();
        card("本机状态", (rooted ? "● 已获取 root" : "○ 尚未获取 root") + "\n"
                + Build.MODEL + "  ·  " + uname + "\n"
                + "KMI " + AdbBridge.kmiOf(uname, Build.VERSION.RELEASE) + "  ·  "
                + (w.connected ? "ADB shell 已就绪" : "通道未激活"), 13, rooted ? C_OK : C_TEXT);
        Button go = button("② 一键获取临时 Root 权限", C_MAIN);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                perm.auto();
                if (engine == null) return;
                if (RootBridge.hasRoot() || w.connected) {
                    pendingAutoRoot = false; engine.run(uname, Build.MODEL); select(2);
                } else {
                    pendingAutoRoot = true;
                    try {
                        Intent svc = WirelessAdbService.start(MainActivity.this);
                        if (Build.VERSION.SDK_INT >= 26) {
                            try { android.content.Context.class.getMethod("startForegroundService", Intent.class)
                                    .invoke(MainActivity.this, svc); }
                            catch (Throwable t) { startService(svc); }
                        } else startService(svc);
                    } catch (Throwable ignored) {}
                    toast("下拉通知栏输配对码，成功后自动继续提权");
                }
            }
        });
        page.addView(go);
        card("内置引擎", "26 个开源项目 · 541 个内核 profile · 31 个 KMI 模块 · Neo8 专属链（IpSec 页缓存）。", 12, C_SUB);
        Button mgr = button("打开面具 / 管理器", C_LINE);
        mgr.setTextColor(C_TEXT);
        mgr.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String[] ps = {"com.topjohnwu.magisk","me.weishu.kernelsu","io.github.kernelsu.next",
                        "me.bmax.apatch","com.sukisu.ultra","com.sukisu.nova"};
                for (String x : ps) {
                    try {
                        getPackageManager().getPackageInfo(x, 0);
                        Intent i = getPackageManager().getLaunchIntentForPackage(x);
                        if (i != null) { i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(i); return; }
                    } catch (Exception ignored) {}
                }
                toast("未检测到管理器");
            }
        });
        page.addView(mgr);
    }

    // ---------- 0 自动检测 ----------
    private void pageDetect() {
        card("本机自动检测结果", "全部在本地读取，不联网、不上传。", 12, C_SUB);
        kv("品牌 / 厂商", Build.BRAND + " / " + Build.MANUFACTURER);
        kv("机型", Build.MODEL + " (" + Build.DEVICE + ")");
        kv("Android", Build.VERSION.RELEASE + "  API " + Build.VERSION.SDK_INT);
        kv("安全补丁", Build.VERSION.SECURITY_PATCH);
        kv("ABI", join(Build.SUPPORTED_ABIS, ", "));
        kv("uname -r", uname.isEmpty() ? "读取失败" : uname);
        card("/proc/version", procVersion.isEmpty() ? "读取失败" : procVersion, 11, C_SUB);

        int[] k = kernel();
        String branch = k[0] + "." + k[1];
        String fix = "内核 " + branch + " 分支：43499 修复线 " + fixLine("43499", branch)
                + " · 43284 修复线 " + fixLine("43284", branch);
        card("漏洞窗口判断", fix + "\n当前补丁号 " + k[2]
                + (cveFixed("43499") ? " → GhostLock 43499 已修复" : " → 43499 仍在窗口内")
                + (cveFixed("43284") ? "；DirtyFrag 43284 已修复" : "；43284 仍在窗口内"),
                12, cveFixed("43499") && cveFixed("43284") ? C_BAD : C_TEXT);

        card("本机 Root 状态", RootBridge.hasRoot()
                ? "✔ 已拿到 root（su -c id 返回 uid=0）\n点一键按钮会直接跳转面具/管理器，不再执行任何 exploit。"
                : "○ su 暂不可用，点一键按钮自动跑完整链路。\n"
                  + "若 KernelSU 显示「工作中」但这里为否，去管理器「超级用户」页给 com.lyu323.temproot 授权。",
                13, RootBridge.hasRoot() ? C_OK : C_TEXT);
        card("KMI 与载荷", "KMI " + AdbBridge.kmiOf(uname, Build.VERSION.RELEASE)
                + " → dfroot-" + AdbBridge.kmiOf(uname, Build.VERSION.RELEASE) + ".ko（已内置，页缓存链）", 12, C_SUB);

        card("自动适配结论", "内置 24 个开源提权引擎、540 个逐内核 profile、16 个 KMI 专用 ko，"
                + "全部合并进本 APK，点按钮直接执行，不安装任何应用。", 13, C_MAIN);
        Button goRoot = button("一键执行提权（不安装任何应用）", C_MAIN);
        goRoot.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (engine == null) { toast("引擎初始化中"); return; }
                engine.run(uname, Build.MODEL);
                toast("已开始执行，去「执行日志」看每一步");
                select(1);
            }
        });
        page.addView(goRoot);
        card("一键链路说明", "点按钮后：先判已有 root（有就直接跳面具）→ 判 KMI → "
                + "四级 profile 匹配（精确/近似/模板/现场 kallsyms）→ 官方 Shizuku 通道授权 → "
                + "释放对应引擎载荷到 /data/local/tmp → 经 Shizuku 的 shell 上下文直接执行 ELF → "
                + "加载 kernelsu.ko → 每 2 秒轮询 su -c id → 检测 uid=0 自动跳面具。\n"
                + "全程不再调起系统安装界面、不下载、不安装任何提权工具。", 12, C_TEXT);
        card("Shizuku 状态", shizukuStatus(), 12, C_TEXT);
        Button reqPerm = button("一键申请 Shizuku 授权（弹出官方弹窗）", C_MAIN);
        reqPerm.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (engine == null) return;
                engine.requestPermission(null);
                toast("已发起授权，请在弹窗点「允许」");
                select(1);
            }
        });
        page.addView(reqPerm);

        Button again = button("重新检测并自动适配", C_MAIN);
        again.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                readDevice(); ranked = adapt(); select(0); toast("已重新适配");
            }
        });
        page.addView(again);

        final EditText et = new EditText(this);
        et.setHint("可选：手动粘贴内核串 / 机型 / 固件号再适配");
        et.setTextSize(13);
        et.setBackgroundColor(C_CARD);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(et, wide());
        Button go = button("按输入重新适配", C_SUB);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                manualQuery = et.getText().toString().trim();
                ranked = adapt(); select(1);
                toast("已按输入重排");
            }
        });
        page.addView(go);
    }

    // ---------- 2 日志 ----------
    private void pageExecLog() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        android.graphics.drawable.GradientDrawable d = round(Color.parseColor("#0F172A"), dp(12));
        box.setBackgroundDrawable(d);
        box.setPadding(dp(12), dp(12), dp(12), dp(12));
        logView = new TextView(this);
        logView.setText(logs.isEmpty() ? "等待执行…" : join(logs.toArray(new String[logs.size()]), "\n"));
        logView.setTextColor(Color.parseColor("#A7F3D0"));
        logView.setTextSize(11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setLineSpacing(dp(2), 1f);
        box.addView(logView);
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(10);
        page.addView(box, lp);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button clear = smallButton("清空", C_MAIN);
        clear.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            logs.clear(); renderLog(); } });
        row.addView(clear, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Button cp = smallButton("复制", C_MAIN);
        cp.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            copy(join(logs.toArray(new String[logs.size()]), "\n")); } });
        row.addView(cp, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Button again = smallButton("重新执行", C_MAIN);
        again.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            if (engine != null) { engine.run(uname, Build.MODEL); toast("已开始执行"); } } });
        row.addView(again, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        page.addView(row);
        if (engine != null && engine.isRunning()) {
            Button stop = button("停止轮询", C_LINE);
            stop.setTextColor(C_SUB);
            stop.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { engine.stopWatch(); select(2); } });
            page.addView(stop);
        }
    }

    // ---------- 2 无线调试 / ADB 权限 ----------
    private void pageAdb() {
        card("内置无线调试与 ADB 权限", "不用电脑也能把 ADB 通道拉起来：状态自检 → 一键开 ADB over TCP → "
                + "生成 adb pair / connect 命令 → 启动 Shizuku 服务。全部经已有 shell 通道执行。", 13, C_TEXT);
        final AdbBridge a = engine == null ? null : engine.adb();
        if (a == null) { page.addView(label("初始化中", 12, C_SUB)); return; }

        String[] st = a.status();
        card("当前 ADB 状态", join(st, "\n"), 12, C_TEXT);
        card("执行通道", a.hasShell() ? "✔ 已就绪，可直接执行下列开关命令"
                : "○ 暂无 shell 通道。先点下面「一键申请 Shizuku 授权」；若 Shizuku 未启动，"
                  + "先用「开发者选项 → 无线调试」配合下方命令启动。", 12, C_TEXT);

        Button perm = button("一键申请 Shizuku 授权（弹官方弹窗）", C_MAIN);
        perm.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { if (engine != null) engine.requestPermission(null); toast("已发起授权"); }
        });
        page.addView(perm);
        page.addView(openButtonCustom("打开开发者选项", new Runnable() {
            public void run() { a.openDeveloperSettings(); }
        }));
        page.addView(openButtonCustom("打开无线调试设置页", new Runnable() {
            public void run() { a.openWirelessDebug(); }
        }));

        final int[] port = {5555};
        Button on = button("一键开启 ADB over TCP 5555", C_MAIN);
        on.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                boolean ok = a.enableAdbTcp(port[0]);
                toast(ok ? "已开启，adb connect " + AdbBridge.localIp() + ":" + port[0]
                        : "已下发命令，但 ROM 可能限制；看「执行日志」");
                select(1);
            }
        });
        page.addView(on);
        Button off = button("关闭 ADB over TCP", C_SUB);
        off.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { a.disableAdbTcp(); select(1); }
        });
        page.addView(off);

        String ip = AdbBridge.localIp();
        card("配对与连接命令", "复制后可在电脑 adb、Termux 或另一台手机执行：\n"
                + "· " + AdbBridge.connectCommand(ip, 5555) + "\n"
                + "· " + AdbBridge.pairCommand(ip, "<配对端口>", "<6位配对码>") + "\n"
                + "· " + AdbBridge.shizukuStartCommand() + "\n"
                + "配对码在「开发者选项 → 无线调试 → 使用配对码配对设备」里显示，"
                + "属于系统 UI 私有数据，任何 App 都读不到，需你手动填。", 12, C_SUB);
        final String[] cmds = {
                AdbBridge.connectCommand(ip, 5555),
                AdbBridge.pairCommand(ip, "<配对端口>", "<6位配对码>"),
                AdbBridge.shizukuStartCommand()
        };
        String[] names = {"复制 adb connect", "复制 adb pair", "复制 Shizuku 无线启动命令"};
        for (int i = 0; i < cmds.length; i++) {
            final int k = i;
            Button b = button(names[i], C_SUB);
            b.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { copy(cmds[k]); } });
            page.addView(b);
        }

        Button grant = button("pm grant 自检（给自己授 QUERY_ALL_PACKAGES）", C_SUB);
        grant.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                a.pmGrant("android.permission.QUERY_ALL_PACKAGES");
                select(1);
            }
        });
        page.addView(grant);
        Button kp = button("kallsyms 现场符号自检", C_MAIN);
        kp.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String r = a.kallsymsProbe();
                addLog("kallsyms 自检：" + r);
                toast("结果已写入执行日志");
                select(1);
            }
        });
        page.addView(kp);
        Button cal = button("现场生成内核符号 profile", C_MAIN);
        cal.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String r = a.calibrate(uname);
                addLog("现场校准：" + r);
                toast(r.startsWith("已生成") ? "已生成 profile" : "无法校准，看日志");
                select(1);
            }
        });
        page.addView(cal);
        card("内置无线调试（不依赖已启动的 Shizuku）", "把系统「无线调试」页显示的"
                + "配对端口与 6 位配对码填进来，点下面按钮即可拉起完整链路。", 13, C_MAIN);
        final EditText etPort = new EditText(this);
        etPort.setHint("配对端口（如 38851，取自「与设备配对」弹窗的 IP 地址和端口）");
        etPort.setTextSize(13); etPort.setBackgroundColor(C_CARD);
        etPort.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(etPort, wide());
        final EditText etCode = new EditText(this);
        etCode.setHint("6 位 WLAN 配对码（如 508609）");
        etCode.setInputType(InputType.TYPE_CLASS_NUMBER);
        etCode.setTextSize(13); etCode.setBackgroundColor(C_CARD);
        etCode.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(etCode, wide());
        Button boot = button("一键内置无线调试 → 启动 Shizuku", C_MAIN);
        boot.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String pp = etPort.getText().toString().trim();
                String cc = etCode.getText().toString().trim();
                String r = a.wirelessBootstrap(pp, cc);
                addLog("=== 内置无线调试链路 ===\n" + r);
                toast("已下发，结果写到执行日志");
                select(1);
            }
        });
        page.addView(boot);
        page.addView(openButtonCustom("打开系统无线调试页（抄配对码）", new Runnable() {
            public void run() { a.openWirelessDebug(); }
        }));
        card("为什么 App 不能自己打开无线调试开关", "这是 Android 的系统级限制，不是功能没做：\n"
                + "· 打开开关要 signature 级 WRITE_SECURE_SETTINGS / adbd setprop，普通 App 拿不到；\n"
                + "· 配对走 SPAKE2 + TLS，证书由系统 adbd 持有，App 无法自己完成握手；\n"
                + "· 配对码只显示在系统 UI 的私有窗口里，任何第三方 App 都读不到。\n"
                + "能做到的已内置：直达系统页、配对码输入、pair/connect/启动命令自动生成与复制、"
                + "binder 到达检测、以及拿到 shell 通道后 adb_enabled / ADB over TCP 全开关。\n"
                + "Shizuku 官方自己也是「通过无线调试启动」这套流程，不是凭空开关。", 12, C_WARN);
        card("说明", "ADB over TCP 需要 shell 权限才能开；Shizuku 授权后本页命令直接生效。"
                + "配对码与 Shizuku 首次启动命令属于 Android 权限模型要求的一次性人工步骤，"
                + "App 无法代替系统读取。", 12, C_SUB);
    }

    private Button openButtonCustom(String text, final Runnable r) {
        Button b = button(text, C_MAIN);
        b.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { r.run(); } });
        return b;
    }

    // ---------- 2 引擎资产 ----------
    private void pageEngines() {
        card("全部引擎已内置（不是下载、不是安装）", "构建期把 24 个开源提权项目的 dex、so、"
                + "kernel_profiles/*.conf、kernelsu.ko、payload 全部提取合并进本 APK 的 assets/engine/。"
                + "运行时按 uname -r 精确选 profile 后直接执行。", 13, C_TEXT);
        List<String> es = new ArrayList<String>();
        try {
            String[] a = getAssets().list("engine");
            if (a != null) for (String x : a) if (!x.endsWith(".txt")) es.add(x);
        } catch (Throwable ignored) {}
        Collections.sort(es);
        int confs = 0, elfs = 0;
        for (String e : es) {
            try {
                String[] fs = getAssets().list("engine/" + e);
                if (fs == null) continue;
                int c = 0, el = 0;
                for (String f : fs) { if (f.endsWith(".conf")) c++; if (f.endsWith(".ko") || f.endsWith(".so") || (!f.contains("."))) el++; }
                confs += c; elfs += el;
                LinearLayout r = new LinearLayout(this);
                r.setOrientation(LinearLayout.HORIZONTAL);
                r.setBackgroundColor(C_CARD);
                r.setPadding(dp(12), dp(8), dp(12), dp(8));
                TextView t = new TextView(this);
                t.setText(e + "   ·   " + fs.length + " 项 / " + c + " profile");
                t.setTextColor(C_TEXT); t.setTextSize(12);
                t.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
                r.addView(t);
                LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(1);
                page.addView(r, lp);
            } catch (Throwable ignored) {}
        }
        card("合计", "引擎 " + es.size() + " 个 · profile " + confs + " 个 · 载荷约 " + elfs + " 项", 12, C_OK);
        card("许可与来源", "全部载荷原封不动来自各官方开源项目（DirtyFragX / DirtyFrag / LSPrivilege / "
                + "TimerRoot / Shark-en / RootMyS24 / uhidroot / LkyRT / PicoBox / GhostLock 系 / "
                + "GhostKey / KSuRoot / AAA / 白鹿 / SukiSU）。索引与 SHA256 见包内 assets/", 11, C_SUB);
    }

    // ---------- 3 面具管理 ----------
    private void pageManager() {
        boolean rooted = RootBridge.hasRoot();
        card("当前 Root 状态", rooted
                ? "✔ 已拿到 root（su -c id 返回 uid=0）\n临时 root 重启后失效，别硬重启。"
                : "○ 尚未拿到 root\n点「自动检测」页的「一键获取临时 Root 权限」启动自动链路。",
                13, rooted ? C_OK : C_TEXT);

        card("面具 / 管理器检测", bridge == null ? "初始化中…"
                : "已安装 " + bridge.managerCount() + " / " + RootBridge.MANAGERS.length
                        + " 个。提权成功后会自动跳转到第一个已装的管理器。", 12, C_SUB);
        if (bridge != null) {
            for (final String[] m : RootBridge.MANAGERS) {
                final boolean ok = bridge.installed(m[1]);
                LinearLayout r = new LinearLayout(this);
                r.setOrientation(LinearLayout.HORIZONTAL);
                r.setBackgroundColor(C_CARD);
                r.setPadding(dp(12), dp(8), dp(12), dp(8));
                TextView t = new TextView(this);
                t.setText((ok ? "✔ " : "○ ") + m[0] + (ok ? "  " + bridge.version(m[1]) : "  未安装"));
                t.setTextColor(ok ? C_OK : C_SUB);
                t.setTextSize(13);
                t.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
                r.addView(t);
                if (ok) {
                    Button b = smallButton("打开", C_MAIN);
                    b.setOnClickListener(new View.OnClickListener() {
                        public void onClick(View v) { bridge.launchByPkg(m[1]); }
                    });
                    r.addView(b);
                }
                LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(1);
                page.addView(r, lp);
            }
        }
        card("面具管理器", "本版本不安装任何应用。若没有管理器，提权成功后仍可用 su -c 管理；"
                + "需要图形界面时从下方官方 Release 自行安装 Magisk / KernelSU。", 12, C_SUB);
        if (bridge != null && bridge.firstManager() != null) {
            final String[] first = bridge.firstManager();
            Button b = button("自动跳转到面具 / 管理器（" + first[0] + "）", C_MAIN);
            b.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { bridge.launchByPkg(first[1]); }
            });
            page.addView(b);
        }
        page.addView(openButton("下载 Magisk 官方管理器", "https://github.com/topjohnwu/Magisk/releases"));
        page.addView(openButton("下载 KernelSU 官方管理器", "https://github.com/tiann/KernelSU/releases"));
        page.addView(openButton("下载 APatch 官方管理器", "https://github.com/bmax121/APatch/releases"));

        card("自动提权监听", bridge == null ? "初始化中…"
                : (bridge.isWatching() ? "● 正在每 2 秒检测 su -c id，成功后自动跳转面具" : "○ 未运行"),
                12, bridge != null && bridge.isWatching() ? C_OK : C_SUB);
        if (bridge != null) {
            if (!bridge.isWatching()) {
                Button b = button("开始监听（提权中若未自动启动）", C_MAIN);
                b.setOnClickListener(new View.OnClickListener() {
                    public void onClick(View v) { bridge.startWatch(); select(3); }
                });
                page.addView(b);
            } else {
                Button b = button("停止监听", C_SUB);
                b.setOnClickListener(new View.OnClickListener() {
                    public void onClick(View v) { bridge.stopWatch(); select(3); }
                });
                page.addView(b);
            }
        }
        Button again = button("刷新状态", C_SUB);
        again.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { select(3); }
        });
        page.addView(again);

        List<String> mods = RootBridge.modules();
        card("已装模块（只读） · " + mods.size(), mods.isEmpty()
                ? "读不到 /data/adb/modules：未 root、管理器未加载模块，或临时 root 未软重启激活模块。\n"
                  + "拿到 root 后用工具里的「软重启激活模块」，再回来刷新。"
                : join(mods.toArray(new String[mods.size()]), "\n"), 12, C_SUB);

        card("运行日志", logs.isEmpty() ? "暂无日志。点「一键获取临时 Root 权限」后这里会逐步记录。"
                : join(logs.toArray(new String[logs.size()]), "\n"), 11, C_TEXT);
        Button clear = button("清空日志", C_SUB);
        clear.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { logs.clear(); select(3); }
        });
        page.addView(clear);
        Button cp = button("复制日志", C_SUB);
        cp.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { copy(join(logs.toArray(new String[logs.size()]), "\n")); }
        });
        page.addView(cp);
    }

    private String shizukuStatus() {
        if (engine == null) return "初始化中";
        ShizukuBridge b = engine.shizuku();
        b.probe();
        return b.summary() + (b.serviceOnline && !b.granted
                ? "\n点下面「一键申请 Shizuku 授权」弹出官方界面。"
                : "");
    }

    private Loader findLoader(String file) {
        for (Loader l : loaders) if (l.file.equals(file)) return l;
        return null;
    }

    // ---------- 4 环境检测 ----------
    private void pageEnv() {
        card("一键提权前置", "loader + 自带 libksud.so / libapd.so 的管理器 + Shizuku 或无线调试通道。", 13, C_TEXT);
        String[][] pkgs = {
                {"Shizuku", "moe.shizuku.privileged.api"},
                {"KernelSU", "me.weishu.kernelsu"},
                {"KernelSU Next", "io.github.kernelsu.next"},
                {"APatch", "me.bmax.apatch"},
                {"SukiSU Ultra", "com.sukisu.ultra"},
                {"Magisk", "com.topjohnwu.magisk"},
                {"Stellar", "roro.stellar"},
                {"MT 管理器", "bin.mt.plus"},
        };
        ShizukuBridge sb = engine == null ? null : engine.shizuku();
        if (sb != null) sb.probe();
        for (String[] p : pkgs) {
            boolean ok = installed(p[1]);
            if (p[0].equals("Shizuku")) {
                kv(p[0], sb != null ? sb.summary() : (ok ? "已安装" : "未安装"));
            } else kv(p[0], ok ? "已安装 ✓" : "未安装");
        }
        card("Shizuku 检测说明", "v5.0 已修 INTERACT_ACROSS_USERS_FULL 误判：遍历新旧两代包名与 "
                + "ShizukuProvider authority，逐个跳过需跨用户权限的 provider；"
                + "并主动调 Shizuku.requestPermission 弹出官方授权界面。\n当前：" + shizukuStatus(), 12, C_TEXT);
        int n = 0;
        for (Loader l : loaders) if (l.builtIn && !l.pkg.equals("—") && installed(l.pkg)) n++;
        card("内置工具安装状态", "已装 " + n + " / " + countBuiltIn() + " 个内置 loader。", 13, C_TEXT);
        Button again = button("重新检测", C_MAIN);
        again.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { select(4); }
        });
        page.addView(again);
        if (bridge != null) {
            card("面具 / 管理器检查", "已安装 " + bridge.managerCount() + " / " + RootBridge.MANAGERS.length
                    + " 个：" + (bridge.firstManager() == null ? "无，提权成功后无法自动跳转，去「面具管理」页装一个"
                    : "首个为 " + bridge.firstManager()[0] + "，提权成功后自动打开它"), 12, C_TEXT);
        }
        card("关键提醒", "管理器必须自带 libksud.so（或 APatch 的 libapd.so），否则只能拿到 uid 0，装不了任何模块。\n"
                + "RootMyS24 这类还要求「官方签名管理器」，重签包会显示未安装；驱动与管理器版本必须配对。", 12, C_TEXT);
        page.addView(openButton("下载 Shizuku", "https://github.com/RikkaApps/Shizuku/releases"));
        page.addView(openButton("下载 KernelSU 管理器", "https://github.com/tiann/KernelSU/releases"));
    }

    // ---------- 4 项目索引 ----------
    private void pageIndex() {
        final LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        final EditText et = new EditText(this);
        et.setHint("搜索工具 / 机型 / 漏洞 / 仓库 / 品牌（" + db.size() + " 条）");
        et.setTextSize(13);
        et.setBackgroundColor(C_CARD);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(et, wide());
        Button go = button("搜索", C_MAIN);
        page.addView(go);
        Button all = button("显示全部", C_SUB);
        page.addView(all);
        page.addView(box);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { renderDb(box, et.getText().toString().trim()); }
        });
        all.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { renderDb(box, ""); }
        });
        renderDb(box, "");
    }

    private void renderDb(LinearLayout box, String q) {
        box.removeAllViews();
        List<DbEntry> list = new ArrayList<DbEntry>();
        for (DbEntry e : db) {
            String all = (e.brand + " " + e.keys + " " + e.tool + " " + e.repo + " " + e.cve + " " + e.note).toLowerCase();
            if (q.isEmpty() || all.contains(q.toLowerCase())) list.add(e);
        }
        box.addView(label("共 " + list.size() + " 条" + (q.isEmpty() ? "" : " · " + q), 12, C_SUB));
        int n = 0;
        for (DbEntry e : list) {
            if (n++ >= 60) { box.addView(label("仅显示前 60 条", 12, C_WARN)); break; }
            box.addView(dbCard(e));
        }
    }

    // ---------- 5 风险规则 ----------
    private void pageRisk() {
        card("① 每次开机只有一次机会", "98260 定时器链失败或软重启后，必须硬重启再试；脏内核状态会中途 panic。", 13, C_TEXT);
        card("② 不要硬重启", "硬重启 root 就没了。想让 Zygisk / LSPosed 生效，点工具里的「软重启激活模块」——只重启 zygote / system_server。", 13, C_TEXT);
        card("③ 别写 /system、/vendor、boot", "锁 BL 下 AVB / dm-verity 哈希对不上就是硬砖。\n"
                + "管理器里绝不点「Install / Update」（会写 boot 变永久 root），只进 Modules 页。", 13, C_BAD);
        card("④ 别在临时 root 状态做 OTA", "内核一换，profile / 偏移 / payload 全部失效。", 13, C_TEXT);
        card("⑤ 明确不支持", "联发科机型、华为 / 鸿蒙、Motorola Edge 60 Pro、升到 2026-11 补丁的内核。\n"
                + "5.10/5.15 内核若关了 CONFIG_POSIX_CPU_TIMERS_TASK_WORK，定时器链不支持。", 13, C_TEXT);
        card("⑥ 成功不是 100%", "内核竞态可能冻屏或偶发 panic，重启即恢复。LkyRT 明写约 50% 成功率。", 13, C_TEXT);
        card("⑦ 只对自己拥有或获授权的设备用", "部分项目许可写明「仅供授权安全研究 / 自用设备测试」。", 13, C_WARN);
    }

    // ---------- 6 关于 ----------
    private void pageAbout() {
        card("这个 APK 做了什么", "① 汇总 GitHub 上的开源临时 root 提权项目（离线索引 " + db.size() + " 条）\n"
                + "② 把拿到的 " + countBuiltIn() + " 个官方原包全部内置进 assets/loaders/\n"
                + "③ 自动读 uname -r、机型、ABI、补丁号，按内核串与品牌关键词自动适配最合适的 loader\n"
                + "④ 一键调起系统安装器安装内置原包，或一键启动已装 loader\n"
                + "⑤ 环境检测、风险规则、上游仓库直达", 13, C_TEXT);
        card("为什么是「内置全部官方原包」而不是一个通用 exploit", "不存在能覆盖所有手机的单一利用程序：\n"
                + "· 每个内核构建需要精确符号偏移与 per-build payload，84+ 构建互不通用；\n"
                + "· 还要配套对应 KMI 的 kernelsu.ko 与自带 libksud.so 的管理器；\n"
                + "· 上游许可证混杂 Apache-2.0 / GPL / MIT /「仅供授权研究」，部分二进制来自第三方应用，不能自行合并改写；\n"
                + "· 联发科、华为、11 月补丁后内核明确不支持。\n\n"
                + "所以 v4.0 把各项目的真实载荷（profile / ELF / ko）全部合并进本 APK，由本 APK 直接执行。\n"
                + "本 APK 不编写、不内嵌任何自行实现的内核利用代码，也没有改包或重签名。", 13, C_WARN);
        card("固定签名", "证书 SHA-256 92b1bc98…4422a6（signing/temproot.jks），以后覆盖升级签名不变。", 12, C_SUB);
        card("数据与版本", "索引整理自 awesome-temporary-root 品牌页、各项目 README 与 2026-12-15 公开资料。\n"
                + "状态只是证据等级，不是保证；跑之前请用完整内核串回上游表复核。\n"
                + "v7.0.0 · com.lyu323.temproot · 除安装未知应用外无其他权限、不联网、不采集数据。", 12, C_SUB);
    }

    // ---------- 自动适配核心 ----------
    private List<Loader> adapt() {
        String u = uname.toLowerCase();
        String m = (model + " " + Build.DEVICE).toLowerCase();
        String b = (Build.BRAND + " " + Build.MANUFACTURER).toLowerCase();
        String q = manualQuery.toLowerCase();
        List<Loader> out = new ArrayList<Loader>();
        for (Loader l : loaders) {
            if (!l.builtIn) continue;
            int s = 0;
            StringBuilder why = new StringBuilder();
            String[] bks = (l.brands + " " + l.keys).toLowerCase().split("[ /,，、+()（）]+");
            for (String t : bks) {
                if (t.length() < 2 || t.equals("通用") || t.equals("管理器") || t.equals("索引") || t.equals("uname")) continue;
                if (b.contains(t)) { s += 6; why.append("品牌 ").append(t).append(" +6；"); }
                if (u.contains(t)) { s += 10; why.append("内核串 ").append(t).append(" +10；"); }
                if (m.contains(t)) { s += 5; why.append("机型 ").append(t).append(" +5；"); }
                if (q.contains(t)) { s += 4; why.append("输入 ").append(t).append(" +4；"); }
            }
            int[] ks = kernel();
            String branch = ks[0] + "." + ks[1];
            if (l.keys.toLowerCase().contains(branch)) s += 3;
            if (!l.cve.equals("—") && !l.cve.isEmpty() && cveFixed(l.cve)) {
                l.fixed = true; s -= 40;
                why.append("内核已修复 ").append(l.cve).append(" −40；");
            } else l.fixed = false;
            // 官方已实测优先、社区候选降级、纯配套件靠后
            if (l.status.contains("已实测")) s += 8;
            if (l.status.contains("候选")) s -= 6;
            if (l.status.contains("配套")) s -= 30;
            // 强机型专用包：必须精确命中该机型/内核标识，否则不推荐
            String[] strong = {"pd2118", "k90", "s9280", "s9210", "s9260", "s928b",
                    "x300", "pd2509", "v2509a", "swan", "b3110", "ppg-an00",
                    "ab16143355", "abogki586174352"};
            boolean special = false, specialHit = false;
            String probe = (l.keys + " " + l.cn).toLowerCase();
            for (String t : strong) {
                if (probe.contains(t)) {
                    special = true;
                    if (m.contains(t) || q.contains(t) || u.contains(t)) specialHit = true;
                }
            }
            if (special && !specialHit) {
                s -= 30;
                why.append("专用机型未命中 −30；");
            }
            // 同包名多版本：旧版/社区衍生让位给官方版
            if (l.status.contains("候选") && samePkgBetter(l)) s -= 10;
            l.score = s;
            l.reason = why.length() == 0 ? "仅按默认顺序（无关键词命中，请人工核对内核串）" : why.toString();
            out.add(l);
        }
        Collections.sort(out, new Comparator<Loader>() {
            public int compare(Loader a, Loader c) { return c.score - a.score; }
        });
        return out;
    }

    private boolean samePkgBetter(Loader me) {
        for (Loader x : loaders) {
            if (x == me || !x.builtIn || !x.pkg.equals(me.pkg)) continue;
            if (x.status.contains("已实测") && me.status.contains("候选")) return true;
        }
        return false;
    }

    private int[] kernel() {
        try {
            Matcher m = Pattern.compile("(\\d+)\\.(\\d+)\\.(\\d+)").matcher(uname);
            if (m.find()) return new int[]{Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3))};
        } catch (Throwable ignored) {}
        return new int[]{0, 0, 0};
    }

    private String fixLine(String cve, String branch) {
        if (cve.contains("43499")) {
            if (branch.equals("6.1")) return "6.1.175";
            if (branch.equals("6.6")) return "6.6.140";
            if (branch.equals("6.12")) return "6.12.86";
            if (branch.equals("6.18")) return "6.18.27";
            if (branch.equals("7.0")) return "7.0.4";
        } else if (cve.contains("43284")) {
            if (branch.equals("6.1")) return "6.1.171";
            if (branch.equals("6.6")) return "6.6.138";
            if (branch.equals("6.12")) return "6.12.87";
        }
        return "—";
    }

    private boolean cveFixed(String cve) {
        int[] k = kernel();
        if (k[0] == 0) return false;
        String branch = k[0] + "." + k[1];
        int p = k[2];
        if (cve.contains("43499")) {
            if (branch.equals("6.1")) return p >= 175;
            if (branch.equals("6.6")) return p >= 140;
            if (branch.equals("6.12")) return p >= 86;
            if (branch.equals("6.18")) return p >= 27;
            if (branch.equals("7.0")) return p >= 4;
            return k[0] >= 7;
        }
        if (cve.contains("43284")) {
            if (branch.equals("6.1")) return p >= 171;
            if (branch.equals("6.6")) return p >= 138;
            if (branch.equals("6.12")) return p >= 87;
        }
        return false;
    }

    // ---------- 数据 ----------
    private void loadDb() {
        db.clear();
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(getAssets().open("db.txt"), "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#") || line.trim().length() == 0) continue;
                String[] a = line.split("\\|", -1);
                if (a.length < 7) continue;
                DbEntry e = new DbEntry();
                e.brand = a[0]; e.keys = a[1]; e.tool = a[2]; e.repo = a[3];
                e.cve = a[4]; e.status = a[5]; e.note = a[6];
                db.add(e);
            }
        } catch (Throwable ignored) {
        } finally { if (r != null) try { r.close(); } catch (Exception ignored) {} }
    }

    private void loadLoaders() {
        loaders.clear();
        java.util.Map<String, String[]> meta = new java.util.HashMap<String, String[]>();
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(getAssets().open("loaders.txt"), "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#") || line.trim().length() == 0) continue;
                String[] a = line.split("\\|", -1);
                if (a.length < 9) continue;
                meta.put(a[0], a);
            }
        } catch (Throwable ignored) {
        } finally { if (r != null) try { r.close(); } catch (Exception ignored) {} }
        String[] files;
        try { files = getAssets().list("loaders"); }
        catch (Throwable t) { files = new String[0]; }
        for (String f : files) {
            if (!f.endsWith(".apk")) continue;
            Loader l = new Loader();
            l.file = f; l.builtIn = true;
            String[] a = meta.get(f);
            if (a != null) {
                l.cn = a[1]; l.brands = a[2]; l.keys = a[3]; l.cve = a[4];
                l.pkg = a[5]; l.pre = a[6]; l.status = a[7]; l.note = a[8];
            } else {
                l.cn = f; l.brands = ""; l.keys = ""; l.cve = "—";
                l.pkg = "—"; l.pre = "—"; l.status = "内置"; l.note = "官方原包";
            }
            try { l.size = getAssets().openFd("loaders/" + f).getLength(); }
            catch (Throwable t) { l.size = 0; }
            loaders.add(l);
        }
        Collections.sort(loaders, new Comparator<Loader>() {
            public int compare(Loader a, Loader b) { return a.cn.compareTo(b.cn); }
        });
    }

    private void readDevice() {
        try {
            Process p = Runtime.getRuntime().exec("uname -r");
            BufferedReader b = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String s = b.readLine(); uname = s == null ? "" : s.trim(); b.close();
        } catch (Throwable ignored) { uname = ""; }
        try {
            BufferedReader b = new BufferedReader(new FileReader("/proc/version"));
            String s = b.readLine(); procVersion = s == null ? "" : s.trim(); b.close();
        } catch (Throwable ignored) {}
        if (uname.isEmpty()) uname = System.getProperty("os.version", "");
        brand = (Build.BRAND + " " + Build.MANUFACTURER).toLowerCase();
        model = (Build.MODEL + " " + Build.DEVICE).toLowerCase();
    }

    private int countBuiltIn() {
        int n = 0; for (Loader l : loaders) if (l.builtIn) n++; return n;
    }

    // ---------- 安装 / 启动 ----------
    private Button installButton(final String text, final Loader l) {
        Button b = button(text, C_MAIN);
        b.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { installOrLaunch(l); }
        });
        return b;
    }

    private void installOrLaunch(final Loader l) {
        if (engine != null) { engine.run(uname, Build.MODEL); select(1); return; }
    }

    private void legacyInstall(final Loader l) {
        if (!l.pkg.equals("—") && installed(l.pkg)) {
            toast("已安装，正在自动触发提权");
            if (engine != null) { engine.run(uname, Build.MODEL); select(1); }
            else launchByPkg(l.pkg);
            try { select(3); } catch (Throwable ignored) {}
            return;
        }
        if (!assetValid(l)) {
            toast("内置原包校验失败，无法安装：" + l.file);
            return;
        }
        pendingPkg = l.pkg;
        pendingLoader = l;
        try {
            installViaSession(l);
        } catch (Throwable t) {
            toast("会话安装不可用（" + t.getClass().getSimpleName() + "），改走系统安装界面");
            installViaIntent(l);
        }
    }

    /** 安装前自检：资产可读、长度正确、ZIP 魔数为 PK */
    private boolean assetValid(Loader l) {
        InputStream in = null;
        try {
            android.content.res.AssetFileDescriptor afd = getAssets().openFd("loaders/" + l.file);
            long len = afd.getLength();
            afd.close();
            if (len <= 1024) return false;
            in = getAssets().open("loaders/" + l.file);
            byte[] h = new byte[2];
            if (in.read(h) != 2 || h[0] != 'P' || h[1] != 'K') return false;
            l.size = len;
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (in != null) try { in.close(); } catch (Exception ignored) {}
        }
    }

    /** 主通道：PackageInstaller 会话，把资产字节全量写入，绕开 content:// 区间描述符 */
    private void installViaSession(final Loader l) throws Exception {
        PackageInstaller pi = getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params =
                new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        if (!l.pkg.equals("—")) params.setAppPackageName(l.pkg);
        final int sid = pi.createSession(params);
        PackageInstaller.Session session = pi.openSession(sid);
        OutputStream out = null;
        InputStream in = null;
        try {
            out = session.openWrite("base.apk", 0, -1);
            in = getAssets().open("loaders/" + l.file);
            byte[] buf = new byte[256 * 1024];
            long written = 0;
            int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); written += n; }
            session.fsync(out);
            if (written != l.size) throw new java.io.IOException("写入字节数不符 " + written + "/" + l.size);
        } finally {
            if (in != null) try { in.close(); } catch (Exception ignored) {}
            if (out != null) try { out.close(); } catch (Exception ignored) {}
        }
        Intent cb = new Intent(ACTION_INSTALL_DONE).putExtra("target_pkg", l.pkg);
        PendingIntent pi2 = PendingIntent.getBroadcast(this, sid, cb,
                PendingIntent.FLAG_UPDATE_CURRENT | FLAG_IMMUTABLE);
        try {
            session.commit(pi2.getIntentSender());
            toast("正在安装 " + l.cn + "，请在系统弹窗确认");
        } finally {
            try { session.close(); } catch (Exception ignored) {}
        }
    }

    /** 备用通道：Provider 已导出独立文件（startOffset=0），兼容国产 ROM 安装器 */
    private void installViaIntent(final Loader l) {
        try {
            Uri u = Uri.parse("content://" + AUTHORITY + "/loaders/" + Uri.encode(l.file));
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(u, "application/vnd.android.package-archive");
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
            toast("请在系统安装界面点「安装」，装完回来会自动打开");
        } catch (Throwable t) {
            toast("调起安装失败：" + t.getClass().getSimpleName());
        }
    }

    private void launchByPkg(String pkg) {
        if (pkg == null || pkg.equals("—")) return;
        try {
            Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
            if (i != null) { i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(i); }
            else toast("已安装但没有启动入口");
        } catch (Throwable t) { toast("启动失败：" + t.getClass().getSimpleName()); }
    }

    // ---------- 卡片 ----------
    private View loaderCard(final Loader l, boolean showScore) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackgroundColor(C_CARD);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(8); c.setLayoutParams(lp);

        TextView t = new TextView(this);
        t.setText(l.cn); t.setTextColor(C_MAIN); t.setTextSize(15); t.setTypeface(null, Typeface.BOLD);
        c.addView(t);
        c.addView(label("文件：" + l.file + "  ·  " + (l.size > 0 ? (l.size / 1024) + " KB" : "内置"), 11, C_SUB));
        if (!l.brands.isEmpty()) c.addView(label("适配：" + l.brands + " / " + l.keys, 12, C_SUB));
        if (!l.cve.equals("—")) c.addView(label("漏洞链：" + l.cve, 12, C_TEXT));
        int col = l.fixed ? C_BAD : (l.status.contains("已实测") ? C_OK : (l.status.contains("候选") ? C_WARN : C_SUB));
        c.addView(label("状态：" + l.status + (showScore ? "   ·   命中度 " + l.score : "")
                + (l.fixed ? "   ·   内核已修复该 CVE" : ""), 12, col));
        if (showScore && l.reason.length() > 0) c.addView(label("依据：" + l.reason, 11, C_SUB));
        if (!l.pre.equals("—")) c.addView(label("前置：" + l.pre, 12, C_TEXT));
        c.addView(label(l.note, 12, C_SUB));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button go = smallButton("执行", C_MAIN);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (engine == null) return;
                engine.run(uname, Build.MODEL);
                select(1);
            }
        });
        row.addView(go);
        Button cp = smallButton("复制文件名", C_SUB);
        cp.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { copy(l.file); }
        });
        row.addView(cp);
        c.addView(row);
        return c;
    }

    private View dbCard(final DbEntry e) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackgroundColor(C_CARD);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(8); c.setLayoutParams(lp);
        TextView t = new TextView(this);
        t.setText(e.tool + "  ·  " + e.brand); t.setTextColor(C_MAIN); t.setTextSize(14); t.setTypeface(null, Typeface.BOLD);
        c.addView(t);
        c.addView(label("匹配：" + e.keys, 12, C_SUB));
        c.addView(label("漏洞链：" + e.cve, 12, C_TEXT));
        int col = e.status.contains("已实测") ? C_OK : (e.status.contains("不支持") ? C_BAD : (e.status.contains("实验") ? C_WARN : C_SUB));
        c.addView(label("状态：" + e.status, 12, col));
        c.addView(label(e.note, 12, C_SUB));
        if (!e.repo.equals("—") && e.repo.indexOf('/') > 0) {
            c.addView(label("仓库：" + e.repo, 12, C_TEXT));
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            Button cp = smallButton("复制仓库", C_SUB);
            cp.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { copy(e.repo); } });
            row.addView(cp);
            Button op = smallButton("打开 GitHub", C_MAIN);
            op.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { open("https://github.com/" + e.repo); }
            });
            row.addView(op);
            c.addView(row);
        }
        return c;
    }

    // ---------- UI 小工具 ----------
    private static android.graphics.drawable.GradientDrawable round(int color, int r) {
        android.graphics.drawable.GradientDrawable g = new android.graphics.drawable.GradientDrawable();
        g.setColor(color); g.setCornerRadius(r); return g;
    }
    private void card(String title, String body) { card(title, body, 13, C_TEXT); }
    private void card(String title, String body, int size, int color) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        android.graphics.drawable.GradientDrawable g = round(C_CARD, dp(14));
        g.setStroke(dp(1), C_LINE);
        c.setBackgroundDrawable(g);
        c.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(10); c.setLayoutParams(lp);
        if (title != null && title.length() > 0) {
            TextView t = new TextView(this);
            t.setText(title); t.setTextColor(C_DARK); t.setTextSize(14);
            t.setTypeface(null, Typeface.BOLD);
            c.addView(t);
        }
        if (body != null && body.length() > 0) {
            TextView v = label(body, size, color);
            v.setPadding(0, dp(5), 0, 0);
            v.setLineSpacing(dp(3), 1f);
            c.addView(v);
        }
        page.addView(c);
    }

    /** 四步状态条：每步一个圆点 + 短标题 */
    private void steps(String[] st) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        for (int i = 0; i < 4; i++) {
            LinearLayout c = new LinearLayout(this);
            c.setOrientation(LinearLayout.VERTICAL);
            c.setGravity(android.view.Gravity.CENTER_HORIZONTAL);
            android.graphics.drawable.GradientDrawable g = round(C_CARD, dp(12));
            g.setStroke(dp(1), C_LINE);
            c.setBackgroundDrawable(g);
            c.setPadding(dp(6), dp(10), dp(6), dp(10));
            boolean ok = st[i].contains("✔");
            android.graphics.drawable.GradientDrawable dot = round(ok ? C_OK : C_WARN, dp(20));
            dot.setShape(android.graphics.drawable.GradientDrawable.OVAL);
            View v = new View(this); v.setBackgroundDrawable(dot);
            c.addView(v, new LinearLayout.LayoutParams(dp(9), dp(9)));
            TextView t = new TextView(this);
            t.setText(new String[]{"端口","配对","连接","验证"}[i]);
            t.setGravity(android.view.Gravity.CENTER);
            t.setTextSize(11); t.setTextColor(ok ? C_OK : C_SUB);
            c.addView(t);
            row.addView(c, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            if (i < 3) { View sp = new View(this); row.addView(sp, new LinearLayout.LayoutParams(dp(6), 1)); }
        }
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(10);
        page.addView(row, lp);
        card("状态详情", join(st, "\n"), 12, C_TEXT);
    }

    private void kv(String k, String v) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setBackgroundColor(C_CARD);
        r.setPadding(dp(12), dp(8), dp(12), dp(8));
        TextView a = new TextView(this);
        a.setText(k); a.setTextColor(C_SUB); a.setTextSize(12);
        a.setLayoutParams(new LinearLayout.LayoutParams(dp(96), LinearLayout.LayoutParams.WRAP_CONTENT));
        r.addView(a);
        TextView b = new TextView(this);
        b.setText(v); b.setTextColor(C_TEXT); b.setTextSize(12);
        r.addView(b);
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(1);
        page.addView(r, lp);
    }

    private TextView label(String s, int size, int color) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(size); t.setTextColor(color);
        t.setPadding(0, dp(2), 0, dp(2));
        return t;
    }

    private Button button(String s, int color) {
        Button b = new Button(this);
        b.setText(s); b.setAllCaps(false); b.setTextSize(14);
        b.setTypeface(null, Typeface.BOLD);
        boolean primary = color == C_MAIN;
        b.setTextColor(primary ? Color.WHITE : C_TEXT);
        android.graphics.drawable.GradientDrawable g = round(color, dp(12));
        if (!primary) g.setStroke(dp(1), C_LINE);
        b.setBackgroundDrawable(g);
        b.setPadding(dp(10), dp(8), dp(10), dp(8));
        b.setMinHeight(dp(46));
        LinearLayout.LayoutParams lp = wide(); lp.bottomMargin = dp(9); b.setLayoutParams(lp);
        return b;
    }

    private Button smallButton(String s, int color) {
        Button b = new Button(this);
        b.setText(s); b.setAllCaps(false); b.setTextSize(12); b.setTextColor(color);
        b.setBackgroundColor(Color.parseColor("#EEF2F7"));
        b.setPadding(dp(8), 0, dp(8), 0);
        return b;
    }

    private Button openButton(final String s, final String url) {
        Button b = button(s, C_MAIN);
        b.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { open(url); } });
        return b;
    }

    private LinearLayout.LayoutParams wide() {
        return new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private boolean installed(String pkg) {
        try { getPackageManager().getPackageInfo(pkg, 0); return true; }
        catch (Exception e) { return false; }
    }

    private void copy(String s) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("text", s));
            toast("已复制：" + s);
        } catch (Throwable t) { toast("复制失败"); }
    }

    private void open(String url) {
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
        catch (Throwable t) { toast("没有可用浏览器"); }
    }

    private void toast(String s) {
        try { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); } catch (Throwable ignored) {}
    }

    private LinearLayout tabs() {
        LinearLayout root = (LinearLayout) page.getParent().getParent();
        HorizontalScrollView hs = (HorizontalScrollView) root.getChildAt(1);
        return (LinearLayout) hs.getChildAt(0);
    }

    private static String join(String[] a, String sep) {
        if (a == null) return "";
        StringBuilder b = new StringBuilder();
        for (String s : a) { if (b.length() > 0) b.append(sep); b.append(s); }
        return b.toString();
    }
}
