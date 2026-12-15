package com.lyu323.temproot;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * 临时 Root 统一调度台
 *
 * 定位：把 GitHub 上的临时 root 提权工具做成统一中文入口 —— 内核串自查、
 * 按内核精确匹配推荐 loader、环境前置检测、官方仓库直达、风险规则说明。
 *
 * 明确边界：本 APK 不包含、不内嵌、不重写任何内核漏洞利用代码或预编译 payload。
 */
public class MainActivity extends Activity {

    private static final String[] TABS = {
            "设备自查", "匹配结果", "工具库", "环境检测", "风险规则", "索引", "关于"
    };

    private LinearLayout page;
    private int current = 0;
    private final List<Entry> db = new ArrayList<Entry>();
    private String uname = "";
    private String procVersion = "";
    private String haystack = "";
    private String lastQuery = "";
    private List<Entry> lastMatches = new ArrayList<Entry>();

    private static final int C_BG = Color.parseColor("#F5F7FA");
    private static final int C_CARD = Color.WHITE;
    private static final int C_MAIN = Color.parseColor("#1565C0");
    private static final int C_TEXT = Color.parseColor("#212121");
    private static final int C_SUB = Color.parseColor("#616161");
    private static final int C_OK = Color.parseColor("#2E7D32");
    private static final int C_WARN = Color.parseColor("#EF6C00");
    private static final int C_BAD = Color.parseColor("#C62828");

    static class Entry {
        String brand, keys, tool, repo, cve, status, note;
        int score;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            buildUi();
        } catch (Throwable t) {
            setContentView(fallback(t));
        }
    }

    private View fallback(Throwable t) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackgroundColor(C_BG);
        l.setPadding(24, 40, 24, 24);
        TextView tv = new TextView(this);
        tv.setText("界面初始化失败：" + t.getClass().getSimpleName() + "\n" + String.valueOf(t.getMessage()));
        tv.setTextColor(C_BAD);
        tv.setTextSize(16);
        l.addView(tv);
        return l;
    }

    private void buildUi() {
        loadDb();
        readDevice();

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.VERTICAL);
        head.setBackgroundColor(C_MAIN);
        head.setPadding(dp(16), dp(14), dp(16), dp(10));
        TextView title = new TextView(this);
        title.setText("临时Root 统一调度台");
        title.setTextColor(Color.WHITE);
        title.setTextSize(20);
        title.setTypeface(null, android.graphics.Typeface.BOLD);
        head.addView(title);
        TextView sub = new TextView(this);
        sub.setText("内核串自查 · loader 匹配 · 官方仓库直达 · v2.0.0");
        sub.setTextColor(Color.parseColor("#BBDEFB"));
        sub.setTextSize(12);
        head.addView(sub);
        root.addView(head);

        final LinearLayout tabRow = new LinearLayout(this);
        tabRow.setOrientation(LinearLayout.HORIZONTAL);
        tabRow.setBackgroundColor(Color.parseColor("#FFFFFF"));
        for (int i = 0; i < TABS.length; i++) {
            final int idx = i;
            Button b = new Button(this);
            b.setText(TABS[i]);
            b.setTextSize(13);
            b.setAllCaps(false);
            b.setBackgroundColor(Color.TRANSPARENT);
            b.setTextColor(i == 0 ? C_MAIN : C_SUB);
            b.setPadding(dp(12), dp(6), dp(12), dp(6));
            b.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { select(idx, tabRow); }
            });
            tabRow.addView(b);
        }
        HorizontalScrollView hs = new HorizontalScrollView(this);
        hs.setBackgroundColor(C_CARD);
        hs.addView(tabRow);
        root.addView(hs);

        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(12), dp(10), dp(12), dp(24));
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.addView(page);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(sv, lp);
        setContentView(root);
        select(0, tabRow);
    }

    private void select(int idx, LinearLayout tabRow) {
        current = idx;
        for (int i = 0; i < tabRow.getChildCount(); i++) {
            Button b = (Button) tabRow.getChildAt(i);
            b.setTextColor(i == idx ? C_MAIN : C_SUB);
            b.setTypeface(null, i == idx ? android.graphics.Typeface.BOLD : android.graphics.Typeface.NORMAL);
        }
        page.removeAllViews();
        try {
            if (idx == 0) pageDevice();
            else if (idx == 1) pageMatch();
            else if (idx == 2) pageLibrary();
            else if (idx == 3) pageEnv();
            else if (idx == 4) pageRisk();
            else if (idx == 5) pageIndex();
            else pageAbout();
        } catch (Throwable t) {
            page.addView(label("页面加载失败：" + t.getClass().getSimpleName(), 14, C_BAD));
        }
    }

    // ---------- 页 0：设备自查 ----------
    private void pageDevice() {
        card("当前设备信息", null);
        kv("品牌 / 厂商", Build.BRAND + " / " + Build.MANUFACTURER);
        kv("机型", Build.MODEL + " (" + Build.DEVICE + ")");
        kv("Android", Build.VERSION.RELEASE + "  API " + Build.VERSION.SDK_INT);
        kv("安全补丁", Build.VERSION.SECURITY_PATCH);
        kv("ABI", join(Build.SUPPORTED_ABIS, ", "));
        kv("uname -r", uname.isEmpty() ? "读取失败" : uname);
        card("/proc/version", procVersion.isEmpty() ? "读取失败" : procVersion, 11, C_SUB);

        card("怎么对表", "临时 root 不认机型名，认 uname -r 的完整内核串。\n"
                + "同一款手机换固件就换一条利用链，必须连 -abogki…-4k 这类后缀一起对上。\n"
                + "对不上就别硬来，尤其不要为了凑内核去乱降级。", 13, C_TEXT);

        Button btn = button("按本机信息匹配适配工具", C_MAIN);
        btn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                lastQuery = "";
                lastMatches = match(haystack, "");
                toast("已匹配到 " + lastMatches.size() + " 条候选");
                select(1, tabs());
            }
        });
        page.addView(btn);

        final EditText et = new EditText(this);
        et.setHint("或手动粘贴完整内核串 / 机型 / 固件号");
        et.setTextSize(13);
        et.setInputType(InputType.TYPE_CLASS_TEXT);
        et.setBackgroundColor(C_CARD);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(et, wide());
        Button go = button("手动匹配", C_MAIN);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                lastQuery = et.getText().toString().trim();
                if (lastQuery.length() < 2) { toast("请填入内核串或机型"); return; }
                lastMatches = match(lastQuery, "");
                toast("已匹配到 " + lastMatches.size() + " 条候选");
                select(1, tabs());
            }
        });
        page.addView(go);

        card("内核门槛速查", "GhostLock CVE-2026-43499 修复于：6.1.175 / 6.6.140 / 6.12.86 / 6.18.27 / 7.0.4\n"
                + "DirtyFrag CVE-2026-43284 修复于：6.1.171 / 6.6.138 / 6.12.87\n"
                + "2026 年 11 月安卓安全公告已收录 43499（A-496407345），升到该补丁基本没戏。", 12, C_TEXT);
    }

    // ---------- 页 1：匹配结果 ----------
    private void pageMatch() {
        if (lastMatches.isEmpty()) {
            card("尚无匹配结果", "去「设备自查」点一下「按本机信息匹配适配工具」，或手动粘贴内核串。", 14, C_TEXT);
            return;
        }
        card("匹配结果 · " + lastMatches.size() + " 条",
                (lastQuery.isEmpty() ? "依据本机 " + Build.MODEL + " / " + uname : "查询：" + lastQuery)
                        + "\n按命中度排序，状态只是证据等级，不是保证。", 12, C_SUB);
        int shown = 0;
        for (Entry e : lastMatches) {
            if (shown++ >= 40) break;
            page.addView(entryCard(e));
        }
        if (lastMatches.size() > 40) {
            page.addView(label("仅显示前 40 条，用「工具库」搜索查看更多", 12, C_SUB));
        }
    }

    // ---------- 页 2：工具库 ----------
    private void pageLibrary() {
        final LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        final EditText et = new EditText(this);
        et.setHint("搜索工具 / 机型 / 漏洞 / 仓库 / 品牌");
        et.setTextSize(13);
        et.setBackgroundColor(C_CARD);
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        page.addView(et, wide());
        Button go = button("搜索", C_MAIN);
        page.addView(go);
        Button all = button("显示全部 " + db.size() + " 条", C_SUB);
        page.addView(all);
        page.addView(box);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { renderList(box, et.getText().toString().trim()); }
        });
        all.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { renderList(box, ""); }
        });
        renderList(box, "");
    }

    private void renderList(LinearLayout box, String q) {
        box.removeAllViews();
        List<Entry> list = match(q.isEmpty() ? " " : q, q);
        if (q.isEmpty()) list = new ArrayList<Entry>(db);
        box.addView(label("共 " + list.size() + " 条" + (q.isEmpty() ? "" : " · 关键词：" + q), 12, C_SUB));
        int n = 0;
        for (Entry e : list) {
            if (n++ >= 60) { box.addView(label("仅显示前 60 条，换个关键词可缩小范围", 12, C_WARN)); break; }
            box.addView(entryCard(e));
        }
    }

    // ---------- 页 3：环境检测 ----------
    private void pageEnv() {
        card("运行前置", "临时 root 通常需要：一个 loader + 自带 libksud.so / libapd.so 的管理器 + Shizuku 或无线调试通道。", 13, C_TEXT);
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
        for (String[] p : pkgs) {
            boolean ok = installed(p[1]);
            kv(p[0], ok ? "已安装 ✓" : "未安装");
        }
        Button again = button("重新检测", C_MAIN);
        again.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { select(3, tabs()); }
        });
        page.addView(again);
        card("关键提醒", "管理器必须自带 libksud.so（或 APatch 的 libapd.so），否则只能拿到 uid 0，装不了任何模块。\n"
                + "RootMyS24 这类还要求「官方签名管理器」，重签包会显示未安装；驱动与管理器版本必须配对。", 12, C_TEXT);
    }

    // ---------- 页 4：风险规则 ----------
    private void pageRisk() {
        card("① 每次开机只有一次机会", "98260 定时器链失败或软重启后，必须硬重启再试；脏内核状态会中途 panic。TimerRoot、RootMyS24、ExtractKit 都写明这一条。", 13, C_TEXT);
        card("② 不要硬重启", "硬重启 root 就没了。想让 Zygisk / LSPosed 模块生效，点工具里的「软重启激活模块」——只重启 zygote / system_server，内核 LKM 不掉。", 13, C_TEXT);
        card("③ 别写 /system、/vendor、boot", "锁 BL 下 AVB / dm-verity 哈希对不上就是「Your device is corrupt」硬砖，而你没有完整 fastboot 救砖资格。\n"
                + "管理器里绝不要点「Install / Update」（会写 boot 变永久 root，可致砖），只进 Modules 页。", 13, C_BAD);
        card("④ 别在临时 root 状态做 OTA", "内核一换，profile / 偏移 / payload 全部失效；OTA 期间提权状态也可能触发校验失败。", 13, C_TEXT);
        card("⑤ 明确不支持", "联发科机型（官方表 0 行，取不到物理地址）、华为 / 鸿蒙（无 GKI、无公开 KSU ko）、\n"
                + "Motorola Edge 60 Pro（写落在 __ro_after_init 直接 panic）、升到 2026-11 补丁的内核。\n"
                + "5.10/5.15 内核若关了 CONFIG_POSIX_CPU_TIMERS_TASK_WORK，定时器链不支持。", 13, C_TEXT);
        card("⑥ 成功不是 100%", "内核竞态可能冻屏或偶发 panic，重启即恢复（这也是恢复路径）。LkyRT 明写约 50% 成功率，失败绝大多数是 panic 自动重启、不变砖。", 13, C_TEXT);
        card("⑦ 只对自己拥有或获授权的设备用", "部分项目许可写明「仅供授权安全研究 / 自用设备测试」，商用与超范围使用不在许可内。", 13, C_WARN);
    }

    // ---------- 页 5：索引 ----------
    private void pageIndex() {
        card("权威索引", "fynks/awesome-temporary-root\n按品牌分页，标 Tested / Experimental / Not supported，附内核串与真机证据。", 13, C_TEXT);
        page.addView(openButton("打开 awesome-temporary-root", "https://github.com/fynks/awesome-temporary-root"));
        page.addView(openButton("Droid Rooter 机型查询", "https://www.droidrooter.com/zh-hans/android-temporary-root"));
        card("按漏洞链", "GhostLock CVE-2026-43499（futex PI UAF）\n"
                + "DirtyFrag CVE-2026-43284（页缓存越界写）\n"
                + "POSIX CPU 定时器 CVE-2026-98260 / 64560\n"
                + "Wacom HID UAF CVE-2026-99491（12 月新链）\n"
                + "LSPromise CVE-2026-49881 + DirtyFrag（Android 17）", 13, C_TEXT);
        page.addView(openButton("LSPrivilege（原 GhostLock App）", "https://github.com/LSPosed/LSPrivilege"));
        page.addView(openButton("DFRoot（DirtyFrag 系）", "https://github.com/diabl0w/DFRoot"));
        page.addView(openButton("TimerRoot", "https://github.com/MVN123123123123123/TimerRoot"));
        page.addView(openButton("awesome-temporary-root 全部品牌页", "https://github.com/fynks/awesome-temporary-root#readme"));
    }

    // ---------- 页 6：关于 ----------
    private void pageAbout() {
        card("这个 APK 是什么", "把本轮讨论到的 GitHub 临时 root 提权工具整理成一个统一中文调度台：\n"
                + "· 读取 uname -r 与 /proc/version 自查内核\n"
                + "· 内置 " + db.size() + " 条离线索引（工具 / 品牌 / 机型 / 漏洞链 / 官方仓库 / 状态）\n"
                + "· 按内核串命中度推荐对应 loader\n"
                + "· 检测 Shizuku 与各管理器是否就位\n"
                + "· 官方仓库直达与复制、风险规则速查", 13, C_TEXT);
        card("必须说清的边界", "本 APK 不包含、不内嵌、不重写任何内核漏洞利用代码、预编译 payload 或内核模块。\n\n"
                + "为什么不能把那些工具合成一个「适配所有手机」的 exploit 包：\n"
                + "① 每个内核构建需要精确的符号偏移与 per-build payload，84+ 内核构建互不通用；\n"
                + "② 还要配套对应 KMI 的 kernelsu.ko，以及自带 libksud.so 的管理器；\n"
                + "③ 上游许可证混杂 Apache-2.0 / GPL-2.0 / GPL-3.0 / MIT /「仅供授权研究」，部分二进制来自第三方应用，不能合并分发；\n"
                + "④ 联发科、华为、11 月补丁后内核明确不支持，物理上不存在覆盖所有手机的单包。\n\n"
                + "所以做法是把「选工具、对内核、查前置、避坑」这一层统一，真正的提权仍由各官方 loader 完成。", 13, C_WARN);
        card("数据", "离线索引整理自 awesome-temporary-root 品牌页、各项目 README 与 2026-12-15 公开资料。\n"
                + "状态只是证据等级，不是保证；跑之前请用完整内核串回上游表复核。", 12, C_SUB);
        card("版本", "临时Root 统一调度台 v2.0.0 · com.lyu323.temproot\n零第三方库 · 无网络权限 · 不采集数据 · 不申请 root", 12, C_SUB);
    }

    // ---------- 数据 ----------
    private void loadDb() {
        db.clear();
        BufferedReader r = null;
        try {
            InputStream in = getAssets().open("db.txt");
            r = new BufferedReader(new InputStreamReader(in, "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#") || line.trim().length() == 0) continue;
                String[] a = line.split("\\|", -1);
                if (a.length < 7) continue;
                Entry e = new Entry();
                e.brand = a[0]; e.keys = a[1]; e.tool = a[2]; e.repo = a[3];
                e.cve = a[4]; e.status = a[5]; e.note = a[6];
                db.add(e);
            }
        } catch (Throwable ignored) {
        } finally {
            if (r != null) try { r.close(); } catch (Exception ignored) {}
        }
    }

    private void readDevice() {
        try {
            Process p = Runtime.getRuntime().exec("uname -r");
            BufferedReader b = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String l = b.readLine();
            uname = (l == null ? "" : l.trim());
            b.close();
        } catch (Throwable ignored) { uname = ""; }
        try {
            BufferedReader b = new BufferedReader(new FileReader("/proc/version"));
            String l = b.readLine();
            procVersion = (l == null ? "" : l.trim());
            b.close();
        } catch (Throwable ignored) {}
        if (uname.isEmpty()) uname = System.getProperty("os.version", "");
        haystack = (Build.BRAND + " " + Build.MANUFACTURER + " " + Build.MODEL + " "
                + Build.DEVICE + " " + uname + " " + procVersion + " "
                + Build.VERSION.RELEASE + " " + Build.VERSION.SECURITY_PATCH).toLowerCase();
    }

    private List<Entry> match(String query, String filter) {
        String q = (query == null ? "" : query).toLowerCase();
        List<Entry> out = new ArrayList<Entry>();
        for (Entry e : db) {
            int s = 0;
            String[] toks = (e.keys + " " + e.brand + " " + e.tool).toLowerCase().split("[ /,，、+()（）]+");
            for (String t : toks) {
                if (t.length() < 2) continue;
                if (q.contains(t)) s += 3;
            }
            String[] qt = q.split("[ /,，、+()（）]+");
            for (String t : qt) {
                if (t.length() < 2) continue;
                String all = (e.keys + " " + e.brand + " " + e.tool + " " + e.repo + " " + e.cve + " " + e.note).toLowerCase();
                if (all.contains(t)) s += 2;
            }
            if (q.trim().length() > 2) {
                String all = (e.keys + " " + e.brand + " " + e.tool + " " + e.repo + " " + e.cve + " " + e.note).toLowerCase();
                if (all.contains(q.trim())) s += 5;
            }
            if (s > 0) { e.score = s; out.add(e); }
        }
        Collections.sort(out, new Comparator<Entry>() {
            public int compare(Entry a, Entry b) { return b.score - a.score; }
        });
        return out;
    }

    // ---------- UI 小工具 ----------
    private View entryCard(final Entry e) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackgroundColor(C_CARD);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = wide();
        lp.bottomMargin = dp(8);
        c.setLayoutParams(lp);

        TextView t = new TextView(this);
        t.setText(e.tool + "  ·  " + e.brand);
        t.setTextColor(C_MAIN);
        t.setTextSize(15);
        t.setTypeface(null, android.graphics.Typeface.BOLD);
        c.addView(t);

        c.addView(label("匹配：" + e.keys, 12, C_SUB));
        c.addView(label("漏洞链：" + e.cve, 12, C_TEXT));
        int col = e.status.contains("已实测") ? C_OK : (e.status.contains("不支持") ? C_BAD : (e.status.contains("实验") ? C_WARN : C_SUB));
        c.addView(label("状态：" + e.status + (e.score > 0 ? "   ·   命中度 " + e.score : ""), 12, col));
        c.addView(label(e.note, 12, C_SUB));
        if (e.repo != null && e.repo.length() > 0 && !e.repo.equals("—")) {
            c.addView(label("仓库：" + e.repo, 12, C_TEXT));
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            Button cp = smallButton("复制仓库", C_SUB);
            cp.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { copy(e.repo); }
            });
            row.addView(cp);
            if (e.repo.indexOf('/') > 0 && !e.repo.contains(" ")) {
                Button op = smallButton("打开 GitHub", C_MAIN);
                op.setOnClickListener(new View.OnClickListener() {
                    public void onClick(View v) { open("https://github.com/" + e.repo); }
                });
                row.addView(op);
            }
            c.addView(row);
        }
        return c;
    }

    private void card(String title, String body) { card(title, body, 13, C_TEXT); }

    private void card(String title, String body, int size, int color) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackgroundColor(C_CARD);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = wide();
        lp.bottomMargin = dp(8);
        c.setLayoutParams(lp);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(C_MAIN);
        t.setTextSize(15);
        t.setTypeface(null, android.graphics.Typeface.BOLD);
        c.addView(t);
        if (body != null && body.length() > 0) c.addView(label(body, size, color));
        page.addView(c);
    }

    private void kv(String k, String v) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setBackgroundColor(C_CARD);
        r.setPadding(dp(12), dp(8), dp(12), dp(8));
        TextView a = new TextView(this);
        a.setText(k);
        a.setTextColor(C_SUB);
        a.setTextSize(12);
        a.setLayoutParams(new LinearLayout.LayoutParams(dp(96), LinearLayout.LayoutParams.WRAP_CONTENT));
        r.addView(a);
        TextView b = new TextView(this);
        b.setText(v);
        b.setTextColor(C_TEXT);
        b.setTextSize(12);
        r.addView(b);
        LinearLayout.LayoutParams lp = wide();
        lp.bottomMargin = dp(1);
        page.addView(r, lp);
    }

    private TextView label(String s, int size, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setPadding(0, dp(2), 0, dp(2));
        return t;
    }

    private Button button(String s, int color) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTextSize(14);
        b.setBackgroundColor(color);
        LinearLayout.LayoutParams lp = wide();
        lp.bottomMargin = dp(8);
        b.setLayoutParams(lp);
        return b;
    }

    private Button smallButton(String s, int color) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(12);
        b.setTextColor(color);
        b.setBackgroundColor(Color.parseColor("#EEF2F7"));
        b.setPadding(dp(8), 0, dp(8), 0);
        return b;
    }

    private Button openButton(final String s, final String url) {
        Button b = button(s, C_MAIN);
        b.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { open(url); }
        });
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
        catch (PackageManager.NameNotFoundException e) { return false; }
    }

    private void copy(String s) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("repo", s));
            toast("已复制：" + s);
        } catch (Throwable t) { toast("复制失败"); }
    }

    private void open(String url) {
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
        catch (Throwable t) { toast("没有可用浏览器"); }
    }

    private void toast(String s) {
        try { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); } catch (Throwable ignored) {}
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
