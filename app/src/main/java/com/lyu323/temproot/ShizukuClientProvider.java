package com.lyu323.temproot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcelable;

/**
 * 本 App 内的 Shizuku binder 接收端（等价官方 rikka.shizuku.ShizukuProvider）。
 *
 * Shizuku server（以 adb/root 权限运行）启动或本 App 进程启动时，会遍历已安装应用，
 * 找到声明了 moe.shizuku.manager.permission.API_V23 权限、且存在
 * &lt;包名&gt;.shizuku authority 的应用，调用 call("sendBinder") 把 binder 主动送进来。
 *
 * 之前 v4/v5 失败的根因：去 acquire **Shizuku 自己**的 provider，
 * 那个 provider 要求 signature 级 INTERACT_ACROSS_USERS_FULL，第三方必被拒。
 * 正确姿势是「自己声明 provider，让 server 送过来」，权限 flag 加在自己 provider 上
 * 只用于限制普通 App 访问，不影响 shell 身份的 server 注入。
 */
public class ShizukuClientProvider extends ContentProvider {

    public static final String METHOD_SEND_BINDER = "sendBinder";
    public static final String METHOD_GET_BINDER = "getBinder";
    public static final String ACTION_BINDER_RECEIVED = "moe.shizuku.api.action.BINDER_RECEIVED";
    private static final String EXTRA_BINDER = "moe.shizuku.privileged.api.intent.extra.BINDER";

    private static volatile IBinder sBinder;
    private static volatile long sReceivedAt;

    public static IBinder getBinder() { return sBinder; }
    public static long receivedAt() { return sReceivedAt; }

    @Override
    public boolean onCreate() { return true; }

    @Override
    public void attachInfo(Context c, ProviderInfo info) {
        super.attachInfo(c, info);
        // 不允许被外部通过 authorities 以外的方式误用
    }

    private static android.os.Bundle toBundle(IBinder b) {
        Bundle r = new Bundle();
        r.putParcelable(EXTRA_BINDER, new BinderContainer(b));
        return r;
    }

    /** 等价于 moe.shizuku.api.BinderContainer（AIDL parcelable，只有一个 binder 字段） */
    public static class BinderContainer implements Parcelable {
        public IBinder binder;
        BinderContainer(IBinder b) { binder = b; }
        BinderContainer(android.os.Parcel p) { binder = p.readStrongBinder(); }
        @Override public void writeToParcel(android.os.Parcel p, int flags) { p.writeStrongBinder(binder); }
        @Override public int describeContents() { return 0; }
        public static final Creator<BinderContainer> CREATOR = new Creator<BinderContainer>() {
            public BinderContainer createFromParcel(android.os.Parcel p) { return new BinderContainer(p); }
            public BinderContainer[] newArray(int size) { return new BinderContainer[size]; }
        };
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        if (METHOD_SEND_BINDER.equals(method)) {
            IBinder b = extract(extras);
            if (b != null && b.pingBinder()) {
                sBinder = b;
                sReceivedAt = System.currentTimeMillis();
                try {
                    Intent i = new Intent(ACTION_BINDER_RECEIVED).setPackage(getContext().getPackageName());
                    getContext().sendBroadcast(i);
                } catch (Throwable ignored) {}
                return toBundle(b);
            }
            return null;
        }
        if (METHOD_GET_BINDER.equals(method)) {
            return sBinder == null ? null : toBundle(sBinder);
        }
        return null;
    }

    /** 兼容 server 的 BinderContainer 与直接放 IBinder 两种形式 */
    private static IBinder extract(Bundle extras) {
        if (extras == null) return null;
        try { extras.setClassLoader(ShizukuClientProvider.class.getClassLoader()); }
        catch (Throwable ignored) {}
        for (String k : new String[]{EXTRA_BINDER, "binder", "BINDER"}) {
            try {
                // Bundle.getBinder 走 VAL_BINDER 分支，比反序列化 Parcelable 更稳
                IBinder ib = extras.getBinder(k);
                if (ib != null) return ib;
            } catch (Throwable ignored) {}
            try {
                Object o = extras.get(k);
                if (o instanceof IBinder) return (IBinder) o;
                if (o != null) {
                    java.lang.reflect.Field f = o.getClass().getField("binder");
                    Object v = f.get(o);
                    if (v instanceof IBinder) return (IBinder) v;
                }
            } catch (Throwable ignored) {}
        }
        try {
            for (String k : extras.keySet()) {
                Object o = extras.get(k);
                if (o instanceof IBinder) return (IBinder) o;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    @Override public String getType(Uri u) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
