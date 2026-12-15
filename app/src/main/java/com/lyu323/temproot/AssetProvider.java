package com.lyu323.temproot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * 把 assets/loaders/ 下的官方原包导出成独立文件后暴露给系统安装器。
 *
 * 关键修复：不能直接返回 getAssets().openFd()，那会给出带 startOffset 的区间描述符
 * （指向本 APK 内部的某个偏移）。vivo / OriginOS 安装器复制 content:// 时会丢掉
 * startOffset，读到错误字节从而报「软件包似乎无效」。
 * 这里先落成一个完整独立文件，再返回 startOffset=0、length=文件全长 的描述符。
 */
public class AssetProvider extends ContentProvider {

    @Override
    public boolean onCreate() { return true; }

    private File exportDir() {
        File d = getContext().getExternalFilesDir("loaders");
        if (d == null) d = new File(getContext().getFilesDir(), "loaders");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    /** 校验并按需导出，返回完整独立文件 */
    private File export(String name) throws Exception {
        File dir = exportDir();
        File f = new File(dir, name);
        long len;
        try {
            AssetFileDescriptor afd = getContext().getAssets().openFd("loaders/" + name);
            len = afd.getLength();
            afd.close();
        } catch (Exception e) {
            throw new FileNotFoundException("资源不存在: " + name);
        }
        if (f.exists() && f.length() == len) return f;
        File tmp = new File(dir, name + ".tmp");
        InputStream in = null;
        OutputStream out = null;
        try {
            in = getContext().getAssets().open("loaders/" + name);
            out = new FileOutputStream(tmp);
            byte[] buf = new byte[256 * 1024];
            long written = 0;
            int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); written += n; }
            out.flush();
            if (written != len) throw new java.io.IOException("字节数不符 " + written + "/" + len);
        } finally {
            if (in != null) try { in.close(); } catch (Exception ignored) {}
            if (out != null) try { out.close(); } catch (Exception ignored) {}
        }
        if (f.exists()) f.delete();
        if (!tmp.renameTo(f)) throw new java.io.IOException("重命名失败");
        return f;
    }

    @Override
    public AssetFileDescriptor openAssetFile(Uri uri, String mode) throws FileNotFoundException {
        String path = uri.getPath();
        if (path == null || !path.startsWith("/loaders/") || path.contains("..")) {
            throw new FileNotFoundException("非法路径");
        }
        String name = path.substring("/loaders/".length());
        if (!name.endsWith(".apk")) throw new FileNotFoundException("非 APK");
        try {
            File f = export(name);
            ParcelFileDescriptor pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
            return new AssetFileDescriptor(pfd, 0, f.length());
        } catch (Exception e) {
            throw new FileNotFoundException(e.getMessage());
        }
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        return openAssetFile(uri, mode).getParcelFileDescriptor();
    }

    @Override
    public String getType(Uri uri) { return "application/vnd.android.package-archive"; }

    @Override
    public String[] getStreamTypes(Uri uri, String mimeTypeFilter) {
        return new String[]{"application/vnd.android.package-archive"};
    }

    @Override
    public Cursor query(Uri uri, String[] p, String s, String[] a, String o) { return null; }
    @Override
    public Uri insert(Uri uri, ContentValues v) { return null; }
    @Override
    public int delete(Uri uri, String s, String[] a) { return 0; }
    @Override
    public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
}
