package com.lyu323.temproot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.FileNotFoundException;

/** 把 assets/loaders/ 下的官方原包以 content:// 暴露给系统安装器（不落地、不重签名）。 */
public class AssetProvider extends ContentProvider {

    @Override
    public boolean onCreate() { return true; }

    @Override
    public AssetFileDescriptor openAssetFile(Uri uri, String mode) throws FileNotFoundException {
        String path = uri.getPath();
        if (path == null || !path.startsWith("/loaders/") || path.contains("..")) {
            throw new FileNotFoundException("非法路径");
        }
        try {
            return getContext().getAssets().openFd(path.substring(1));
        } catch (Exception e) {
            throw new FileNotFoundException(e.getMessage());
        }
    }

    @Override
    public String getType(Uri uri) { return "application/vnd.android.package-archive"; }

    @Override
    public Cursor query(Uri uri, String[] p, String s, String[] a, String o) { return null; }
    @Override
    public Uri insert(Uri uri, ContentValues v) { return null; }
    @Override
    public int delete(Uri uri, String s, String[] a) { return 0; }
    @Override
    public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
    @Override
    public String[] getStreamTypes(Uri uri, String mimeTypeFilter) {
        return new String[]{"application/vnd.android.package-archive"};
    }
    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        AssetFileDescriptor afd = openAssetFile(uri, mode);
        return afd.getParcelFileDescriptor();
    }
}
