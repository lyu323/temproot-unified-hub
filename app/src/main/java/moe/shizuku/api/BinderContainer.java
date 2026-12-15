package moe.shizuku.api;

import android.os.IBinder;
import android.os.Parcel;
import android.os.Parcelable;

/**
 * 与 Shizuku-API provider 模块同包名同类名，用于让 framework 在 unparcel
 * server 送来的 Bundle 时能找到这个 Parcelable 并还原 binder。
 * 等价于引入官方 provider 依赖，但保持零第三方库。
 */
public class BinderContainer implements Parcelable {
    public IBinder binder;

    public BinderContainer(IBinder binder) { this.binder = binder; }
    private BinderContainer(Parcel in) { binder = in.readStrongBinder(); }

    @Override public void writeToParcel(Parcel dest, int flags) { dest.writeStrongBinder(binder); }
    @Override public int describeContents() { return 0; }

    public static final Creator<BinderContainer> CREATOR = new Creator<BinderContainer>() {
        public BinderContainer createFromParcel(Parcel in) { return new BinderContainer(in); }
        public BinderContainer[] newArray(int size) { return new BinderContainer[size]; }
    };
}
