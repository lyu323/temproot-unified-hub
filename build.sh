#!/bin/bash
# 临时Root 一键工具箱 v3.0.0 —— 可复现构建
# 前置：官方原包已由 temproot-loaders-mirror 的 Actions 同步到 /data/workspace/loaders-full/loaders
set -e
R=/data/workspace/toolchain/root
BT=$R/usr/lib/android-sdk/build-tools/debian
AJ=$R/usr/lib/android-sdk/platforms/android-23/android.jar
SIGNER=$R/usr/share/java/apksigner.jar
export JAVA_HOME=$R/usr/lib/jvm/java-11-openjdk-amd64
export PATH=$JAVA_HOME/bin:$R/usr/bin:$BT:$PATH
export LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu/android:$R/usr/lib/x86_64-linux-gnu:$R/usr/lib/p7zip:$R/usr/lib:/usr/lib/jvm/java-11-openjdk-amd64/lib/jli
cd /data/workspace/temproot
rm -rf build/classes build/dex build/out && mkdir -p build/classes build/dex build/out
echo "=== 1. javac"
javac -encoding UTF-8 -source 8 -target 8 -cp "$AJ" -d build/classes $(find app/src/main/java -name '*.java')
echo "=== 2. dx"
$BT/dx --dex --output=build/dex/classes.dex build/classes
echo "=== 3. aapt2 link"
aapt2 link -I "$AJ" --manifest app/src/main/AndroidManifest.xml \
  --min-sdk-version 23 --target-sdk-version 34 -o build/out/base.apk
echo "=== 4. 组装（官方原包必须 ZIP_STORED 才能 AssetProvider.openFd）"
python3 pack_v3.py
echo "=== 5. zipalign"
$BT/zipalign -f 4 build/out/unsigned.apk build/out/aligned.apk
$BT/zipalign -c 4 build/out/aligned.apk
echo "=== 6. 签名（固定密钥；中转本地高速盘规避 FUSE 并发读）"
KEY=signing/temproot.jks
[ -f "$KEY" ] || { echo "缺少固定密钥"; exit 1; }
keytool -list -v -keystore "$KEY" -storepass temproot2026 2>/dev/null | grep 'SHA256:' | head -1
cp build/out/aligned.apk /tmp/tr3_in.apk
java -jar "$SIGNER" sign --ks "$KEY" --ks-pass pass:temproot2026 \
  --key-pass pass:temproot2026 --min-sdk-version 23 \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out /tmp/tr3_out.apk /tmp/tr3_in.apk < /dev/null
cp /tmp/tr3_out.apk 临时Root一键工具箱-v3.0.apk
rm -f /tmp/tr3_in.apk /tmp/tr3_out.apk
echo "=== 7. verify"
java -jar "$SIGNER" verify --verbose --print-certs 临时Root一键工具箱-v3.0.apk | head -12
sha256sum 临时Root一键工具箱-v3.0.apk
