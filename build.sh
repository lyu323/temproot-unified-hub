#!/bin/bash
# 临时Root 统一调度台 v2.0.0 —— 可复现构建
set -e
R=/data/workspace/toolchain/root
BT=$R/usr/lib/android-sdk/build-tools/debian
AJ=$R/usr/lib/android-sdk/platforms/android-23/android.jar
SIGNER=$R/usr/share/java/apksigner.jar
export JAVA_HOME=$R/usr/lib/jvm/java-11-openjdk-amd64
export PATH=$JAVA_HOME/bin:$R/usr/bin:$BT:$PATH
export LD_LIBRARY_PATH=$R/usr/lib/x86_64-linux-gnu/android:$R/usr/lib/x86_64-linux-gnu:$R/usr/lib/p7zip:$R/usr/lib:/usr/lib/jvm/java-11-openjdk-amd64/lib/jli
cd /data/workspace/temproot
rm -rf build && mkdir -p build/classes build/dex build/stage/assets build/out
echo "=== 1. javac"
javac -encoding UTF-8 -source 8 -target 8 -cp "$AJ" -d build/classes $(find app/src/main/java -name '*.java')
echo "=== 2. dx"
$BT/dx --dex --output=build/dex/classes.dex build/classes
echo "=== 3. aapt2 link + 组装"
aapt2 link -I "$AJ" --manifest app/src/main/AndroidManifest.xml \
  --min-sdk-version 23 --target-sdk-version 34 -o build/out/base.apk
cp build/out/base.apk build/out/unsigned.apk
cp build/dex/classes.dex build/stage/classes.dex
cp app/src/main/assets/db.txt build/stage/assets/db.txt
(cd build/stage && zip -q -r ../out/unsigned.apk .)
echo "=== 4. zipalign"
$BT/zipalign -f 4 build/out/unsigned.apk build/out/aligned.apk
echo "=== 5. 签名（固定密钥；中转 tmpfs 规避 FUSE 并发读问题）"
KEY=signing/temproot.jks
if [ ! -f "$KEY" ]; then
  keytool -genkeypair -keystore "$KEY" -storepass temproot2026 -keypass temproot2026 \
    -alias temproot -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Temporary Root Helper, OU=Local, O=Local, L=CN, C=CN" 2>/dev/null
fi
keytool -list -v -keystore "$KEY" -storepass temproot2026 2>/dev/null | grep 'SHA256:' | head -1
cp build/out/aligned.apk /dev/shm/tr_in.apk
java -jar "$SIGNER" sign --ks "$KEY" --ks-pass pass:temproot2026 \
  --key-pass pass:temproot2026 --min-sdk-version 23 \
  --v1-signing-enabled true --v2-signing-enabled true \
  --out /dev/shm/tr_out.apk /dev/shm/tr_in.apk < /dev/null
cp /dev/shm/tr_out.apk 临时Root统一调度台-v2.0.apk
echo "=== 6. verify"
java -jar "$SIGNER" verify --verbose --print-certs 临时Root统一调度台-v2.0.apk | head -12
sha256sum 临时Root统一调度台-v2.0.apk
unzip -l 临时Root统一调度台-v2.0.apk
