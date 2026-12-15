package com.lyu323.temproot;

import android.content.Context;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/** ADB 身份密钥：RSA-2048 + 自签 X.509 + TLSv1.3 客户端证书（等价 Shizuku/Stellar AdbKey）。 */
public class AdbKey {

    private final Context ctx;
    public RSAPrivateKey priv;
    public RSAPublicKey pub;
    public X509Certificate cert;
    public byte[] adbPublicKey;

    private static final byte[] PADDING = padding();

    public AdbKey(Context c, String name) {
        ctx = c;
        try {
            KeyPair kp = loadOrCreate();
            priv = (RSAPrivateKey) kp.getPrivate();
            pub = (RSAPublicKey) kp.getPublic();
            cert = makeCert();
            adbPublicKey = adbEncoded(name);
        } catch (Throwable t) {
            throw new RuntimeException("ADB 密钥初始化失败: " + t);
        }
    }

    private static byte[] padding() {
        byte[] p = new byte[256];
        p[0] = 0; p[1] = 1;
        Arrays.fill(p, 2, 216, (byte) 0xff);
        p[216] = 0;
        byte[] der = {(byte) 0x30, (byte) 0x21, (byte) 0x30, (byte) 0x09, 0x06, 0x05,
                0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14};
        System.arraycopy(der, 0, p, 217, der.length);
        return p;
    }

    private KeyPair loadOrCreate() throws Exception {
        File f = new File(ctx.getFilesDir(), "adbkey.pk8");
        if (f.exists() && f.length() > 100) {
            byte[] b = read(f);
            RSAPrivateKey pk = (RSAPrivateKey) java.security.KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(b));
            BigInteger n = pk.getModulus();
            RSAPublicKey pb = (RSAPublicKey) java.security.KeyFactory.getInstance("RSA")
                    .generatePublic(new java.security.spec.RSAPublicKeySpec(n, RSAKeyGenParameterSpec.F4));
            return new KeyPair(pb, pk);
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        KeyPair kp = g.generateKeyPair();
        FileOutputStream out = new FileOutputStream(f);
        out.write(kp.getPrivate().getEncoded()); out.close();
        return kp;
    }

    private static byte[] read(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[8192]; int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close(); return o.toByteArray();
    }

    // ---- 手写 X.509 v3 DER（避免 BouncyCastle 依赖） ----
    private static byte[] der(int tag, byte[] v) {
        byte[] len;
        if (v.length < 128) len = new byte[]{(byte) v.length};
        else if (v.length < 256) len = new byte[]{(byte) 0x81, (byte) v.length};
        else len = new byte[]{(byte) 0x82, (byte) (v.length >> 8), (byte) v.length};
        byte[] r = new byte[1 + len.length + v.length];
        r[0] = (byte) tag;
        System.arraycopy(len, 0, r, 1, len.length);
        System.arraycopy(v, 0, r, 1 + len.length, v.length);
        return r;
    }
    private static byte[] cat(byte[]... a) {
        int n = 0; for (byte[] x : a) n += x.length;
        byte[] r = new byte[n]; int p = 0;
        for (byte[] x : a) { System.arraycopy(x, 0, r, p, x.length); p += x.length; }
        return r;
    }
    private static byte[] integer(BigInteger v) { return der(0x02, v.toByteArray()); }
    private static byte[] oid(String s) {
        String[] a = s.split("\\."); int[] v = new int[a.length];
        for (int i = 0; i < a.length; i++) v[i] = Integer.parseInt(a[i]);
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        o.write(v[0] * 40 + v[1]);
        for (int i = 2; i < v.length; i++) {
            int x = v[i];
            if (x < 128) o.write(x);
            else {
                byte[] t = new byte[5]; int k = 4;
                t[k] = (byte) (x & 0x7f); x >>>= 7;
                while (x > 0) { t[--k] = (byte) ((x & 0x7f) | 0x80); x >>>= 7; }
                for (int j = k; j < 5; j++) o.write(t[j]);
            }
        }
        return der(0x06, o.toByteArray());
    }
    private static byte[] algId() { return der(0x30, cat(oid("1.2.840.113549.1.1.11"), der(0x05, new byte[0]))); }
    private static byte[] nameCn() {
        byte[] cn = der(0x0c, "00".getBytes());
        return der(0x30, der(0x31, der(0x30, cat(oid("2.5.4.3"), cn))));
    }

    private X509Certificate makeCert() throws Exception {
        byte[] version = der(0xa0, integer(BigInteger.valueOf(2)));
        byte[] serial = integer(BigInteger.ONE);
        byte[] sig = algId();
        byte[] issuer = nameCn();
        byte[] validity = der(0x30, cat(der(0x17, "700101000000Z".getBytes()),
                der(0x17, "480101000000Z".getBytes())));
        // pub.getEncoded() 本身就是完整 SubjectPublicKeyInfo DER
        byte[] spki = pub.getEncoded();
        byte[] tbs = der(0x30, cat(version, serial, sig, issuer, validity, issuer, spki));

        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(priv); s.update(tbs);
        byte[] sigVal = s.sign();
        byte[] certDer = der(0x30, cat(tbs, algId(), der(0x03, cat(new byte[]{0}, sigVal))));
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
    }

    /** Android adb 公钥格式：524 字节结构 base64 + " name\0" */
    private byte[] adbEncoded(String name) {
        BigInteger n = pub.getModulus();
        BigInteger r32 = BigInteger.ZERO.setBit(32);
        BigInteger n0inv = n.remainder(r32).modInverse(r32).negate();
        BigInteger r = BigInteger.ONE.shiftLeft(2048);
        BigInteger rr = r.modPow(BigInteger.valueOf(2), n);
        ByteBuffer b = ByteBuffer.allocate(524).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(64);
        b.putInt(n0inv.intValue());
        putWords(b, n); putWords(b, rr);
        b.putInt(pub.getPublicExponent().intValue());
        byte[] b64 = Base64.encode(b.array(), Base64.NO_WRAP);
        byte[] tail = (" " + name + "\u0000").getBytes();
        return cat(b64, tail);
    }
    private static void putWords(ByteBuffer b, BigInteger v) {
        BigInteger r32 = BigInteger.ZERO.setBit(32);
        for (int i = 0; i < 64; i++) {
            BigInteger[] d = v.divideAndRemainder(r32);
            v = d[0]; b.putInt(d[1].intValue());
        }
    }

    /** RSA/ECB/NoPadding 的 ADB AUTH 签名 */
    public byte[] sign(byte[] data) {
        try {
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("RSA/ECB/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, priv);
            c.update(PADDING);
            return c.doFinal(data);
        } catch (Throwable t) { return null; }
    }

    public SSLContext sslContext() {
        try {
            final char[] PWD = "airoot".toCharArray();
            KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, PWD);
            ks.setKeyEntry("key", priv, PWD, new java.security.cert.Certificate[]{cert});
            javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory
                    .getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, PWD);
            final X509TrustManager acceptAll = new X509TrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            };
            SSLContext sc = SSLContext.getInstance("TLSv1.3");
            sc.init(kmf.getKeyManagers(), new TrustManager[]{acceptAll}, new SecureRandom());
            return sc;
        } catch (Throwable t) { return null; }
    }

    /** 反射调用 Android Conscrypt 的 TLS exporter（ADB pairing 的 password 材料） */
    public static byte[] exportKeyingMaterial(javax.net.ssl.SSLSocket sock, String label, byte[] context, int len) {
        try {
            Class<?> c = Class.forName("com.android.org.conscrypt.Conscrypt");
            for (java.lang.reflect.Method m : c.getMethods()) {
                if (m.getName().equals("exportKeyingMaterial")) {
                    Class<?>[] ps = m.getParameterTypes();
                    Object[] a = new Object[ps.length];
                    for (int i = 0; i < ps.length; i++) {
                        if (javax.net.ssl.SSLSocket.class.isAssignableFrom(ps[i])) a[i] = sock;
                        else if (ps[i] == String.class) a[i] = label;
                        else if (ps[i] == byte[].class) a[i] = context;
                        else if (ps[i] == int.class || ps[i] == Integer.class) a[i] = len;
                    }
                    Object r = m.invoke(null, a);
                    if (r instanceof byte[]) return (byte[]) r;
                }
            }
        } catch (Throwable ignored) {}
        // 备用：直接调 socket 上的实例方法
        try {
            java.lang.reflect.Method m = sock.getClass().getMethod("exportKeyingMaterial", String.class, byte[].class, int.class);
            return (byte[]) m.invoke(sock, label, context, len);
        } catch (Throwable ignored) {}
        return null;
    }
}
