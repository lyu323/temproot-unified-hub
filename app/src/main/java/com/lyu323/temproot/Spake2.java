package com.lyu323.temproot;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 纯 Java 复刻 BoringSSL crypto/curve25519/spake25519.cc（Apache-2.0）的 SPAKE2，
 * 用于 Android 无线调试的 ADB pairing 协议。
 *
 * 这样无需 libadb.so、无需 native 编译、无需第三方库即可完成配对。
 * 协议细节与 adb_pairing.cpp / AdbPairingClient.kt 完全一致。
 */
public class Spake2 {

    private static final BigInteger Q = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L = BigInteger.ONE.shiftLeft(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(Q)).mod(Q);

    // "adb pair client\0" / "adb pair server\0"（C sizeof 含结尾 NUL）
    public static final byte[] CLIENT_NAME = "adb pair client\u0000".getBytes();
    public static final byte[] SERVER_NAME = "adb pair server\u0000".getBytes();
    private static final byte[] HKDF_INFO = "adb pairing_auth aes-128-gcm key".getBytes();

    // 由 spake25519.cc 的 seed 生成的固定点（encoded 32 字节，小端）
    private static final byte[] N_ENC = hex("10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778");
    private static final byte[] M_ENC = hex("5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e");

    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++)
            b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return b;
    }

    /** 仿射点 */
    private static class Pt {
        BigInteger x, y;
        Pt(BigInteger x, BigInteger y) { this.x = x; this.y = y; }
    }

    private static BigInteger mod(BigInteger v) { return v.mod(Q); }

    private static BigInteger recoverX(BigInteger y, int sign) {
        BigInteger y2 = y.multiply(y).mod(Q);
        BigInteger xx = mod(y2.subtract(BigInteger.ONE)
                .multiply(mod(D.multiply(y2).add(BigInteger.ONE)).modInverse(Q)));
        BigInteger x = xx.modPow(Q.add(BigInteger.valueOf(3)).shiftRight(3), Q);
        if (!mod(x.multiply(x).subtract(xx)).equals(BigInteger.ZERO))
            x = mod(x.multiply(SQRT_M1));
        if (!x.equals(BigInteger.ZERO) && x.testBit(0) != (sign == 1)) x = Q.subtract(x);
        return x;
    }
    private static final BigInteger SQRT_M1 = BigInteger.valueOf(2)
            .modPow(Q.subtract(BigInteger.ONE).shiftRight(2), Q);

    private static Pt fromBytes(byte[] enc) {
        byte[] b = Arrays.copyOf(enc, 32);
        int sign = (b[31] & 0x80) != 0 ? 1 : 0;
        b[31] &= 0x7f;
        BigInteger y = le(b);
        if (y.compareTo(Q) >= 0) return null;
        return new Pt(recoverX(y, sign), y);
    }

    private static byte[] toBytes(Pt p) {
        byte[] y = le(p.y, 32);
        y[31] |= (byte) (p.x.testBit(0) ? 0x80 : 0);
        return y;
    }

    private static BigInteger le(byte[] b) {
        byte[] r = Arrays.copyOf(b, b.length);
        for (int i = 0; i < r.length / 2; i++) { byte t = r[i]; r[i] = r[r.length - 1 - i]; r[r.length - 1 - i] = t; }
        return new BigInteger(1, r);
    }
    private static byte[] le(BigInteger v, int n) {
        byte[] r = new byte[n];
        byte[] b = v.toByteArray();
        for (int i = 0; i < n && i < b.length; i++) r[i] = b[b.length - 1 - i];
        return r;
    }

    /** twisted Edwards (a=-1) 点加 */
    private static Pt add(Pt p, Pt q) {
        BigInteger xx = mod(p.x.multiply(q.x)), yy = mod(p.y.multiply(q.y));
        BigInteger xy = mod(p.x.multiply(q.y)), yx = mod(p.y.multiply(q.x));
        BigInteger dxy = mod(D.multiply(xy).multiply(yx));
        return new Pt(
                mod(mod(xy.add(yx)).multiply(mod(BigInteger.ONE.add(dxy)).modInverse(Q))),
                mod(mod(yy.add(xx)).multiply(mod(BigInteger.ONE.subtract(dxy)).modInverse(Q))));
    }
    private static Pt neg(Pt p) { return new Pt(Q.subtract(p.x).mod(Q), p.y); }
    private static Pt mul(BigInteger k, Pt p) {
        Pt r = new Pt(BigInteger.ZERO, BigInteger.ONE);
        BigInteger n = k.mod(L);
        while (n.signum() > 0) {
            if (n.testBit(0)) r = add(r, p);
            p = add(p, p);
            n = n.shiftRight(1);
        }
        return r;
    }

    private static final Pt B = basePoint();
    private static final Pt M = fromBytes(M_ENC);
    private static final Pt N = fromBytes(N_ENC);
    private static Pt basePoint() {
        BigInteger y = mod(BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(Q)));
        return new Pt(recoverX(y, 0), y);
    }

    /** x25519_sc_reduce：64 字节小端整数 mod L → 32 字节小端 */
    private static byte[] scReduce(byte[] in64) {
        return le(le(Arrays.copyOf(in64, 64)).mod(L), 32);
    }
    private static void leftShift3(byte[] n) {
        int carry = 0;
        for (int i = 0; i < 32; i++) {
            int v = n[i] & 0xff;
            int nc = v >>> 5;
            n[i] = (byte) ((v << 3) | carry);
            carry = nc;
        }
    }

    private final byte[] myName, theirName;
    private final Pt maskPoint, peerMaskPoint;
    private byte[] priv, pwdScalar, pwdHash, myMsg;
    private Cipher encCipher, decCipher;
    private long encSeq = 0, decSeq = 0;

    /** isClient=true 对应 spake2_role_alice */
    public Spake2(boolean isClient, byte[] password) {
        myName = isClient ? CLIENT_NAME : SERVER_NAME;
        theirName = isClient ? SERVER_NAME : CLIENT_NAME;
        maskPoint = isClient ? M : N;
        peerMaskPoint = isClient ? N : M;

        byte[] rnd = new byte[64];
        new SecureRandom().nextBytes(rnd);
        priv = scReduce(rnd);
        leftShift3(priv);

        pwdHash = sha512(password);
        byte[] w = scReduce(pwdHash);
        // password_scalar hack：把低 3 位清掉（加 L / 2L / 4L），等价于加小阶点
        BigInteger ws = le(w);
        if (ws.testBit(0)) ws = ws.add(L);
        if (ws.testBit(1)) ws = ws.add(L.shiftLeft(1));
        if (ws.testBit(2)) ws = ws.add(L.shiftLeft(2));
        pwdScalar = le(ws, 32);

        Pt p = mul(le(priv), B);
        Pt mask = mul(ws, maskPoint);
        myMsg = toBytes(add(p, mask));
    }

    public byte[] msg() { return myMsg; }

    /** 处理对端消息并派生 AES-128-GCM key（HKDF-SHA256） */
    public boolean initCipher(byte[] theirMsg) {
        Pt qStar = fromBytes(theirMsg);
        if (qStar == null || theirMsg.length != 32) return false;
        Pt pm = mul(le(pwdScalar), peerMaskPoint);
        Pt q = add(qStar, neg(pm));
        byte[] dh = toBytes(mul(le(priv), q));

        MessageDigest sha = sha512Digest();
        lp(sha, myName); lp(sha, theirName); lp(sha, myMsg); lp(sha, theirMsg);
        lp(sha, dh); lp(sha, pwdHash);
        byte[] keyMaterial = sha.digest();

        byte[] aesKey = hkdfSha256(keyMaterial, HKDF_INFO, 16);
        try {
            SecretKeySpec sk = new SecretKeySpec(aesKey, "AES");
            encCipher = Cipher.getInstance("AES/GCM/NoPadding");
            decCipher = Cipher.getInstance("AES/GCM/NoPadding");
            return true;
        } catch (Throwable t) { return false; }
    }

    private SecretKeySpec keySpec;
    private byte[] aesKeyRaw;
    // initCipher 里真正保存 key
    private byte[] hkdfSha256(byte[] ikm, byte[] info, int len) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[0], "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            byte[] t = mac.doFinal(concat(info, new byte[]{1}));
            aesKeyRaw = Arrays.copyOf(t, len);
            keySpec = new SecretKeySpec(aesKeyRaw, "AES");
            return aesKeyRaw;
        } catch (Throwable t) { return new byte[len]; }
    }
    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length); return r;
    }

    private static void lp(MessageDigest sha, byte[] d) {
        byte[] n = new byte[8];
        long v = d.length;
        for (int i = 0; i < 8; i++) { n[i] = (byte) (v & 0xff); v >>>= 8; }
        sha.update(n); sha.update(d);
    }
    private static MessageDigest sha512Digest() {
        try { return MessageDigest.getInstance("SHA-512"); } catch (Throwable t) { return null; }
    }
    private static byte[] sha512(byte[] d) {
        try { return MessageDigest.getInstance("SHA-512").digest(d); } catch (Throwable t) { return new byte[64]; }
    }

    private byte[] nonce(long seq) {
        byte[] n = new byte[12];
        for (int i = 0; i < 8; i++) n[i] = (byte) (seq >>> (8 * i));
        return n;
    }

    public byte[] encrypt(byte[] in) {
        try {
            encCipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce(encSeq++)));
            return encCipher.doFinal(in);
        } catch (Throwable t) { return null; }
    }
    public byte[] decrypt(byte[] in) {
        try {
            decCipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce(decSeq++)));
            return decCipher.doFinal(in);
        } catch (Throwable t) { return null; }
    }
}
