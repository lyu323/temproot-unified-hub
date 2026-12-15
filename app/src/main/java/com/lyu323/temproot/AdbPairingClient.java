package com.lyu323.temproot;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import javax.net.ssl.SSLSocket;

/** Android 无线调试配对协议：TLS exporter + SPAKE2 + PeerInfo 交换（等价 Shizuku/Stellar）。 */
public class AdbPairingClient {

    public static final String LABEL = "adb-label\u0000";
    private static final int MAX_PEER_INFO = 8192;
    private final String host;
    private final int port;
    private final String code;
    private final AdbKey key;
    private final int timeoutMs;

    public AdbPairingClient(String host, int port, String code, AdbKey key, int timeoutMs) {
        this.host = host; this.port = port; this.code = code; this.key = key;
        this.timeoutMs = timeoutMs;
    }

    private static class Header {
        int version, type, payload;
    }

    public boolean start() throws Exception {
        Socket s = new Socket();
        s.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
        s.setTcpNoDelay(true);
        SSLSocket ssl = (SSLSocket) key.sslContext().getSocketFactory()
                .createSocket(s, host, port, true);
        ssl.setSoTimeout(timeoutMs);
        ssl.startHandshake();
        DataInputStream in = new DataInputStream(ssl.getInputStream());
        DataOutputStream out = new DataOutputStream(ssl.getOutputStream());

        byte[] km = AdbKey.exportKeyingMaterial(ssl, LABEL, null, 64);
        if (km == null || km.length != 64) throw new Exception("TLS exporter 不可用（需 Android 11+ Conscrypt）");
        byte[] codeB = code.getBytes("UTF-8");
        byte[] password = Arrays.copyOf(codeB, codeB.length + km.length);
        System.arraycopy(km, 0, password, codeB.length, km.length);

        Spake2 sp = new Spake2(true, password);
        byte[] mine = sp.msg();
        writeHeader(out, 0, mine.length); out.write(mine);
        Header h = readHeader(in);
        if (h == null || h.type != 0) throw new Exception("SPAKE2 消息类型不符");
        byte[] theirs = new byte[h.payload]; in.readFully(theirs);
        if (!sp.initCipher(theirs)) throw new Exception("SPAKE2 密钥协商失败");

        // PeerInfo: type(1) + data(8191)
        ByteBuffer info = ByteBuffer.allocate(MAX_PEER_INFO).order(ByteOrder.BIG_ENDIAN);
        info.put((byte) 0);
        byte[] data = new byte[MAX_PEER_INFO - 1];
        System.arraycopy(key.adbPublicKey, 0, data, 0, Math.min(data.length, key.adbPublicKey.length));
        info.put(data);
        byte[] enc = sp.encrypt(info.array());
        if (enc == null) throw new Exception("PeerInfo 加密失败");
        writeHeader(out, 1, enc.length); out.write(enc);

        h = readHeader(in);
        if (h == null || h.type != 1) throw new Exception("PeerInfo 类型不符");
        byte[] encTheirs = new byte[h.payload]; in.readFully(encTheirs);
        byte[] dec = sp.decrypt(encTheirs);
        if (dec == null || dec.length != MAX_PEER_INFO)
            throw new Exception("配对码错误或密钥不匹配（decrypt 失败）");
        try { ssl.close(); } catch (Throwable ignored) {}
        return true;
    }

    private static void writeHeader(DataOutputStream o, int type, int payload) throws Exception {
        ByteBuffer b = ByteBuffer.allocate(6).order(ByteOrder.BIG_ENDIAN);
        b.put((byte) 1).put((byte) type).putInt(payload);
        o.write(b.array()); o.flush();
    }
    private static Header readHeader(DataInputStream in) throws Exception {
        byte[] b = new byte[6]; in.readFully(b);
        ByteBuffer w = ByteBuffer.wrap(b).order(ByteOrder.BIG_ENDIAN);
        Header h = new Header();
        h.version = w.get() & 0xff; h.type = w.get() & 0xff; h.payload = w.getInt();
        if (h.version != 1 || h.payload <= 0 || h.payload > MAX_PEER_INFO * 2) return null;
        return h;
    }
}
