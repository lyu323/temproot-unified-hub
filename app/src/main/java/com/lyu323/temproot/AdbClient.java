package com.lyu323.temproot;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import javax.net.ssl.SSLSocket;

/** ADB 协议客户端：CNXN → A_STLS → TLS → A_OPEN shell: 拿 shell 权限，不需要 Shizuku App。 */
public class AdbClient implements Closeable {

    public static final int A_SYNC = 0x434e5953, A_CNXN = 0x4e584e43, A_AUTH = 0x48545541,
            A_OPEN = 0x4e45504f, A_OKAY = 0x59414b4f, A_CLSE = 0x45534c43,
            A_WRTE = 0x45545257, A_STLS = 0x534c5453;
    public static final int A_VERSION = 0x01000001, A_MAXDATA = 256 * 1024,
            A_STLS_VERSION = 1;
    public static final int ADB_AUTH_TOKEN = 1, ADB_AUTH_SIGNATURE = 2, ADB_AUTH_RSAPUBLICKEY = 3;

    public interface Out { void onBytes(byte[] b); }

    private Socket socket;
    private DataInputStream in;
    private DataOutputStream out;
    private SSLSocket tls;
    private boolean useTls;
    private final String host;
    private final int port;
    private final AdbKey key;
    private final boolean tlsOnly;

    public AdbClient(String host, int port, AdbKey key, boolean tlsOnly) {
        this.host = host; this.port = port; this.key = key; this.tlsOnly = tlsOnly;
    }

    public void connect() throws Exception {
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), 8000);
        socket.setTcpNoDelay(true);
        in = new DataInputStream(socket.getInputStream());
        out = new DataOutputStream(socket.getOutputStream());
        write(A_CNXN, A_VERSION, A_MAXDATA, "host::".getBytes());
        Msg m = read();
        if (m.command == A_STLS) {
            write(A_STLS, A_STLS_VERSION, 0, null);
            if (key == null || key.sslContext() == null) throw new Exception("无 TLS 证书上下文");
            tls = (SSLSocket) key.sslContext().getSocketFactory()
                    .createSocket(socket, host, port, true);
            tls.startHandshake();
            in = new DataInputStream(tls.getInputStream());
            out = new DataOutputStream(tls.getOutputStream());
            useTls = true;
            m = read();
        } else if (m.command == A_AUTH) {
            if (tlsOnly) throw new Exception("该端口要求 TLS，需先完成无线调试配对");
            if (m.arg0 != ADB_AUTH_TOKEN) throw new Exception("非 A_AUTH TOKEN");
            write(A_AUTH, ADB_AUTH_SIGNATURE, 0, key.sign(m.data));
            m = read();
            if (m.command != A_CNXN) {
                write(A_AUTH, ADB_AUTH_RSAPUBLICKEY, 0, key.adbPublicKey);
                m = read();
            }
        }
        if (m.command != A_CNXN) throw new Exception("未收到 CNXN（cmd=" + Integer.toHexString(m.command) + "）");
    }

    /** A_OPEN shell:<cmd>，收集输出到 StringBuilder */
    public String shell(String cmd, int timeoutMs) {
        StringBuilder sb = new StringBuilder();
        try { shellCommand(cmd, new Out() { public void onBytes(byte[] b) { sb.append(new String(b)); } }); }
        catch (Throwable t) { sb.append("[shell 结束] ").append(t.getMessage()); }
        return sb.toString();
    }

    public void shellCommand(String cmd, Out listener) throws Exception {
        int localId = 1;
        write(A_OPEN, localId, 0, ("shell:" + cmd).getBytes());
        Msg m = read();
        if (m.command == A_OKAY) {
            while (true) {
                m = read();
                int remoteId = m.arg0;
                if (m.command == A_WRTE) {
                    if (m.dataLength > 0 && m.data != null && listener != null) listener.onBytes(m.data);
                    write(A_OKAY, localId, remoteId, null);
                } else if (m.command == A_CLSE) {
                    write(A_CLSE, localId, remoteId, null);
                    break;
                } else throw new Exception("非 WRTE/CLSE");
            }
        } else if (m.command == A_CLSE) {
            write(A_CLSE, localId, m.arg0, null);
        } else throw new Exception("非 OKAY/CLSE");
    }

    private void write(int cmd, int a0, int a1, byte[] data) throws Exception {
        out.write(toByteArray(cmd, a0, a1, data));
        out.flush();
    }

    private static byte[] toByteArray(int cmd, int a0, int a1, byte[] data) {
        ByteBuffer b = ByteBuffer.allocate(24 + (data == null ? 0 : data.length)).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(cmd).putInt(a0).putInt(a1);
        b.putInt(data == null ? 0 : data.length);
        int sum = 0;
        if (data != null) for (byte x : data) sum += x & 0xff;
        b.putInt(sum).putInt(cmd ^ 0xffffffff);
        if (data != null) b.put(data);
        return b.array();
    }

    private static class Msg {
        int command, arg0, arg1, dataLength, checksum, magic;
        byte[] data;
    }

    private Msg read() throws Exception {
        byte[] h = new byte[24]; in.readFully(h);
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
        Msg m = new Msg();
        m.command = b.getInt(); m.arg0 = b.getInt(); m.arg1 = b.getInt();
        m.dataLength = b.getInt(); m.checksum = b.getInt(); m.magic = b.getInt();
        if (m.magic != (m.command ^ 0xffffffff)) throw new Exception("ADB magic 校验失败");
        if (m.dataLength > 0 && m.dataLength < 1024 * 1024) {
            m.data = new byte[m.dataLength]; in.readFully(m.data);
        }
        return m;
    }

    @Override public void close() {
        try { if (tls != null) tls.close(); } catch (Throwable ignored) {}
        try { if (socket != null) socket.close(); } catch (Throwable ignored) {}
    }
}
