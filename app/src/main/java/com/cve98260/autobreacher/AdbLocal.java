package com.cve98260.autobreacher;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import javax.crypto.Cipher;

/**
 * Just enough of the ADB host protocol to open one "shell:" stream.
 *
 * This is the classic (non-TLS) channel that adbd exposes on
 * persist.adb.tcp.port, so there is no mDNS, no pairing and no wireless
 * debugging involved. Only CNXN, AUTH, OPEN, WRTE and CLSE are implemented;
 * that is all that is needed to start Shizuku's server and, if that fails, to
 * run the exploit straight from the shell.
 */
final class AdbLocal {

    static final int DEFAULT_PORT = 5555;

    private static final int A_CNXN = 0x4e584e43;
    private static final int A_AUTH = 0x48545541;
    private static final int A_OPEN = 0x4e45504f;
    private static final int A_OKAY = 0x59414b4f;
    private static final int A_CLSE = 0x45534c43;
    private static final int A_WRTE = 0x45545257;
    private static final int A_STLS = 0x534c5453;

    private static final int A_VERSION = 0x01000001;
    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int AUTH_RSAPUBLICKEY = 3;

    private static final int MAX_PAYLOAD = 256 * 1024;
    private static final int CONNECT_TIMEOUT_MS = 4000;

    static final class Result {
        /** The command was sent and its stream closed normally. */
        boolean finished;
        /** adbd asked for a key that is not in adb_keys yet. */
        boolean needsAuthorization;
        String output = "";
        String error;

        boolean ok() {
            return finished;
        }

        String describe() {
            if (error != null) {
                return error;
            }
            return output.trim();
        }
    }

    private AdbLocal() {
    }

    private static final class Connection {
        final Socket socket = new Socket();
        DataInputStream in;
        DataOutputStream out;

        void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    /** Connects and authenticates; returns null with result filled on failure. */
    private static Connection connect(String host, int port, PrivateKey key,
                                      RSAPublicKey publicKey, long deadline,
                                      Result result) throws IOException {
        Connection c = new Connection();
        try {
            c.socket.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
            c.socket.setTcpNoDelay(true);
            c.in = new DataInputStream(new BufferedInputStream(c.socket.getInputStream()));
            c.out = new DataOutputStream(new BufferedOutputStream(c.socket.getOutputStream()));

            write(c.out, A_CNXN, A_VERSION, MAX_PAYLOAD, ascii("host::"));

            boolean authed = false;
            boolean signatureSent = false;
            boolean keySent = false;
            while (!authed) {
                Packet packet = read(c.in, c.socket, deadline);
                if (packet == null) {
                    result.error = keySent
                            ? "adbd did not accept the Chillet's Laboratory key"
                            : "adb handshake timed out";
                    result.needsAuthorization = keySent;
                    c.close();
                    return null;
                }
                if (packet.command == A_CNXN) {
                    authed = true;
                } else if (packet.command == A_AUTH && packet.arg0 == AUTH_TOKEN) {
                    if (!signatureSent) {
                        write(c.out, A_AUTH, AUTH_SIGNATURE, 0, sign(key, packet.data));
                        signatureSent = true;
                    } else if (!keySent) {
                        // adbd expects the base64 key line as a NUL-terminated
                        // string here, not the binary blob used inside adb_keys.
                        write(c.out, A_AUTH, AUTH_RSAPUBLICKEY, 0,
                                concat(ascii(AdbKey.publicKeyLine(publicKey)), (byte) 0));
                        keySent = true;
                    } else {
                        result.error = "adbd rejected the Chillet's Laboratory key";
                        result.needsAuthorization = true;
                        c.close();
                        return null;
                    }
                } else if (packet.command == A_STLS) {
                    result.error = "adbd wants TLS; the classic tcp port is required";
                    c.close();
                    return null;
                }
            }
            return c;
        } catch (IOException e) {
            c.close();
            throw e;
        }
    }

    static Result shell(String host, int port, PrivateKey key, RSAPublicKey publicKey,
                        String command, long timeoutMs) {
        Result result = new Result();
        long deadline = System.currentTimeMillis() + timeoutMs;
        Connection c;
        try {
            c = connect(host, port, key, publicKey, deadline, result);
        } catch (SocketTimeoutException e) {
            result.error = "adb connection timed out";
            return result;
        } catch (IOException e) {
            result.error = "adb: " + e.getMessage();
            return result;
        }
        if (c == null) {
            return result;
        }
        try {
            result.finished = false;

            /*
             * Use the shell v2 service with raw stdio.  The legacy "shell:"
             * service runs through a PTY and drops long command lines, which
             * broke the exploit probe/launch over the local channel.
             */
            write(c.out, A_OPEN, 1, 0,
                    concat(ascii("shell,v2,TERM=dumb,raw:" + command), (byte) 0));

            int remoteId = -1;
            boolean closed = false;
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            while (!closed) {
                Packet packet = read(c.in, c.socket, deadline);
                if (packet == null) {
                    result.error = "timed out waiting for the command";
                    break;
                }
                if (packet.command == A_OKAY) {
                    if (remoteId < 0) {
                        remoteId = packet.arg0;
                    }
                } else if (packet.command == A_WRTE) {
                    if (remoteId < 0) {
                        remoteId = packet.arg0;
                    }
                    if (packet.data != null) {
                        data.write(packet.data);
                    }
                    // A_OKAY arg0 is our local stream id, arg1 the device's.
                    write(c.out, A_OKAY, 1, remoteId, null);
                } else if (packet.command == A_CLSE) {
                    closed = true;
                }
            }
            result.output = decodeShellV2(data.toByteArray());
            result.finished = closed;
            return result;
        } catch (SocketTimeoutException e) {
            result.error = "adb connection timed out";
            return result;
        } catch (IOException e) {
            result.error = "adb: " + e.getMessage();
            return result;
        } finally {
            c.close();
        }
    }

    interface LineCallback {
        void onLine(String line);

        void onClosed(String error);
    }

    static final class Stream {
        private volatile Socket socket;
        private volatile boolean cancelled;

        void cancel() {
            cancelled = true;
            Socket s = socket;
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {
                }
            }
        }

        boolean isCancelled() {
            return cancelled;
        }
    }

    /**
     * Opens a long-lived shell stream and delivers its stdout/stderr lines on
     * a background thread until the stream closes or cancel() is called.
     */
    static Stream openShellStream(String host, int port, PrivateKey key,
                                  RSAPublicKey publicKey, String command,
                                  long handshakeTimeoutMs, LineCallback callback)
            throws IOException {
        long deadline = System.currentTimeMillis() + handshakeTimeoutMs;
        Result result = new Result();
        Connection c = connect(host, port, key, publicKey, deadline, result);
        if (c == null) {
            throw new IOException(result.error == null ? "adb connect failed" : result.error);
        }
        try {
            write(c.out, A_OPEN, 1, 0,
                    concat(ascii("shell,v2,TERM=dumb,raw:" + command), (byte) 0));
        } catch (IOException e) {
            c.close();
            throw e;
        }
        Stream stream = new Stream();
        stream.socket = c.socket;
        Thread reader = new Thread(() -> readStream(c, stream, callback),
                "adb-log-stream");
        reader.setDaemon(true);
        reader.start();
        return stream;
    }

    private static void readStream(Connection c, Stream stream, LineCallback callback) {
        String error = null;
        ShellV2Decoder decoder = new ShellV2Decoder();
        StringBuilder lineBuf = new StringBuilder();
        int remoteId = -1;
        try {
            while (!stream.isCancelled()) {
                Packet packet;
                try {
                    packet = readStreamPacket(c, stream);
                } catch (IOException e) {
                    if (!stream.isCancelled()) {
                        error = e instanceof EOFException
                                ? "adb stream closed" : "adb: " + e.getMessage();
                    }
                    break;
                }
                if (packet == null) {
                    break;
                }
                if (packet.command == A_OKAY) {
                    if (remoteId < 0) {
                        remoteId = packet.arg0;
                    }
                } else if (packet.command == A_WRTE) {
                    if (remoteId < 0) {
                        remoteId = packet.arg0;
                    }
                    if (packet.data != null) {
                        decoder.feed(packet.data, chunk -> emitLines(lineBuf, chunk, callback));
                    }
                    try {
                        write(c.out, A_OKAY, 1, remoteId, null);
                    } catch (IOException e) {
                        if (!stream.isCancelled()) {
                            error = "adb: " + e.getMessage();
                        }
                        break;
                    }
                } else if (packet.command == A_CLSE) {
                    error = "adb shell stream closed";
                    break;
                }
            }
        } catch (Throwable t) {
            if (!stream.isCancelled()) {
                error = "adb stream: " + t;
            }
        } finally {
            if (lineBuf.length() > 0 && error == null && !stream.isCancelled()) {
                callback.onLine(lineBuf.toString());
            }
            stream.cancelled = true;
            c.close();
            callback.onClosed(error);
        }
    }

    private static Packet readStreamPacket(Connection c, Stream stream) throws IOException {
        c.socket.setSoTimeout(500);
        while (!stream.isCancelled()) {
            try {
                return readPacket(c.in);
            } catch (SocketTimeoutException e) {
                // keep waiting; loop re-checks cancellation
            }
        }
        return null;
    }

    private static void emitLines(StringBuilder buf, String chunk, LineCallback callback) {
        for (int i = 0; i < chunk.length(); i++) {
            char ch = chunk.charAt(i);
            if (ch == '\n') {
                int end = buf.length();
                if (end > 0 && buf.charAt(end - 1) == '\r') {
                    buf.setLength(end - 1);
                }
                callback.onLine(buf.toString());
                buf.setLength(0);
            } else {
                buf.append(ch);
            }
        }
    }

    /** Incremental shell v2 frame decoder for streaming output. */
    private static final class ShellV2Decoder {
        private byte[] pending = new byte[0];

        void feed(byte[] data, java.util.function.Consumer<String> onText) {
            byte[] merged = new byte[pending.length + data.length];
            System.arraycopy(pending, 0, merged, 0, pending.length);
            System.arraycopy(data, 0, merged, pending.length, data.length);
            int pos = 0;
            while (pos + 5 <= merged.length) {
                int id = merged[pos] & 0xff;
                int len = (merged[pos + 1] & 0xff)
                        | ((merged[pos + 2] & 0xff) << 8)
                        | ((merged[pos + 3] & 0xff) << 16)
                        | ((merged[pos + 4] & 0xff) << 24);
                if (len < 0 || pos + 5 + len > merged.length) {
                    break;
                }
                if (id == 1 || id == 2) {
                    onText.accept(new String(merged, pos + 5, len, StandardCharsets.UTF_8));
                }
                pos += 5 + len;
            }
            pending = java.util.Arrays.copyOfRange(merged, pos, merged.length);
        }
    }

    /** Shell v2 frames: 1-byte stream id, 4-byte LE length, payload. */
    private static String decodeShellV2(byte[] raw) {
        ByteArrayOutputStream text = new ByteArrayOutputStream();
        int pos = 0;
        while (pos + 5 <= raw.length) {
            int id = raw[pos] & 0xff;
            int len = (raw[pos + 1] & 0xff)
                    | ((raw[pos + 2] & 0xff) << 8)
                    | ((raw[pos + 3] & 0xff) << 16)
                    | ((raw[pos + 4] & 0xff) << 24);
            if (len < 0 || pos + 5 + len > raw.length) {
                break;
            }
            if (id == 1 || id == 2) {
                text.write(raw, pos + 5, len);
            }
            pos += 5 + len;
        }
        try {
            return text.toString("UTF-8");
        } catch (Exception e) {
            return text.toString();
        }
    }

    private static final class Packet {
        int command;
        int arg0;
        int arg1;
        byte[] data;
    }

    private static Packet read(DataInputStream in, Socket socket, long deadline)
            throws IOException {
        long remaining = deadline - System.currentTimeMillis();
        if (remaining <= 0) {
            return null;
        }
        try {
            socket.setSoTimeout((int) Math.min(Integer.MAX_VALUE, Math.max(1, remaining)));
            return readPacket(in);
        } catch (SocketTimeoutException e) {
            return null;
        } catch (EOFException e) {
            return null;
        }
    }

    private static Packet readPacket(DataInputStream in) throws IOException {
        byte[] header = new byte[24];
        in.readFully(header);
        ByteBuffer buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        Packet packet = new Packet();
        packet.command = buffer.getInt();
        packet.arg0 = buffer.getInt();
        packet.arg1 = buffer.getInt();
        int length = buffer.getInt();
        buffer.getInt(); // checksum, ignored for protocol version >= 2
        int magic = buffer.getInt();
        if (magic != (packet.command ^ 0xffffffff)) {
            throw new IOException("bad adb packet magic");
        }
        if (length < 0 || length > 1024 * 1024) {
            throw new IOException("bad adb packet length " + length);
        }
        if (length > 0) {
            packet.data = new byte[length];
            in.readFully(packet.data);
        }
        return packet;
    }

    private static void write(DataOutputStream out, int command, int arg0, int arg1,
                              byte[] data) throws IOException {
        int length = data == null ? 0 : data.length;
        ByteBuffer header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(command);
        header.putInt(arg0);
        header.putInt(arg1);
        header.putInt(length);
        header.putInt(0); // checksum: protocol version 2 does not use it
        header.putInt(command ^ 0xffffffff);
        out.write(header.array());
        if (length > 0) {
            out.write(data);
        }
        out.flush();
    }

    /**
     * SHA-1 DigestInfo prefix with no digest, i.e. the DER header that
     * RSA_sign(NID_sha1, ...) prepends.
     */
    private static final byte[] SHA1_DIGEST_INFO = {
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
            0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14};

    /**
     * adb does not hash the token: RSA_sign(NID_sha1, token, 20) is called
     * with the 20 raw token bytes, so the PKCS#1 v1.5 block contains the
     * SHA-1 DigestInfo followed by the token itself. Java's "SHA1withRSA"
     * would hash the token and produce a signature adbd rejects, so build
     * the DigestInfo by hand and let the raw RSA cipher pad it.
     */
    private static byte[] sign(PrivateKey key, byte[] token) throws IOException {
        try {
            byte[] digestInfo = new byte[SHA1_DIGEST_INFO.length + token.length];
            System.arraycopy(SHA1_DIGEST_INFO, 0, digestInfo, 0, SHA1_DIGEST_INFO.length);
            System.arraycopy(token, 0, digestInfo, SHA1_DIGEST_INFO.length, token.length);
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            return cipher.doFinal(digestInfo);
        } catch (Exception e) {
            throw new IOException("cannot sign adb token: " + e, e);
        }
    }

    private static byte[] concat(byte[] data, byte extra) {
        byte[] result = new byte[data.length + 1];
        System.arraycopy(data, 0, result, 0, data.length);
        result[data.length] = extra;
        return result;
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }
}
