using RemoteShareManaged.Protocol;
using System.Buffers;

namespace RemoteShareManaged;

/// <summary>
/// Encodes and decodes ZZ-frames used on all four SCU-LAN10 UDP ports.
///
/// ZZ-frame wire format:
///   [0-1]  0x5A 0x5A   magic
///   [2]    type        packet type byte
///   [3]    0x00
///   [4]    0x00
///   [5]    0x01
///   [6]    nonce_a     = sequence counter (increments for every outgoing packet)
///   [7]    nonce_b     = (0xe0 - seq * 0x60) &amp; 0xFF  (deterministic from counter)
///   [8]    nonce_a XOR nonce_b  (check byte)
///   [9+]   payload     each byte XOR'd with key (key = raw[12])
///
/// CRITICAL: nonce_a is a STRICT SEQUENTIAL COUNTER starting at 1.
/// It is NOT random. Every outgoing packet — keepalive, HELLO, KEY EXCHANGE,
/// everything — increments the same counter.
///
/// All encode methods are pure static functions.
/// Callers are responsible for maintaining and passing the sequence counter.
/// </summary>
public static class ZzFrameCodec
{
    private const byte Magic0 = 0x5A;
    private const byte Magic1 = 0x5A;

    /// <summary>
    /// Compute nonce_b from the sequence counter.
    /// Formula confirmed from Wireshark captures against all 8 values:
    ///   (-seq * 0x60) &amp; 0xFF
    /// seq=1→0xa0, seq=2→0x40, seq=3→0xe0, seq=4→0x80,
    /// seq=5→0x20, seq=6→0xc0, seq=7→0x60, seq=8→0x00 ...
    /// </summary>
    public static byte NonceB(byte seq) => (byte)(-seq * 0x60);

    // ── Encode ────────────────────────────────────────────────────────────────

    /// <summary>
    /// Encode a payload into a ZZ-frame ready to transmit.
    /// nonceA and nonceB should be random bytes; key is derived from them.
    /// </summary>
    public static byte[] Encode(byte type, ReadOnlySpan<byte> payload,
                                 byte nonceA, byte nonceB, byte key)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = Magic0;
        frame[1] = Magic1;
        frame[2] = type;
        frame[3] = 0x00;
        frame[4] = 0x00;
        frame[5] = 0x01;
        frame[6] = nonceA;
        frame[7] = nonceB;
        frame[8] = (byte)(nonceA ^ nonceB);

        for (int i = 0; i < payload.Length; i++)
            frame[9 + i] = (byte)(payload[i] ^ key);

        return frame;
    }

    /// <summary>
    /// Encode a complete pre-built ZZ-frame packet, updating the
    /// sequence counter bytes: [6]=seq, [7]=NonceB(seq), [8]=seq^NonceB(seq).
    /// Used for fixed packets (KEY EXCHANGE, AUTH BLOB, CONFIG, INIT).
    /// </summary>
    public static byte[] EncodeWithSeq(ReadOnlySpan<byte> fixedPacket, byte seq)
    {
        byte[] frame = fixedPacket.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)(seq ^ nonceB);
        return frame;
    }

    // ── Decode ────────────────────────────────────────────────────────────────

    /// <summary>
    /// Decode a received ZZ-frame. Returns false if the frame is malformed.
    /// On success, decoded payload bytes are written to <paramref name="decoded"/>
    /// which must be at least (data.Length - 9) bytes long.
    /// </summary>
    public static bool TryDecode(ReadOnlySpan<byte> data,
                                  out byte type,
                                  Span<byte> decoded,
                                  out int decodedLength)
    {
        type = 0;
        decodedLength = 0;

        if (data.Length < 9)
            return false;
        if (data[0] != Magic0 || data[1] != Magic1)
            return false;

        type = data[2];

        // Key is at position 12 in the full packet (offset 3 into payload)
        if (data.Length <= 12)
            return false;
        byte key = data[12];

        int payloadLen = data.Length - 9;
        if (decoded.Length < payloadLen)
            return false;

        for (int i = 0; i < payloadLen; i++)
            decoded[i] = (byte)(data[9 + i] ^ key);

        decodedLength = payloadLen;
        return true;
    }

    // ── Keepalive (type 0x0e) ─────────────────────────────────────────────────

    /// <summary>
    /// Build a type 0x0e keepalive packet (18 bytes).
    /// Pre-login  (authenticated=false): dec[1]=0x01, dec[5]=helloAckNonce^0x44
    /// Post-login (authenticated=true):  dec[1]=0x02, dec[5]=helloAckNonce^0x0a
    /// helloAckNonce = dec[5] from the HELLO-ACK packet. For pre-login keepalives
    /// before HELLO-ACK is received, pass helloAckNonce=0 (dec[5]=seq is fine).
    /// Confirmed from three independent Yaesu sessions.
    /// </summary>
    public static byte[] BuildKeepalive(bool authenticated, byte seq, byte helloAckNonce = 0)
    {
        byte nonceA = seq;
        byte nonceB = NonceB(seq);
        byte key = (byte)(0xf8 ^ nonceA ^ nonceB);
        byte dec1 = authenticated ? (byte)0x02 : (byte)0x01;
        // dec[5] = helloAckNonce ^ K
        byte K = authenticated ? (byte)0x0a : (byte)0x02;
        byte dec5 = (byte)(helloAckNonce ^ K);
        // check byte: pre-login = seq^NonceB, authenticated = seq^NonceB^0x01
        byte check = authenticated
            ? (byte)((nonceA ^ nonceB) ^ 0x01)
            : (byte)(nonceA ^ nonceB);
        return
        [
            0x5a, 0x5a, 0x0e, 0x00, 0x00, 0x01,
            nonceA, nonceB, check,
            (byte)(0x07 ^ key), (byte)(dec1 ^ key), (byte)(0x04 ^ key),
            key,
            (byte)(0x03 ^ key), (byte)(dec5 ^ key),
            (byte)(0x01 ^ key), key, (byte)(0x0f ^ key)
        ];
    }

    // ── HELLO (type 0x4e) ─────────────────────────────────────────────────────

    private static ReadOnlySpan<byte> UserKey
        => [0x40, 0x4f, 0x4e, 0x4d, 0x4c, 0x4b];

    private static ReadOnlySpan<byte> FixedSeq =>
    [
        0x4a,0x49,0x48,0x57,0x56,0x55,0x54,0x53,0x52,0x51,0x50,
        0x5f,0x5e,0x5d,0x5c,0x5b,0x5a,0x59,0x58,
        0x67,0x66,0x65,0x64,0x63,0x62,0x61,0x60
    ];

    private static byte SeqVal(int i) => i switch
    {
        < 8 => (byte)(0x6f - i),
        < 16 => (byte)(0x77 - (i - 8)),
        < 24 => (byte)(0x7f - (i - 16)),
        < 32 => (byte)(0x07 - (i - 24)),
        _ => 0x0f
    };

    /// <summary>
    /// Build a type 0x4e HELLO packet (82 bytes).
    /// Username must be exactly 6 ASCII characters.
    /// seq = the current outgoing sequence counter value (nonce_a).
    /// </summary>
    public static byte[] BuildHello(string username, string password, byte seq)
    {
        if (username.Length != 6)
            throw new ArgumentException("Username must be exactly 6 characters.", nameof(username));

        byte[] user = System.Text.Encoding.ASCII.GetBytes(username);
        byte[] pass = System.Text.Encoding.ASCII.GetBytes(password);
        byte nonceA = seq;
        byte nonceB = NonceB(seq);
        byte key = (byte)((nonceA ^ nonceB) ^ 0xb8);
        byte enc(byte v) => (byte)(v ^ key);

        byte[] pkt = new byte[82];
        pkt[0] = 0x5a;
        pkt[1] = 0x5a;
        pkt[2] = 0x4e;
        pkt[3] = 0x00;
        pkt[4] = 0x00;
        pkt[5] = 0x01;
        pkt[6] = nonceA;
        pkt[7] = nonceB;
        pkt[8] = enc(0xb8);
        pkt[9] = enc(0x47);
        pkt[10] = enc(0x47);
        pkt[11] = enc(0x44);
        pkt[12] = key;
        pkt[13] = enc(0x43);
        pkt[14] = enc(0x43);
        pkt[15] = enc(0x41);

        var userKey = UserKey;
        for (int i = 0; i < 6; i++)
            pkt[16 + i] = enc((byte)(user[i] ^ userKey[i]));

        var fixedSeq = FixedSeq;
        for (int i = 0; i < fixedSeq.Length; i++)
            pkt[22 + i] = enc(fixedSeq[i]);

        for (int i = 0; i < 33; i++)
        {
            byte v = i < pass.Length ? (byte)(pass[i] ^ SeqVal(i)) : SeqVal(i);
            pkt[49 + i] = enc(v);
        }
        return pkt;
    }

    // ── Fixed handshake packets ───────────────────────────────────────────────

    // These are sent via EncodeWithSeq — only bytes [6] and [8] change.

    /// <summary>
    /// Build a KEY EXCHANGE packet (type 0x12, 278 bytes) incorporating the
    /// HELLO-ACK nonce. Only ONE decoded byte depends on the nonce:
    ///
    ///   dec[5] = helloAckNonce ^ 0x06
    ///   raw[14] = (helloAckNonce ^ 0x06) ^ 0x93
    ///
    /// The constant 0x06 is fixed regardless of the actual HELLO seq counter.
    /// dec[43] = 0x20 and dec[45] = 0x26 are constant across all sessions.
    ///
    /// Confirmed against three independent Yaesu sessions.
    /// </summary>
    public static byte[] BuildKeyExchange(byte seq, byte helloAckNonce)
    {
        byte[] frame = KeyExchangeTemplate.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)(seq ^ nonceB);

        // Only raw[14] needs patching: dec[5] = nonce ^ 0x06
        // template[12] = 0x93 is the fixed ZZ key
        const byte zzKey = 0x93;
        const byte constant = 0x06;
        frame[14] = (byte)((helloAckNonce ^ constant) ^ zzKey);
        return frame;
    }

    public static ReadOnlySpan<byte> KeyExchangeTemplate =>
    [
        0x5a,0x5a,0x12,0x01,0x00,0x01,0xa5,0x20,0x85,0x98,0x9c,0x9b,0x93,0x9d,0xb3,0x9e,
        0x9f,0x90,0x91,0x92,0x93,0x94,0xe5,0xe3,0xe3,0xee,0xe0,0xe6,0xee,0xac,0xee,0xef,
        0xfb,0xe3,0xec,0xe6,0xdc,0xf0,0xe4,0xe4,0xeb,0xdd,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,
        0xbf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,
        0xaf,0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,
        0xdf,0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,
        0xcf,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,
        0xff,0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xe8,0xe9,0xea,0xeb,0xec,0xed,0xee,
        0xef,0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,
        0x1f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,
        0x0f,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,
        0x3f,0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,
        0x2f,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,
        0x5f,0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,
        0x4f,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,
        0x7f,0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,
        0x6f,0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,
        0x9f,0x90,0x91,0x92,0x93,0x94,
    ];

    /// <summary>
    /// Build a port 50001 command packet from a template.
    /// dec[5] = helloAckNonce ^ K (K passed explicitly — do NOT compute from template,
    /// as templates were captured with nonce=0x46 so template[14]^template[12] = 0x46^K).
    ///
    /// ALL port 50001 packets use check_extra=0x01:
    ///   raw[8] = (seq ^ NonceB(seq)) ^ 0x01
    /// Confirmed for types 0x16, 0x15, 0x12, 0x21–0x3f upload pages.
    /// </summary>
    public static byte[] BuildCatCmd(ReadOnlySpan<byte> template, byte seq,
                                      byte helloAckNonce, byte K)
    {
        byte[] frame = template.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)((seq ^ nonceB) ^ 0x01);  // all port 50001 packets use extra=0x01

        byte zzKey = frame[12];
        frame[14] = (byte)((helloAckNonce ^ K) ^ zzKey);
        return frame;
    }

    /// <summary>
    /// Variant of BuildCatCmd that also patches dec[9] (the cmd counter).
    /// Required for the RR1$/CH0$/DO< channel-open burst — each packet in each
    /// round must have a unique counter value or the SCU treats them as duplicates.
    /// </summary>
    public static byte[] BuildCatCmd(ReadOnlySpan<byte> template, byte seq,
                                      byte helloAckNonce, byte K, byte cmdCounter)
    {
        byte[] frame = BuildCatCmd(template, seq, helloAckNonce, K);
        byte zzKey = frame[12];
        frame[9 + 9] = (byte)(cmdCounter ^ zzKey);   // dec[9] = cmdCounter
        return frame;
    }

    /// <summary>
    /// Variant of BuildCatCmd that replaces the template's payload (dec[13:]) with
    /// custom bytes. Used for query commands like 0x15 'CG&lt;' (freq query) where
    /// the type/header structure is the same as the template but the payload differs.
    /// </summary>
    public static byte[] BuildCatCmd(ReadOnlySpan<byte> template, byte seq,
                                      byte helloAckNonce, byte K,
                                      ReadOnlySpan<byte> payloadOverride)
    {
        // Build the base frame with the template payload
        byte[] frame = BuildCatCmd(template, seq, helloAckNonce, K);

        // Replace dec[13:] with the override payload (XOR with ZZ key)
        byte zzKey = frame[12];
        int hdrEnd = 9 + 13;  // raw[9..21] = dec[0..12]
        // Resize frame if needed
        int newLen = hdrEnd + payloadOverride.Length;
        if (newLen != frame.Length)
        {
            byte[] resized = new byte[newLen];
            frame.AsSpan(0, hdrEnd).CopyTo(resized);
            frame = resized;
        }
        for (int i = 0; i < payloadOverride.Length; i++)
            frame[hdrEnd + i] = (byte)(payloadOverride[i] ^ zzKey);
        return frame;
    }

    /// <summary>
    /// Build a type 0x19 CAT send packet.
    /// dec structure: 0c 08 0f 00 08 [nonce^0x01] 0a 0b 04 [cmdCounter] 06 07 00 [catBytes]
    /// catBytes are raw ASCII CAT command bytes, e.g. "FA;" — NOT XOR'd.
    /// </summary>
    public static byte[] BuildCatSend(byte seq, byte helloAckNonce,
                                       byte cmdCounter, ReadOnlySpan<byte> catBytes)
    {
        // Payload (decoded):
        // [0-12] fixed header, [5]=nonce^0x01, [9]=cmdCounter
        // [13..] catBytes
        const byte zzKeyBase = 0x61; // typical ZZ key for type 0x19
        byte nonceB = NonceB(seq);

        // Build decoded payload
        int payloadLen = 13 + catBytes.Length;
        Span<byte> dec = stackalloc byte[payloadLen];
        dec[0] = 0x0c;
        dec[1] = 0x08;
        dec[2] = 0x0f;
        dec[3] = 0x00;
        dec[4] = 0x08;
        dec[5] = (byte)(helloAckNonce ^ 0x01);
        dec[6] = 0x0a;
        dec[7] = 0x0b;
        dec[8] = 0x04;
        dec[9] = cmdCounter;
        dec[10] = 0x06;
        dec[11] = 0x07;
        dec[12] = 0x00;
        catBytes.CopyTo(dec[13..]);

        // Encode: choose ZZ key = dec[3] XOR ... actually the ZZ key is raw[12] = dec[3] ^ key
        // For type 0x19, from the capture: the ZZ key is at dec[3]=0x00 position in payload
        // which means raw[12] = dec[3] ^ key — but we need to pick key carefully.
        // From captured packets: raw[12] varies. The simplest approach: use key = dec[3] since
        // dec[3] ^ key = raw[12], and we want raw[12] to be some value. From the capture
        // raw[12] = d6 for one packet. Let's use the nonce itself as the ZZ key basis.
        // Actually: ZZ key = raw[12]. It's just the byte at position 12 in the raw packet.
        // We can freely choose it. From capture: raw[12] of 0x19 varies.
        // Most consistent: set ZZ key = zzKeyBase and encode accordingly.
        byte key = zzKeyBase;

        byte[] frame = new byte[9 + payloadLen];
        frame[0] = 0x5a;
        frame[1] = 0x5a;
        frame[2] = 0x19;
        frame[3] = 0x00;
        frame[4] = 0x00;
        frame[5] = 0x01;
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)((seq ^ nonceB) ^ 0x01);  // extra 0x01 confirmed for type 0x19
        for (int i = 0; i < payloadLen; i++)
            frame[9 + i] = (byte)(dec[i] ^ key);
        // Fix key position: raw[12] must equal the actual ZZ key we used
        frame[12] = key;

        return frame;
    }

    /// <summary>Type 0x12 session confirm #2 on port 50001 (len=22, K=0x06, extra=0x01)</summary>
    public static ReadOnlySpan<byte> Port50001Type12bTemplate =>
    [
        0x5a,0x5a,0x12,0x00,0x00,0x01,0xa5,0x20,0x84,0x7c,0x78,0x7f,0x77,0x78,0xd4,0x7a,
        0x7b,0x74,0x77,0x76,0x77,0x70,
    ];

    /// <summary>
    /// The 25 unique catcmd_table upload packets sent after the two 0x12 session confirms.
    /// Each is sent twice (same content, different seq). All use check_extra=0x01.
    /// Format: (ZZ type byte, K constant for dec[5], raw template bytes with placeholder seq=0xa5)
    /// Send via: BuildCatCmd(Data, seq, nonce, K) — sends once; call twice for each entry.
    /// </summary>
    public static readonly (byte Type, byte K, byte[] Data)[] CatTableUploadSequence =
    [
        (0x2e, 0x2a, [0x5a,0x5a,0x2e,0x00,0x00,0x01,0xa5,0x20,0x84,0x37,0x33,0x34,0x10,0x33,0x9f,0x31,0x30,0x3f,0x3d,0x3d,0x3c,0x3b,0x7b,0x70,0x09,0x1c,0x6c,0x75,0x14,0x12,0x12,0x10,0x1b,0x65,0x7e,0x1d,0x1c,0x1a,0x1a,0x12,0x62,0x47,0x26,0x22,0x25,0x23,0x29,0x58,0x54,0x24]),
        (0x25, 0x15, [0x5a,0x5a,0x25,0x00,0x00,0x01,0xa5,0x20,0x84,0x2a,0x2e,0x29,0x32,0x2e,0x82,0x2c,0x2d,0x22,0x27,0x20,0x21,0x26,0x74,0x74,0x57,0xc5,0xc4,0x2b,0x02,0x6d,0x6b,0x07,0x69,0x61,0x08,0x66,0x62,0x0d,0x71,0x66,0x0e]),
        (0x39, 0x21, [0x5a,0x5a,0x39,0x00,0x00,0x01,0xa5,0x20,0x84,0xec,0xe8,0xef,0xc0,0xe8,0x44,0xea,0xeb,0xe4,0xe0,0xe6,0xe7,0xe0,0xa7,0xb6,0xd8,0xb9,0xa5,0xce,0xce,0xc8,0xcd,0xca,0xcf,0xcf,0xb0,0xae,0xc7,0xc1,0xc1,0xc6,0xc3,0xf9,0xf6,0x8b,0x97,0xf8,0xf8,0xfa,0xfe,0xf5,0xf6,0xfd,0x82,0x98,0xf1,0xf3,0xf3,0xe9,0xec,0xea,0xe4]),
        (0x35, 0x25, [0x5a,0x5a,0x35,0x00,0x00,0x01,0xa5,0x20,0x84,0x60,0x64,0x63,0x48,0x64,0xc8,0x66,0x67,0x68,0x6f,0x6a,0x6b,0x6c,0x28,0x36,0x5f,0x41,0x41,0x43,0x42,0x44,0x4e,0x33,0x2f,0x48,0x48,0x4a,0x49,0x4d,0x4d,0x45,0x3a,0x18,0x71,0x73,0x73,0x70,0x74,0x74,0x7c,0x1c,0x11,0x71,0x18,0x1f,0x7d,0x76,0x74]),
        (0x2c, 0x2c, [0x5a,0x5a,0x2c,0x00,0x00,0x01,0xa5,0x20,0x84,0x99,0x9d,0x9a,0xb8,0x9d,0x31,0x9f,0x9e,0x91,0x97,0x93,0x92,0x95,0xc6,0xde,0xa6,0xb2,0xdb,0xd8,0xba,0xb8,0xb7,0xdc,0xdd,0xb1,0xb6,0xb8,0xc4,0xc1,0xb4,0xb7,0xb6,0x82,0xfe,0xff,0x8a,0x8d,0x8d,0x84]),
        (0x29, 0x11, [0x5a,0x5a,0x29,0x00,0x00,0x01,0xa5,0x20,0x84,0x1d,0x19,0x1e,0x01,0x19,0xb5,0x1b,0x1a,0x15,0x1c,0x17,0x16,0x11,0x56,0x57,0x22,0x3d,0x3e,0x34,0x48,0x4d,0x38,0x3b,0x39,0x3e,0x4d,0x41,0x3d,0x4c,0x44,0x33,0x39,0x7c,0x72,0x0f,0x05]),
        (0x27, 0x13, [0x5a,0x5a,0x27,0x00,0x00,0x01,0xa5,0x20,0x84,0xd3,0xd7,0xd0,0xcd,0xd7,0x7b,0xd5,0xd4,0xdb,0xd3,0xd9,0xd8,0xdf,0x8c,0x9c,0xec,0xf8,0x92,0x80,0xf0,0xfc,0x94,0x83,0xf4,0xf0,0x8d,0x9d,0xf8,0xf4,0x9d,0x9e,0xfc,0xc7,0xc9]),
        (0x27, 0x13, [0x5a,0x5a,0x27,0x00,0x00,0x01,0xa5,0x20,0x84,0x57,0x53,0x54,0x49,0x53,0xff,0x51,0x50,0x5f,0x54,0x5d,0x5c,0x5b,0x09,0x0a,0x68,0x70,0x7d,0x17,0x03,0x73,0x79,0x12,0x11,0x7f,0x75,0x04,0x1f,0x7b,0x71,0x1a,0x00,0x47,0x4d]),
        (0x28, 0x10, [0x5a,0x5a,0x28,0x00,0x00,0x01,0xa5,0x20,0x84,0x8c,0x88,0x8f,0x91,0x88,0x24,0x8a,0x8b,0x84,0x8e,0x86,0x87,0x80,0xcf,0xc0,0xb3,0xa7,0xd3,0xcc,0xaf,0xa3,0xdb,0xd9,0xab,0xaf,0xd7,0xc6,0xa7,0xa0,0xaa,0xd0,0xc3,0x9c,0x9c,0x95]),
        (0x2a, 0x2e, [0x5a,0x5a,0x2a,0x00,0x00,0x01,0xa5,0x20,0x84,0x00,0x04,0x03,0x23,0x04,0xa8,0x06,0x07,0x08,0x05,0x0a,0x0b,0x0c,0x4e,0x41,0x3f,0x20,0x2a,0x51,0x5c,0x24,0x24,0x2d,0x54,0x57,0x29,0x28,0x20,0x5f,0x52,0x2e,0x2c,0x1b,0x77,0x76,0x13,0x1f]),
        (0x29, 0x11, [0x5a,0x5a,0x29,0x00,0x00,0x01,0xa5,0x20,0x84,0xc6,0xc2,0xc5,0xda,0xc2,0x6e,0xc0,0xc1,0xce,0xc2,0xcc,0xcd,0xca,0x84,0x9b,0xf9,0xed,0x94,0x80,0xe5,0xe9,0x90,0x9e,0xe1,0xee,0xe4,0x8f,0x8e,0xeb,0xee,0xe3,0x8a,0xb5,0xd6,0xd2,0xde]),
        (0x2d, 0x2d, [0x5a,0x5a,0x2d,0x00,0x00,0x01,0xa5,0x20,0x84,0x35,0x31,0x36,0x15,0x31,0x9d,0x33,0x32,0x3d,0x32,0x3f,0x3e,0x39,0x7e,0x7f,0x0b,0x15,0x14,0x1c,0x60,0x65,0x11,0x13,0x13,0x16,0x6a,0x6b,0x1f,0x19,0x1a,0x10,0x6c,0x51,0x25,0x27,0x25,0x2a,0x5f,0x5a,0x29]),
        (0x26, 0x12, [0x5a,0x5a,0x26,0x00,0x00,0x01,0xa5,0x20,0x84,0x7f,0x7b,0x7c,0x60,0x7b,0xd7,0x79,0x78,0x77,0x79,0x75,0x74,0x73,0x3f,0x35,0x41,0x54,0x2f,0x23,0x5d,0x50,0x38,0x28,0x59,0x5c,0x36,0x24,0x55,0x58,0x30,0x27,0x51,0x64]),
        (0x28, 0x10, [0x5a,0x5a,0x28,0x00,0x00,0x01,0xa5,0x20,0x84,0xb9,0xbd,0xba,0xa4,0xbd,0x11,0xbf,0xbe,0xb1,0xa0,0xb3,0xb2,0xb5,0xf3,0xe3,0x87,0x92,0xfb,0xf8,0x9b,0x99,0x97,0xfc,0xfd,0x90,0x97,0x98,0xf0,0xe2,0x95,0x9c,0xf5,0xc8,0xa9,0xa0]),
        (0x26, 0x12, [0x5a,0x5a,0x26,0x00,0x00,0x01,0xa5,0x20,0x84,0xa4,0xa0,0xa7,0xbb,0xa0,0x0c,0xa2,0xa3,0xac,0xbc,0xae,0xaf,0xa8,0xe0,0xf9,0x9a,0x8f,0xe6,0xfe,0x86,0x8b,0xff,0xf0,0x82,0x87,0xf3,0xec,0x8e,0x83,0xfb,0xf9,0x8a,0xbf]),
        (0x2b, 0x2f, [0x5a,0x5a,0x2b,0x00,0x00,0x01,0xa5,0x20,0x84,0x20,0x24,0x23,0x02,0x24,0x88,0x26,0x27,0x28,0x3b,0x2a,0x2b,0x2c,0x6f,0x7e,0x1e,0x00,0x0a,0x70,0x63,0x05,0x04,0x0d,0x74,0x77,0x08,0x0a,0x00,0x7f,0x72,0x0f,0x0e,0x3b,0x42,0x4d,0x32,0x36,0x3e]),
        (0x28, 0x10, [0x5a,0x5a,0x28,0x00,0x00,0x01,0xa5,0x20,0x84,0x6a,0x6e,0x69,0x77,0x6e,0xc2,0x6c,0x6d,0x62,0x70,0x60,0x61,0x66,0x24,0x2b,0x54,0x49,0x40,0x2e,0x2d,0x4f,0x44,0x33,0x2e,0x43,0x48,0x33,0x25,0x47,0x4c,0x37,0x3b,0x7b,0x7b,0x73]),
        (0x21, 0x19, [0x5a,0x5a,0x21,0x00,0x00,0x01,0xa5,0x20,0x84,0x17,0x13,0x14,0x03,0x13,0xbf,0x11,0x10,0x1f,0x0a,0x1d,0x1c,0x1b,0x58,0x40,0x23,0x46,0x45,0x3e,0x52,0x5b,0x39,0x57,0x47,0x34,0x58,0x49,0x37]),
        (0x24, 0x14, [0x5a,0x5a,0x24,0x00,0x00,0x01,0xa5,0x20,0x84,0x93,0x97,0x90,0x8a,0x97,0x3b,0x95,0x94,0x9b,0x8f,0x99,0x98,0x9f,0xdf,0xcb,0xa7,0xd3,0xd0,0xb1,0xbb,0xd7,0xd4,0xb4,0xbf,0xc9,0xc3,0xb2,0xc5,0xc3,0xbe,0xb6]),
        (0x21, 0x19, [0x5a,0x5a,0x21,0x00,0x00,0x01,0xa5,0x20,0x84,0xd9,0xdd,0xda,0xcd,0xdd,0x71,0xdf,0xde,0xd1,0xc6,0xd3,0xd2,0xd5,0x97,0x84,0xed,0x9a,0x91,0xf0,0x81,0x9d,0xf7,0x84,0x9d,0xfa,0x90,0x80,0xf9]),
        (0x30, 0x28, [0x5a,0x5a,0x30,0x00,0x00,0x01,0xa5,0x20,0x84,0xc4,0xc0,0xc7,0xe1,0xc0,0x6c,0xc2,0xc3,0xcc,0xda,0xce,0xcf,0xc8,0x87,0x86,0xfb,0xef,0x90,0x8e,0xe7,0xe3,0xe1,0xe3,0xe3,0xe8,0xe6,0x9b,0x87,0xe8,0xea,0xea,0xea,0xd4,0xd0,0xdd,0xb5,0xac,0xd1,0xd9,0xb1,0xa0,0xdc,0xd5]),
        (0x3f, 0x3b, [0x5a,0x5a,0x3f,0x00,0x00,0x01,0xa5,0x20,0x84,0x02,0x06,0x01,0x34,0x06,0xaa,0x04,0x05,0x0a,0x13,0x08,0x09,0x0e,0x4a,0x54,0x3d,0x21,0x23,0x22,0x21,0x23,0x2c,0x51,0x4d,0x2a,0x28,0x28,0x2b,0x2e,0x2d,0x27,0x58,0x7a,0x13,0x13,0x11,0x14,0x17,0x17,0x1e,0x6f,0x73,0x18,0x1a,0x1e,0x1d,0x1c,0x1c,0x09,0x76,0x68,0x01,0x05,0x07,0x07,0x05,0x0b,0x00]),
        (0x2e, 0x2a, [0x5a,0x5a,0x2e,0x00,0x00,0x01,0xa5,0x20,0x84,0x8e,0x8a,0x8d,0xa9,0x8a,0x26,0x88,0x89,0x86,0x9e,0x84,0x85,0x82,0xc6,0xd8,0xb1,0xad,0xaf,0xaf,0xad,0xa8,0xa0,0xd9,0xd6,0xad,0xc7,0xd8,0xae,0xd7,0xcb,0xa0,0xa2,0x9e,0x9e,0x9d,0x9a,0x91,0xea,0xfb,0x98,0x9d]),
        (0x3c, 0x3c, [0x5a,0x5a,0x3c,0x00,0x00,0x01,0xa5,0x20,0x84,0xb7,0xb3,0xb4,0x86,0xb3,0x1f,0xb1,0xb0,0xbf,0xa5,0xbd,0xbc,0xbb,0xe8,0xff,0x88,0x9c,0xef,0xf6,0x94,0x98,0xf1,0xe9,0x90,0x94,0xec,0xfd,0x9c,0x9b,0x91,0xeb,0xf8,0xa7,0xa7,0xae,0xd7,0xdc,0xa2,0xa1,0xab,0xdc,0xd1,0xad,0xad,0xa0,0xd9,0xd6,0xa8,0xb5,0xbd,0xc6,0xcb,0xb3,0xb1,0xba]),
        (0x3c, 0x3c, [0x5a,0x5a,0x3c,0x00,0x00,0x01,0xa5,0x20,0x84,0xfd,0xf9,0xfe,0xcc,0xf9,0x55,0xfb,0xfa,0xf5,0xe9,0xf7,0xf6,0xf1,0xa2,0xb5,0xc3,0xd6,0xa5,0xbc,0xdf,0xd2,0xbb,0xa3,0xdb,0xde,0xa6,0xb7,0xd7,0xd1,0xdb,0xa1,0xb2,0xec,0xed,0xe4,0x9d,0x96,0xe9,0xeb,0xe1,0x96,0x9b,0xe6,0xe7,0xea,0x93,0x9c,0xe3,0xff,0xf7,0x8c,0x81,0xf8,0xfb,0xf0]),
    ];

    /// <summary>
    /// Build a type 0x1e CAT SET command packet (PC→SCU).
    /// Used ONLY for SET commands (e.g. frequency change). Query commands
    /// (FA;, MD;, AI;) do not generate 0x1e packets — the SCU's 0x17/0x18
    /// stream provides current state.
    ///
    /// Encoding confirmed from Wireshark trace (FA014350125;):
    ///   dec[5] = helloAckNonce ^ K  where K = 0x1a for type 0x1e
    ///   cat bytes encoding for FA0<8digits>;:
    ///     bytes 0-2  ('FA0'): XOR with K, K-1, K-2
    ///     bytes 3-10 (digits): XOR with 7,6,5,4,3,2,1,0
    ///     byte 11    (';'):   XOR with 0x0f
    ///
    /// ZZ key (raw[12]) = 0x1e, check_extra = 0x01
    /// </summary>
    public static byte[] BuildCatSet(byte seq, byte helloAckNonce, byte cmdCounter,
                                      string catCommand)
    {
        const byte K = 0x1a;
        const byte ZzKey = 0x1e;
        const byte extra = 0x01;
        const int HdrLen = 13;  // dec[0..12]

        byte[] catBytes = System.Text.Encoding.ASCII.GetBytes(catCommand);
        int totalDec = HdrLen + catBytes.Length;
        byte[] frame = new byte[9 + totalDec];

        // ZZ header (unencrypted)
        byte nonceB = NonceB(seq);
        frame[0] = 0x5a;
        frame[1] = 0x5a;
        frame[2] = 0x1e;
        frame[3] = 0x00;
        frame[4] = 0x00;
        frame[5] = 0x01;
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)((seq ^ nonceB) ^ extra);

        // Build dec[0..12] header
        byte[] decHdr = BuildCatSetHeader(seq, helloAckNonce, cmdCounter, K);

        // Encode cat bytes: keys are K,K-1,K-2, then 7..0 per digit, then 0x0f for ';'
        byte[] catKeys = BuildCatSetKeys(catCommand, K);

        // XOR everything with ZzKey and write to frame payload (raw[9+])
        for (int i = 0; i < HdrLen; i++)
            frame[9 + i] = (byte)(decHdr[i] ^ ZzKey);
        for (int i = 0; i < catBytes.Length; i++)
            frame[9 + HdrLen + i] = (byte)((catBytes[i] ^ catKeys[i]) ^ ZzKey);

        return frame;
    }

    /// <summary>
    /// Build a type 0x13 logout packet (PC→SCU, port 50000).
    /// Confirmed from Wireshark trace. Sent before closing the connection
    /// so the SCU properly closes the session (stops 0x18 broadcast, allows clean reconnect).
    /// K=0x47, extra=0x00, payload dec[13]=0x07.
    /// </summary>
    public static byte[] BuildLogout(byte seq, byte helloAckNonce)
    {
        const byte K = 0x47;
        const byte ZzKey = 0xa2;   // confirmed from a network trace
        const byte Extra = 0x00;

        byte nonceB = NonceB(seq);
        return
        [
            // ZZ header
            0x5a, 0x5a, 0x13, 0x00, 0x00, 0x01,
            seq, nonceB, (byte)((seq ^ nonceB) ^ Extra),
            // Payload (dec[0:13] XOR ZzKey)
            (byte)(0x0a ^ ZzKey), (byte)(0x09 ^ ZzKey), (byte)(0x09 ^ ZzKey),
            (byte)(0x00 ^ ZzKey),  // dec[3]=0 always
            (byte)(0x0e ^ ZzKey),
            (byte)((helloAckNonce ^ K) ^ ZzKey),  // dec[5] = nonce^K
            (byte)(0x4d ^ ZzKey), (byte)(0x0d ^ ZzKey), (byte)(0x02 ^ ZzKey),
            (byte)(0x03 ^ ZzKey),  // dec[9] = counter (fixed at 3)
            (byte)(0x00 ^ ZzKey), (byte)(0x01 ^ ZzKey), (byte)(0x06 ^ ZzKey),
            // dec[13] = payload byte 0x07
            (byte)(0x07 ^ ZzKey),
        ];
    }

    /// <summary>
    /// Build a SendCatOpen packet (type 0x14, sent to port 50000).
    /// This is the scrambled-frame encoded registration packet that tells the SCU
    /// which client (SID) wants CAT data delivered to recvPort.
    /// SID = helloAckNonce ^ 0x08 (confirmed from multiple sessions).
    /// Sent twice (CONFIG A = seq N, CONFIG B = seq N+1), same content.
    /// </summary>
    public static byte[] BuildSendCatOpen(byte seq, byte helloAckNonce,
                                           ushort recvPort = 50001, uint baudRate = 38400, ushort dev = 1)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);

        // unscrambled frame (16 bytes):
        // dev_id(2) + mid(2) + len(2) + sid(4) + recvPort(2) + baudRate(4)
        Span<byte> buf = stackalloc byte[16];
        BinaryPrimitives_WriteUInt16LE(buf, 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf, 2, 0x0103);   // MID_UsbCat_Open
        BinaryPrimitives_WriteUInt16LE(buf, 4, 0x000a);   // data length = 10
        BinaryPrimitives_WriteUInt32LE(buf, 6, sid);
        BinaryPrimitives_WriteUInt16LE(buf, 10, recvPort);
        BinaryPrimitives_WriteUInt32LE(buf, 12, baudRate);

        return BuildFunFrame(0x14, seq, buf);
    }

    /// <summary>
    /// Build a SendDevPortConnect packet (type 0x0e, sent to port 50001).
    /// This is the scrambled-frame encoded connect packet that activates the CAT
    /// channel. It looks like a keepalive (type 0x0e, 18 bytes) but carries
    /// different payload — the SID and dev number.
    /// Sent once on port 50001 BEFORE RR1$/CH0$/DO<.
    /// </summary>
    public static byte[] BuildSendDevPortConnect(byte seq, byte helloAckNonce, ushort dev = 1)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);

        // unscrambled frame (10 bytes):
        // dev_id(2) + mid(2) + len(2) + sid(4)
        Span<byte> buf = stackalloc byte[10];
        BinaryPrimitives_WriteUInt16LE(buf, 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf, 2, 0x0104);   // MID_UsbCat_Connect
        BinaryPrimitives_WriteUInt16LE(buf, 4, 0x0004);   // data length = 4
        BinaryPrimitives_WriteUInt32LE(buf, 6, sid);

        return BuildFunFrame(0x0e, seq, buf);
    }

    /// <summary>
    /// Build a session confirm packet (type 0x12, MID=0x0105) sent after AI1;
    /// to complete the CAT channel handshake.
    /// pktId = 2 for the confirm step (confirmed from trace).
    /// </summary>
    public static byte[] BuildSendCatConfirm(byte seq, byte helloAckNonce, ushort pktId, ushort dev = 1)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);
        // Internal buf: dev(2)+mid(2)+len(2)+sid(4)+pktId(4) = 14 bytes
        byte[] buf = new byte[14];
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 2, 0x0105);
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 4, 0x0008);  // len=8
        BinaryPrimitives_WriteUInt32LE(buf.AsSpan(), 6, sid);
        BinaryPrimitives_WriteUInt32LE(buf.AsSpan(), 10, pktId);
        return BuildFunFrame(0x16, seq, buf);  // 0x16 = (14+4)&0xff
    }

    /// <summary>
    /// Build a SendCatWrite packet (scrambled-frame format, port 50001).
    /// MID = 0x0105 (MID_UsbCat_Write). Carries ASCII CAT command bytes.
    /// pktId increments with each write (1-based).
    /// Type byte: 0x16 for 14+ byte payload, 0x15 for 11-13 byte payload.
    /// </summary>
    public static byte[] BuildSendCatWrite(byte seq, byte helloAckNonce,
                                            ushort pktId, byte[] catCmd, ushort dev = 1)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);
        // len = SID(4) + pktId(4) + catCmd bytes — confirmed from Yaesu trace
        int dataLen = 8 + catCmd.Length;

        // Internal buffer: dev(2)+mid(2)+len(2)+sid(4)+pktId(4)+catBytes
        byte[] buf = new byte[6 + 4 + 4 + catCmd.Length];
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 2, 0x0105);  // MID_UsbCat_Write
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 4, (uint)dataLen);
        BinaryPrimitives_WriteUInt32LE(buf.AsSpan(), 6, sid);
        BinaryPrimitives_WriteUInt32LE(buf.AsSpan(), 10, pktId);
        catCmd.CopyTo(buf, 14);

        // Type: 0x16 if frame >= 26 bytes total (8+18), else 0x15
        byte frameType = (byte)((buf.Length + 4) & 0xff);  // matches scrambled frame convention
        return BuildFunFrame(frameType, seq, buf);
    }
    /// Wire format: 5a5a [type] 00 00 01 [seq] [nonceB] [encoded_payload...]
    /// Actually: 5a5a [len+4 lo] [len+4 hi] 00 01 [seq] [nonceB] [payload]
    /// where type == len+4 lo byte (they happen to collide for these packet sizes).
    /// Payload byte[i] = (~i+1 & 0xff) ^ src[i] ^ seq ^ nonceB
    /// </summary>
    /// <summary>
    /// Build a SendDevPortConnect packet for port 50002 (audio).
    /// Identical structure to the CAT SendDevPortConnect but with dev=2 (UsbAudio)
    /// and MID=0x0104. Sent once to port 50002; SCU ACKs with 0x0e MID=0x0184.
    /// Confirmed from Yaesu RX-only capture.
    /// </summary>
    public static byte[] BuildSendAudioConnect(byte seq, byte helloAckNonce, ushort dev = 2)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);
        Span<byte> buf = stackalloc byte[10];
        BinaryPrimitives_WriteUInt16LE(buf, 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf, 2, 0x0104);   // MID_UsbAudio_Connect
        BinaryPrimitives_WriteUInt16LE(buf, 4, 0x0004);   // data length = 4
        BinaryPrimitives_WriteUInt32LE(buf, 6, sid);
        return BuildFunFrame(0x0e, seq, buf);
    }

    /// <summary>
    /// Build a SendDevPortOpen packet for port 50002 (audio), type 0x26.
    /// Carries the full audio configuration: format, channels, sample rate,
    /// buffer sizes and volume. Sent twice (duplicate pair) immediately after
    /// the SendAudioConnect ACK. The SCU starts sending 0xa2 RX audio ~40ms later.
    ///
    /// Confirmed from four Yaesu Wireshark captures (PCM-16k, PCM-8k, uLaw-16k, uLaw-8k):
    ///
    ///   scrambled-frame payload (34 bytes total):
    ///   fun[0:2]  = 0x0002          len (always 2)
    ///   fun[2:4]  = 0x0105          MID_UsbAudio_Open
    ///   fun[4:6]  = 0x001c          data_len (28)
    ///   fun[6:10] = SID LE          helloAckNonce ^ 0x08
    ///   fun[10:12]= 0x0000          (zero — NOT 0x0543 as previously documented)
    ///   fun[12]   = format          0x01=PCM, 0x03=u-Law
    ///   fun[13]   = 0x02            channels (stereo)
    ///   fun[14:16]= sampleRate LE   0x3e80=16000, 0x1f40=8000
    ///   fun[16:18]= 0x0000          unknown
    ///   fun[18]   = 0x01            unknown fixed byte
    ///   fun[19:26]= 0x00 * 7        zero padding
    ///   fun[26:28]= playbackLatencyMs LE   default 2000 ms
    ///   fun[28:30]= recordLatencyMs LE    default 2000 ms
    ///   fun[30]   = 0x64            volume 100
    ///   fun[31]   = 0x64            volume 100
    ///   fun[32:34]= 0x0000          zero
    ///
    /// The only fields that vary between modes are fun[12] (format) and fun[14:16] (rate).
    /// fun[10:12] = 0x0000 confirmed — earlier documentation of 0x0543 was incorrect.
    /// </summary>
    public static byte[] BuildSendAudioOpen(byte seq, byte helloAckNonce,
                                             AudioQuality quality = AudioQuality.Pcm16k,
                                             ushort dev = 2,
                                             ushort playbackLatencyMs = 2000,
                                             ushort recordLatencyMs = 2000)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);
        const int dataLen = 28;
        byte[] buf = new byte[6 + dataLen];  // dev(2)+MID(2)+len(2)+data(28)

        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 2, 0x0105);   // MID_UsbAudio_Open
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 4, dataLen);

        // data[0:4] = SID
        BinaryPrimitives_WriteUInt32LE(buf.AsSpan(), 6, sid);

        // data[4:6] = 0x0000 (confirmed zero from four captures)
        // buf[10:12] already zero

        // data[6] = format, [7] = channels, [8:10] = sample rate LE
        (byte format, ushort sampleRate) = quality switch
        {
            AudioQuality.Pcm16k => ((byte)0x01, (ushort)16000),
            AudioQuality.ULaw16k => ((byte)0x03, (ushort)16000),
            AudioQuality.Pcm8k => ((byte)0x01, (ushort)8000),
            AudioQuality.ULaw8k => ((byte)0x03, (ushort)8000),
            _ => ((byte)0x01, (ushort)16000),
        };
        buf[12] = format;
        buf[13] = 0x02;  // stereo
        BinaryPrimitives_WriteUInt16LE(buf.AsSpan(), 14, sampleRate);

        // data[10:12] = 0x0000 (already zero)
        // data[12]    = 0x01   unknown fixed byte
        buf[18] = 0x01;
        // data[13:20] = 0x00 * 7 (already zero)
        // data[20:22] = playback buffer LE
        buf[26] = (byte)playbackLatencyMs;
        buf[27] = (byte)(playbackLatencyMs >> 8);
        // data[22:24] = record buffer LE
        buf[28] = (byte)recordLatencyMs;
        buf[29] = (byte)(recordLatencyMs >> 8);
        // data[24:26] = volume 100, 100
        buf[30] = 0x64;
        buf[31] = 0x64;
        // data[26:28] = 0x0000 (already zero)

        return BuildFunFrame(0x26, seq, buf);
    }

    internal static byte[] BuildFunFrame(byte typeByte, byte seq, ReadOnlySpan<byte> payload)
    {
        byte nonceB = NonceB(seq);
        byte[] frame = new byte[8 + payload.Length];
        frame[0] = 0x5a;
        frame[1] = 0x5a;
        frame[2] = typeByte;             // == (payload.Length + 4) & 0xff for our sizes
        frame[3] = 0x00;
        frame[4] = 0x00;
        frame[5] = 0x01;
        frame[6] = seq;
        frame[7] = nonceB;
        for (int i = 0; i < payload.Length; i++)
            frame[8 + i] = (byte)((((~i + 1) & 0xff) ^ payload[i]) ^ seq ^ nonceB);
        return frame;
    }

    // Helper: write LE uint16/uint32 to span (avoids System.Buffers dependency)
    private static void BinaryPrimitives_WriteUInt16LE(Span<byte> s, int off, uint v)
    {
        s[off] = (byte)v;
        s[off + 1] = (byte)(v >> 8);
    }
    private static void BinaryPrimitives_WriteUInt32LE(Span<byte> s, int off, uint v)
    {
        s[off] = (byte)v;
        s[off + 1] = (byte)(v >> 8);
        s[off + 2] = (byte)(v >> 16);
        s[off + 3] = (byte)(v >> 24);
    }

    private static byte[] BuildCatSetHeader(byte seq, byte helloAckNonce,
                                              byte cmdCounter, byte K)
    {
        // dec[0:13] for type 0x1e — differs from 0x19 header
        // dec[0-4] = 17 13 14 00 13  (confirmed from a network trace)
        // dec[5]   = helloAckNonce ^ K
        // dec[6-8] = 11 10 1f        (confirmed)
        // dec[9]   = cmdCounter
        // dec[10-12] = 1d 1c 1b      (confirmed)
        return
        [
            0x17, 0x13, 0x14, 0x00, 0x13,
            (byte)(helloAckNonce ^ K),
            0x11, 0x10, 0x1f,
            cmdCounter,
            0x1d, 0x1c, 0x1b,
        ];
    }

    private static byte[] BuildCatSetKeys(string catCommand, byte K)
    {
        // For FA0<8digits>; format:
        //   'FA0' → K, K-1, K-2
        //   digits → 7,6,5,4,3,2,1,0 (count = len-4, starting from len-4-1)
        //   ';' → 0x0f
        int n = catCommand.Length;
        byte[] keys = new byte[n];
        // Prefix: first 3 chars use K countdown
        for (int i = 0; i < Math.Min(3, n - 1); i++)
            keys[i] = (byte)(K - i);
        // Middle digits: descending from (n-4) down to 0
        int digitCount = n - 4; // chars between prefix and terminator
        for (int i = 0; i < digitCount; i++)
            keys[3 + i] = (byte)(digitCount - 1 - i);
        // Terminator ';'
        if (n > 0)
            keys[n - 1] = 0x0f;
        return keys;
    }
    // Extracted from live Wireshark capture (nonce=0x46).
    // BuildCatCmd() patches seq bytes, check byte, and raw[14] (nonce-dependent).
    // ALL port 50001 packets use check_extra=0x01.

    /// <summary>Type 0x16 RR1$ — first packet in each phase-1 group (K=0x02, dec[9]=0x07)</summary>
    public static ReadOnlySpan<byte> Port50001Type16Template =>
    [
        0x5a,0x5a,0x16,0x00,0x00,0x01,0xa5,0x20,0x84,0x6e,0x6a,0x6d,0x61,0x6a,0x25,0x68,
        0x69,0x66,0x66,0x64,0x65,0x62,0x33,0x33,0x50,0x45,
    ];

    /// <summary>Type 0x16 CH0$ — second packet in each phase-1 group (K=0x02, dec[9]=0x04)</summary>
    public static ReadOnlySpan<byte> Port50001Type16CH0Template =>
    [
        0x5a,0x5a,0x16,0x00,0x00,0x01,0xa5,0x20,0x84,0xcf,0xcb,0xcc,0xc0,0xcb,0x84,0xc9,
        0xc8,0xc7,0xc4,0xc5,0xc4,0xc3,0x83,0x88,0xf0,0xe4,
    ];

    /// <summary>Type 0x16 CH1$ — third phase (K=0x02, dec[9]=0x07)</summary>
    public static ReadOnlySpan<byte> Port50001Type16CH1Template =>
    [
        0x5a,0x5a,0x16,0x00,0x00,0x01,0xa5,0x20,0x84,0xe2,0xe6,0xe1,0xed,0xe6,0xa9,0xe4,
        0xe5,0xea,0xea,0xe8,0xe9,0xee,0xae,0xa5,0xdc,0xc9,
    ];

    /// <summary>Type 0x15 catcmd_table page (len=25, K=0x05)</summary>
    public static ReadOnlySpan<byte> Port50001Type15Template =>
    [
        0x5a,0x5a,0x15,0x00,0x00,0x01,0xa5,0x20,0x85,0x2c,0x28,0x2f,0x24,0x28,0x67,0x2a,
        0x2b,0x24,0x26,0x26,0x27,0x20,0x60,0x6b,0x18,
    ];

    /// <summary>Type 0x12 session confirm on port 50001 (len=22, K=0x06)</summary>
    public static ReadOnlySpan<byte> Port50001Type12Template =>
    [
        0x5a,0x5a,0x12,0x00,0x00,0x01,0xa5,0x20,0x85,0xdd,0xd9,0xde,0xd6,0xd9,0x96,0xdb,
        0xda,0xd5,0xd6,0xd7,0xd6,0xd1,
    ];
    /// Only dec[5] depends on the nonce: dec[5] = helloAckNonce ^ 0x79
    /// raw[14] = (helloAckNonce ^ 0x79) ^ 0x83   (template ZZ key = 0x83)
    /// Confirmed across three independent sessions.
    /// </summary>
    public static byte[] BuildAuthBlob(byte seq, byte helloAckNonce)
    {
        byte[] frame = AuthBlobTemplate.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)(seq ^ nonceB);

        const byte zzKey = 0x83;
        const byte constant = 0x79;
        frame[14] = (byte)((helloAckNonce ^ constant) ^ zzKey);
        return frame;
    }

    /// <summary>
    /// Build a CONFIG packet (type 0x14) incorporating the nonce.
    /// dec[5] = helloAckNonce ^ 0x04.
    /// raw[8] check byte: for CONFIG, check = (seq ^ NonceB(seq)) ^ 0x01
    /// (extra 0x01 confirmed from three Yaesu sessions).
    /// </summary>
    public static byte[] BuildConfig(ReadOnlySpan<byte> template, byte seq, byte helloAckNonce)
    {
        byte[] frame = template.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)((seq ^ nonceB) ^ 0x01);  // extra 0x01 for CONFIG

        byte zzKey = frame[12];
        frame[14] = (byte)((helloAckNonce ^ 0x04) ^ zzKey);
        return frame;
    }

    /// <summary>
    /// Build an INIT packet (type 0x10) incorporating the nonce.
    /// dec[5] = helloAckNonce ^ 0x08.
    /// raw[8] check byte extra per INIT position:
    ///   INIT A (InitATemplate) = 0x02
    ///   INIT B (InitBTemplate) = 0x02
    ///   INIT C (InitCTemplate) = 0x06
    ///   INIT D (InitDTemplate) = 0x06
    /// Pass the appropriate checkExtra for each template.
    /// </summary>
    public static byte[] BuildInit(ReadOnlySpan<byte> template, byte seq,
                                    byte helloAckNonce, byte checkExtra)
    {
        byte[] frame = template.ToArray();
        byte nonceB = NonceB(seq);
        frame[6] = seq;
        frame[7] = nonceB;
        frame[8] = (byte)((seq ^ nonceB) ^ checkExtra);

        byte zzKey = frame[12];
        frame[14] = (byte)((helloAckNonce ^ 0x08) ^ zzKey);
        return frame;
    }

    public static ReadOnlySpan<byte> AuthBlobTemplate =>
    [
        0x5a,0x5a,0x81,0x00,0x00,0x01,0xa5,0x20,0x85,0xf7,0xf3,0xf4,0x83,0xf3,0xdc,0xf1,
        0xf0,0xff,0xff,0xfd,0xfc,0xfb,0xfa,0xf9,0x9f,0xe7,0xe6,0xe4,0xe4,0xe3,0xd3,0xd7,
        0xcc,0xdc,0xc2,0xbe,0xbc,0xa6,0xe7,0xe3,0xd1,0xfb,0xe5,0xf9,0x87,0x83,0x85,0xdc,
        0xda,0xe6,0xf2,0xee,0xf0,0x88,0x8a,0x8b,0xd5,0xcd,0xff,0xe9,0xf7,0xef,0x91,0x91,
        0xb7,0xc2,0xc4,0xf4,0xe0,0xf8,0xe6,0x9a,0x98,0xc5,0xbb,0xbf,0x80,0x81,0x85,0x9d,
        0x83,0x93,0xed,0xed,0xfd,0xb6,0xb0,0x8e,0x94,0x94,0x8a,0xf6,0xf4,0xed,0xaf,0xab,
        0x92,0x9d,0x97,0x81,0x9e,0x87,0xef,0x99,0xa5,0x9d,0xa7,0xa5,0xa1,0xa4,0xa1,0xbd,
        0xa2,0xb3,0xdb,0xa5,0x91,0x91,0xa8,0xa8,0xb4,0xbf,0xaa,0xc0,0xdc,0xb3,0xb6,0xb1,
        0xb1,0xbf,0xbf,0x80,0x86,
    ];

    // Confirmed from Wireshark capture (body bytes); nonce placeholder = 0xa5/0x20/0x85
    public static ReadOnlySpan<byte> ConfigATemplate =>
    [
        0x5a,0x5a,0x14,0x00,0x00,0x01,0xa5,0x20,0x85,0x56,0x54,0x55,
        0x5f,0x52,0x7d,0x50,0x51,0x5e,0x0e,0x9f,0x5d,0xcc,0x5b,0x58
    ];

    public static ReadOnlySpan<byte> ConfigBTemplate =>
    [
        0x5a,0x5a,0x14,0x00,0x00,0x01,0xa5,0x20,0x85,0xb5,0xb7,0xb6,
        0xbc,0xb1,0x9e,0xb3,0xb2,0xbd,0xed,0x7c,0xbe,0x2f,0xb8,0xbb
    ];

    public static ReadOnlySpan<byte> InitATemplate =>
    [
        0x5a,0x5a,0x10,0x00,0x00,0x01,0xa5,0x20,0x85,0x14,0x16,0x17,
        0x11,0x10,0x3f,0x12,0x13,0x1c,0x4f,0xdd
    ];

    // InitB/C/D not in Wireshark capture — bodies from original CLAUDE.md
    public static ReadOnlySpan<byte> InitBTemplate =>
    [
        0x5a,0x5a,0x10,0x00,0x00,0x01,0xa5,0x20,0x85,0x73,0x71,0x70,
        0x76,0x77,0x77,0x75,0x74,0x7b,0x28,0xba
    ];

    public static ReadOnlySpan<byte> InitCTemplate =>
    [
        0x5a,0x5a,0x10,0x00,0x00,0x01,0xa5,0x20,0x85,0xd2,0xd0,0xd1,
        0xd7,0xd6,0xd6,0xd4,0xd5,0xda,0x88,0x1b
    ];

    public static ReadOnlySpan<byte> InitDTemplate =>
    [
        0x5a,0x5a,0x10,0x00,0x00,0x01,0xa5,0x20,0x85,0x31,0x33,0x32,
        0x34,0x35,0x35,0x37,0x36,0x39,0x6b,0xf8
    ];


    // -----------------------------------------------------------------------
    // ADD THESE METHODS TO ZzFrameCodec.cs
    // They follow the same pattern as BuildDevPortConnect / BuildAudioOpen
    // -----------------------------------------------------------------------

    /// <summary>
    /// Builds a SendDevPortConnect packet for the scope channel (dev=3).
    /// Mirrors the audio channel open on port 50002, but for port 50003.
    /// Frame type 0x0E, MID 0x0104, 18 bytes total.
    /// </summary>
    public static byte[] BuildDevPortConnect(byte seq, uint sid, byte dev)
    {
        // scrambled-frame payload: len(2) + MID(2) + data_len(2) + SID(4) + dev(1) + pad(3)
        var fun = new byte[12];
        fun[0] = 0x02;
        fun[1] = 0x00;          // len = 2 (includes SID)
        fun[2] = 0x04;
        fun[3] = 0x01;          // MID = 0x0104
        fun[4] = 0x04;
        fun[5] = 0x00;          // data_len = 4
        fun[6] = (byte)(sid);                   // SID LE
        fun[7] = (byte)(sid >> 8);
        fun[8] = (byte)(sid >> 16);
        fun[9] = (byte)(sid >> 24);
        fun[10] = dev;                          // device: 1=CAT, 2=audio, 3=scope
        fun[11] = 0x00;

        return BuildFunFrame(0x0E, seq, fun);
    }

    /// <summary>
    /// Builds a SendScopeOpen packet for port 50003.
    /// Mirrors SendAudioOpen but for the scope channel.
    /// Frame type 0x26, MID 0x0105.
    /// NOTE: The exact payload fields for scope open are not yet confirmed
    /// from a Yaesu reference capture. This uses the audio open structure
    /// as a starting point — update once a Wireshark capture of the
    /// full scope handshake is available.
    /// </summary>
    public static byte[] BuildScopeOpen(byte seq, uint sid)
    {
        // Tentative: mirrors SendAudioOpen payload structure
        var fun = new byte[34];
        fun[0] = 0x02;
        fun[1] = 0x00;          // len = 2
        fun[2] = 0x05;
        fun[3] = 0x01;          // MID = 0x0105
        fun[4] = 0x18;
        fun[5] = 0x00;          // data_len = 24
        fun[6] = (byte)(sid);                   // SID LE
        fun[7] = (byte)(sid >> 8);
        fun[8] = (byte)(sid >> 16);
        fun[9] = (byte)(sid >> 24);
        // Remaining payload: zeros (conservative default)
        // Update once scope open sequence is captured from Wireshark

        return BuildFunFrame(0x26, seq, fun);
    }

    /// <summary>
    /// Builds a scope keepalive response (type 0x0E, MID 0x0187).
    /// Sent in response to keepalive packets received from the SCU on port 50003.
    /// </summary>
    //public static byte[] BuildScopeKeepalive(byte seq, uint sid)
    //{
    //    var fun = new byte[10];
    //    fun[0] = 0x06;
    //    fun[1] = 0x00;          // len = 6
    //    fun[2] = 0x87;
    //    fun[3] = 0x01;          // MID = 0x0187
    //    fun[4] = 0x04;
    //    fun[5] = 0x00;          // data_len = 4
    //    fun[6] = (byte)(sid);
    //    fun[7] = (byte)(sid >> 8);
    //    fun[8] = (byte)(sid >> 16);
    //    fun[9] = (byte)(sid >> 24);

    //    return BuildFunFrame(0x0E, seq, fun);
    //}

    //public static byte[] BuildScopeKeepalive(byte seq, uint sid)
    //{
    //    var fun = new byte[10];
    //    fun[0] = 0x06;
    //    fun[1] = 0x00;   // len = 6
    //    fun[2] = 0x07;
    //    fun[3] = 0x01;   // MID = 0x0107  ← was 0x0187
    //    fun[4] = 0x04;
    //    fun[5] = 0x00;   // data_len = 4
    //    fun[6] = (byte)(sid);
    //    fun[7] = (byte)(sid >> 8);
    //    fun[8] = (byte)(sid >> 16);
    //    fun[9] = (byte)(sid >> 24);
    //    return BuildFunFrame(0x0E, seq, fun);
    //}


    /// <summary>
    /// Build the steady-state keepalive (type 0x0e, MID 0x0107) for one port.
    /// The Yaesu app sends one per port about once a second — dev 0 on 50000,
    /// dev 1 on 50001, dev 6 on 50003 — and the SCU acknowledges each (0x0b on
    /// 50000, MID 0x0187 on 50001/50003). Confirmed from a Yaesu capture 2026-10-19.
    /// Layout: dev(2) + MID(2) + data_len(2) + SID(4).
    /// </summary>
    public static byte[] BuildDeviceKeepalive(byte seq, byte helloAckNonce, ushort dev)
    {
        uint sid = (uint)(helloAckNonce ^ 0x08);
        Span<byte> buf = stackalloc byte[10];
        BinaryPrimitives_WriteUInt16LE(buf, 0, dev);
        BinaryPrimitives_WriteUInt16LE(buf, 2, 0x0107);  // MID = 0x0107
        BinaryPrimitives_WriteUInt16LE(buf, 4, 0x0004);  // data_len = 4
        BinaryPrimitives_WriteUInt32LE(buf, 6, sid);
        return BuildFunFrame(0x0E, seq, buf);
    }

    /// <summary>Scope-port (50003) keepalive — <see cref="BuildDeviceKeepalive"/> with dev 6.</summary>
    public static byte[] BuildScopeKeepalive(byte seq, byte helloAckNonce)
        => BuildDeviceKeepalive(seq, helloAckNonce, dev: 6);

}