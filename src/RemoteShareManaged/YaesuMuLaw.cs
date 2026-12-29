namespace RemoteShareManaged.Codec;

/// <summary>
/// The µ-law coding that the SCU-LAN10 uses on port 50002 in its 8 kHz µ-law mode.
/// It is standard ITU-T G.711 µ-law: each 16-bit sample becomes one byte, holding a sign,
/// a 3-bit exponent and a 4-bit mantissa, sent inverted.
///
/// Stereo needs nothing special: the samples are coded one after another, in the order given.
/// </summary>
public static class YaesuMuLaw
{
    /// <summary>Added to every magnitude, so that each exponent covers twice the range of the one below.</summary>
    private const int Bias = 132;

    /// <summary>The largest magnitude that still fits after the bias is added.</summary>
    private const int MaxMagnitude = short.MaxValue - Bias;

    private const byte SignBit = 0x80;

    private static readonly short[] DecodedSamples = BuildDecodedSamples();

    /// <summary>
    /// Encode 16-bit little-endian PCM to µ-law.
    /// <paramref name="pcmBytes"/> must be even, and <paramref name="dst"/> must hold at least half as many bytes.
    /// Returns the number of bytes written to <paramref name="dst"/>.
    /// </summary>
    public static int Encode(ReadOnlySpan<byte> src, int pcmBytes, Span<byte> dst)
    {
        int sampleCount = pcmBytes / 2;
        for (int i = 0; i < sampleCount; i++)
        {
            short sample = (short)(src[i * 2] | (src[i * 2 + 1] << 8));
            dst[i] = EncodeSample(sample);
        }
        return sampleCount;
    }

    /// <summary>
    /// Decode µ-law to 16-bit little-endian PCM.
    /// <paramref name="dst"/> must hold at least twice <paramref name="ulawBytes"/>.
    /// Returns the number of bytes written to <paramref name="dst"/>.
    /// </summary>
    public static int Decode(ReadOnlySpan<byte> src, int ulawBytes, Span<byte> dst)
    {
        for (int i = 0; i < ulawBytes; i++)
        {
            short sample = DecodedSamples[src[i]];
            dst[i * 2] = (byte)sample;
            dst[i * 2 + 1] = (byte)(sample >> 8);
        }
        return ulawBytes * 2;
    }

    /// <summary>Decode one µ-law byte to a 16-bit sample.</summary>
    public static short DecodeSample(byte b) => DecodedSamples[b];

    /// <summary>Encode one 16-bit sample to a µ-law byte.</summary>
    public static byte EncodeSample(short sample)
    {
        int magnitude = Math.Min(Math.Abs((int)sample), MaxMagnitude) + Bias;

        // The bias makes bit 7 the lowest that can be the highest one set.
        int exponent = int.Log2(magnitude) - 7;
        int mantissa = (magnitude >> (exponent + 3)) & 0x0F;
        int sign = sample < 0 ? SignBit : 0;

        return (byte)~(sign | (exponent << 4) | mantissa);
    }

    private static short[] BuildDecodedSamples()
    {
        short[] samples = new short[256];
        for (int i = 0; i < samples.Length; i++)
        {
            int code = ~i & 0xFF;
            int exponent = (code >> 4) & 0x07;
            int mantissa = code & 0x0F;
            int magnitude = (((mantissa << 3) + Bias) << exponent) - Bias;
            samples[i] = (short)((code & SignBit) != 0 ? -magnitude : magnitude);
        }
        return samples;
    }
}
