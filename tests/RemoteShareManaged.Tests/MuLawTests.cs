using FluentAssertions;
using NAudio.Codecs;
using RemoteShareManaged.Codec;
using Xunit;

namespace RemoteShareManaged.Tests;

/// <summary>Checks the µ-law coding against NAudio's independent G.711 implementation.</summary>
public class MuLawTests
{
    [Fact]
    public void DecodeSample_IsStandardG711()
    {
        for (int code = 0; code <= byte.MaxValue; code++)
        {
            // G.711 has two codes for zero. NAudio gives -1 for the negative one.
            short expected = code == 0x7F ? (short)0 : MuLawDecoder.MuLawToLinearSample((byte)code);
            YaesuMuLaw.DecodeSample((byte)code).Should().Be(expected, "that is the value of code {0}", code);
        }
    }

    [Fact]
    public void EncodeSample_IsStandardG711()
    {
        List<int> different = [];
        for (int sample = short.MinValue + 1; sample <= short.MaxValue; sample++)
        {
            if (YaesuMuLaw.EncodeSample((short)sample) != MuLawEncoder.LinearToMuLawSample((short)sample))
                different.Add(sample);
        }
        different.Should().BeEmpty();
    }

    [Theory]
    [InlineData(short.MinValue, 0x00)]
    [InlineData(short.MaxValue, 0x80)]
    [InlineData(0, 0xFF)]
    public void EncodeSample_HandlesTheExtremes(short sample, byte expected) =>
        YaesuMuLaw.EncodeSample(sample).Should().Be(expected);

    [Fact]
    public void EncodeThenDecode_StaysWithinOneStep()
    {
        byte[] pcm = new byte[4];
        BitConverter.TryWriteBytes(pcm, (short)1000);
        BitConverter.TryWriteBytes(pcm.AsSpan(2), (short)-20000);
        byte[] coded = new byte[2];
        byte[] decoded = new byte[4];

        YaesuMuLaw.Encode(pcm, pcm.Length, coded).Should().Be(2);
        YaesuMuLaw.Decode(coded, coded.Length, decoded).Should().Be(4);

        BitConverter.ToInt16(decoded, 0).Should().BeCloseTo(1000, 32);
        BitConverter.ToInt16(decoded, 2).Should().BeCloseTo(-20000, 512);
    }
}
