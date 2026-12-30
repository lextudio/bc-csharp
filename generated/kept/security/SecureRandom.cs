using System;
using System.Security.Cryptography;
using System.Threading;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Security
{
    partial class SecureRandom
    {
        private static long counter = DateTime.UtcNow.Ticks;

        private static long NextCounterValue() => Interlocked.Increment(ref counter);

        private static DigestRandomGenerator CreatePrng(string digestName, bool autoSeed)
        {
            IDigest digest = DigestUtilities.GetDigest(digestName);
            if (digest == null)
                return null;
            DigestRandomGenerator prng = new DigestRandomGenerator(digest);
            if (autoSeed)
            {
                AutoSeed(prng, 2 * digest.GetDigestSize());
            }
            return prng;
        }

        private static readonly double DoubleScale = 1.0 / Convert.ToDouble(1L << 53);

        private static readonly float SingleScale = 1.0f / Convert.ToSingle(1 << 24);

        private static void AutoSeed(IRandomGenerator generator, int seedLength)
        {
            generator.AddSeedMaterial(NextCounterValue());

            Span<byte> seed = seedLength <= 128
                ? stackalloc byte[seedLength]
                : new byte[seedLength];
            RandomNumberGenerator.Fill(seed);
            generator.AddSeedMaterial(seed);
        }
    }
}
