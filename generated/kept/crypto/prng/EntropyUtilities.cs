using System;

using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Prng
{
    partial class EntropyUtilities
    {

        /// <summary>Fill the span with entropy drawn from the entropy source.</summary>
        /// <param name="entropySource">The entropy source.</param>
        /// <param name="seed">The seed.</param>
        public static void GenerateSeed(IEntropySource entropySource, Span<byte> seed)
        {
            while (!seed.IsEmpty)
            {
                int len = entropySource.GetEntropy(seed);
                seed = seed[len..];
            }
        }
    }
}
