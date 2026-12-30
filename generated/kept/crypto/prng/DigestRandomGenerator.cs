using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Prng
{
    partial class DigestRandomGenerator
    {

        /// <inheritdoc/>
        public void AddSeedMaterial(ReadOnlySpan<byte> inSeed)
        {
            lock (this)
            {
                if (!inSeed.IsEmpty)
                {
                    DigestUpdate(inSeed);
                }
                DigestUpdate(seed);
                DigestDoFinal(seed);
            }
        }

        /// <inheritdoc/>
        public void NextBytes(Span<byte> bytes)
        {
            lock (this)
            {
                int stateOff = 0;

                GenerateState();

                for (int i = 0; i < bytes.Length; ++i)
                {
                    if (stateOff == state.Length)
                    {
                        GenerateState();
                        stateOff = 0;
                    }
                    bytes[i] = state[stateOff++];
                }
            }
        }

        private void DigestUpdate(ReadOnlySpan<byte> inSeed)
        {
            digest.BlockUpdate(inSeed);
        }

        private void DigestDoFinal(Span<byte> result)
        {
            digest.DoFinal(result);
        }
    }
}
