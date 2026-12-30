using System;

using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Prng
{
    partial class BasicEntropySourceProvider
    {

        private class BasicEntropySource
            :   IEntropySource
        {
            private readonly SecureRandom   _sr;
            private readonly bool           mPredictionResistant;
            private readonly int            mEntropySize;

            internal BasicEntropySource(SecureRandom secureRandom, bool predictionResistant, int entropySize)
            {
                if (secureRandom == null)
                    throw new ArgumentNullException(nameof(secureRandom));

                this._sr = secureRandom;
                this.mPredictionResistant = predictionResistant;
                this.mEntropySize = entropySize;
            }

            bool IEntropySource.IsPredictionResistant
            {
                get { return mPredictionResistant; }
            }

            byte[] IEntropySource.GetEntropy()
            {
                // TODO[FIPS] Not all SecureRandom implementations are considered valid entropy sources
                return SecureRandom.GetNextBytes(_sr, (mEntropySize + 7) / 8);
            }

            int IEntropySource.GetEntropy(Span<byte> output)
            {
                int length = System.Math.Min(output.Length, (mEntropySize + 7) / 8);
                _sr.NextBytes(output[..length]);
                return length;
            }

            int IEntropySource.EntropySize
            {
                get { return mEntropySize; }
            }
        }
    }
}
