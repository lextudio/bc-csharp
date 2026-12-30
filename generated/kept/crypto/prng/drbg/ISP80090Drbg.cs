using System;

namespace Org.BouncyCastle.Crypto.Prng.Drbg
{
    partial interface ISP80090Drbg
    {

        /**
         * Populate a passed in array with random data.
         *
         * @param output output array for generated bits.
         * @param additionalInput additional input to be added to the DRBG in this step.
         * @param predictionResistant true if a reseed should be forced, false otherwise.
         *
         * @return number of bits generated, -1 if a reseed required.
         */
        int Generate(byte[] output, int outputOff, int outputLen, byte[] additionalInput, bool predictionResistant) => throw new System.NotSupportedException();
    }
}
