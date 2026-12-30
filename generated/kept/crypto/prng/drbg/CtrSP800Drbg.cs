using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Prng.Drbg
{
    partial class CtrSP800Drbg
    {

        /// <inheritdoc/>
        public void Reseed(ReadOnlySpan<byte> additionalInput)
        {
            CTR_DRBG_Reseed_algorithm(additionalInput);
        }
    }
}
