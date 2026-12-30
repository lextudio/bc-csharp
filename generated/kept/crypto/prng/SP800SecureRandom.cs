using System;

using Org.BouncyCastle.Crypto.Prng.Drbg;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Prng
{
    partial class SP800SecureRandom
    {

        /// <inheritdoc/>
        public override void NextBytes(byte[] buf, int off, int len)
        {
            Arrays.ValidateSegment(buf, off, len);

            NextBytes(buf.AsSpan(off, len));
        }
    }
}
