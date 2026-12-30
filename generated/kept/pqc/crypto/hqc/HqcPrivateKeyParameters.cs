using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    partial class HqcPrivateKeyParameters
    {

        /// <summary>Returns a copy of the raw private key bytes, the 32-byte seedKEM.</summary>
        public byte[] GetPrivateKey() => Arrays.CopyBuffer(seed);
    }
}
