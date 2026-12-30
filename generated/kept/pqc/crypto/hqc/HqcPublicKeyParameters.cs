using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    partial class HqcPublicKeyParameters
    {

        /// <summary>Returns a copy of the raw public key bytes.</summary>
        public byte[] GetPublicKey() => Arrays.CopyBuffer(pk);

        internal byte[] InternalPublicKey => pk;
    }
}
