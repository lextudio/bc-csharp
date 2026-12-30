using System;

using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Bcpg.Sig
{
    partial class IssuerKeyId
    {

        /// <summary>Return the key ID.</summary>
        public long GetKeyID() => FingerprintUtilities.ReadKeyID(Data, 0);
    }
}
