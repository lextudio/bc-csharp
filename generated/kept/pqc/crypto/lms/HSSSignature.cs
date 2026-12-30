using System;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class HssSignature
    {

        /// <summary>Return the l minus 1.</summary>
        [Obsolete("Use 'LMinus1' instead")]
        public int GetLMinus1()
        {
            return lMinus1;
        }

        /// <summary>Return the signed pub keys.</summary>
        public LmsSignedPubKey[] GetSignedPubKeys() => (LmsSignedPubKey[])signedPubKey?.Clone();

        internal LmsSignedPubKey[] SignedPubKeys => signedPubKey;
    }
}
