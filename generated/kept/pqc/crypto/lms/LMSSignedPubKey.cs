using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsSignedPubKey
    {

        /// <summary>Return the public key.</summary>
        [Obsolete("Use 'PublicKey' instead")]
        public LmsPublicKeyParameters GetPublicKey() => publicKey;

        /// <summary>Return the signature.</summary>
        [Obsolete("Use 'Signature' instead")]
        public LmsSignature GetSignature() => signature;
    }
}
