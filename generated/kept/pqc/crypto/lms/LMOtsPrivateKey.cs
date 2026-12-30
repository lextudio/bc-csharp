using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMOtsPrivateKey
    {

        /// <summary>Return the i.</summary>
        // TODO[api] Remove
        public byte[] GetI() => Arrays.Clone(I_);

        /// <summary>Return the master secret.</summary>
        // TODO[api] Remove (see LmsPrivateKeyParameters.GetMasterSecret)
        [Obsolete("Use 'LmsPrivateKeyParameters.GetEncoded' instead")]
        public byte[] GetMasterSecret() => Arrays.Clone(masterSecret);

        /// <summary>Gets the parameters.</summary>
        public LMOtsParameters Parameters => parameter;

        /// <summary>Gets the master secret.</summary>
        [Obsolete("Use 'LmsPrivateKeyParameters.GetEncoded' instead")]
        public byte[] MasterSecret => masterSecret;
    }
}
