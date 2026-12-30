using System;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMOtsPublicKey
    {

        /// <summary>Return the i.</summary>
        public byte[] GetI() => Arrays.Clone(I_);

        /// <summary>Return the k.</summary>
        public byte[] GetK() => Arrays.Clone(K_);

        /// <summary>Gets the parameters.</summary>
        public LMOtsParameters Parameters => parameter;
    }
}
