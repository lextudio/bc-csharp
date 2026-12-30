using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class SeedDerive
    {

        /// <summary>Return the i.</summary>
        // TODO[api] Remove
        public byte[] GetI() => Arrays.Clone(I_);

        /// <summary>Return the master seed.</summary>
        // TODO[api] Remove
        public byte[] GetMasterSeed() => Arrays.Clone(masterSeed);

        /// <summary>Gets the master seed.</summary>
        [Obsolete("Use 'GetMasterSeed' instead")]
        public byte[] MasterSeed => masterSeed;
    }
}
