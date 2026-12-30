using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Signers.MLDsa;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class MLDsaPrivateKeyParameters
    {

        /*
         * RFC 9881 8.1. [..] the seed format is RECOMMENDED for storage efficiency.
         */
        /// <summary>Default <see cref="Format"/> applied when a key is constructed from a seed.</summary>
        public static readonly Format DefaultFormat = Format.SeedOnly;

        internal byte[] Seed => seed;
    }
}
