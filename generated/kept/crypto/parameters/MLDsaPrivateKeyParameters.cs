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

        private static Format CheckFormat(Format preferredFormat, byte[] seed)
        {
            switch (preferredFormat)
            {
            case Format.EncodingOnly:
                break;
            case Format.SeedAndEncoding:
            case Format.SeedOnly:
            {
                if (seed == null)
                    throw new InvalidOperationException("no seed available");

                break;
            }
            default:
                throw new ArgumentException("invalid format", nameof(preferredFormat));
            }

            return preferredFormat;
        }
    }
}
