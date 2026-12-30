using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class DsaParametersGenerator
    {

        /// <summary>Hash an input.</summary>
        /// <param name="d">The digest to use.</param>
        /// <param name="input">The input.</param>
        /// <param name="output">The buffer to receive the hash.</param>
        protected static void Hash(IDigest d, byte[] input, byte[] output)
        {
            d.BlockUpdate(input, 0, input.Length);
            d.DoFinal(output, 0);
        }
    }
}
