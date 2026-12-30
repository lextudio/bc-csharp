using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial interface IDsaEncoding
    {

        /// <summary>Get the maximum size of the encoding of a signature.</summary>
        /// <param name="n">The order of the group that r, s belong to.</param>
        /// <returns>The maximum size in bytes.</returns>
        int GetMaxEncodingSize(BigInteger n) => throw new System.NotSupportedException();
    }
}
