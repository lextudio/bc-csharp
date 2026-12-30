using System;

namespace Org.BouncyCastle.Crypto
{
    partial interface IDerivationFunction
    {

        /// <summary>The message digest used as the basis for the function.</summary>
        IDigest Digest  => throw new System.NotSupportedException();
    }
}
