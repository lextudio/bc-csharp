using System;

namespace Org.BouncyCastle.Crypto
{
    partial interface ISigner
    {
        /// <summary>The algorithm name.</summary>
        string AlgorithmName  => throw new System.NotSupportedException();

        /// <summary>Return the max signature size.</summary>
        int GetMaxSignatureSize() => throw new System.NotSupportedException();
    }
}
