using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto
{
    partial interface IDsa
    {
        /// <summary>The algorithm name.</summary>
		string AlgorithmName  => throw new System.NotSupportedException();

        /// <summary>The order of the group that the r, s values in signatures belong to.</summary>
        BigInteger Order  => throw new System.NotSupportedException();
    }
}
