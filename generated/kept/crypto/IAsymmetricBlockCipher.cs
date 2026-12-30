using System;

namespace Org.BouncyCastle.Crypto
{
	partial interface IAsymmetricBlockCipher
    {
		/// <summary>The name of the algorithm this cipher implements.</summary>
        string AlgorithmName  => throw new System.NotSupportedException();
    }
}
