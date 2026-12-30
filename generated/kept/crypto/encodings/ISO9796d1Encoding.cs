using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Encodings
{
    partial class ISO9796d1Encoding
    {
        private static readonly byte[] Shadows = { 14, 3, 5, 8, 9, 4, 2, 15, 0, 13, 11, 6, 7, 10, 12, 1 };
        private static readonly byte[] Inverse = { 8, 15, 6, 1, 5, 2, 11, 12, 3, 4, 13, 10, 14, 9, 0, 7 };

        /// <inheritdoc/>
        public string AlgorithmName => engine.AlgorithmName + "/ISO9796-1Padding";
    }
}
