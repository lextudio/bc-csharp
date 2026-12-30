using System;
using System.Diagnostics;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class CtsBlockCipher
    {

        /// <inheritdoc/>
        public override int GetBlockSize() => blockSize;
    }
}
