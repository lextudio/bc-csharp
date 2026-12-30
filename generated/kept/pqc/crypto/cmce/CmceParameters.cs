using System;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Pqc.Crypto.Cmce
{
    partial class CmceParameters
: ICipherParameters
    {

        /// <summary>The default session key size, in bits.</summary>
        public int DefaultKeySize => defaultKeySize;
    }
}
