using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Paddings
{
    partial class PaddedBufferedBlockCipher
    {

        /**
         * Create a buffered block cipher Pkcs7 padding
         *
         * @param cipher the underlying block cipher this buffering object wraps.
         */
        public PaddedBufferedBlockCipher(IBlockCipherMode cipherMode)
            : this(cipherMode, new Pkcs7Padding())
        {
        }
    }
}
