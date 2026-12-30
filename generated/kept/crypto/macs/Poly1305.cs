using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Macs
{
    partial class Poly1305
    {
        private const int BlockSize = 16;

        /// <summary>
        /// Initialises the raw Poly1305 MAC (no underlying cipher) with a 256 bit key, without
        /// allocating a <see cref="KeyParameter"/>.
        /// </summary>
        /// <param name="key">a 256 bit key complying to the Poly1305 key format.</param>
        public void Init(ReadOnlySpan<byte> key)
        {
            if (cipher != null)
                throw new InvalidOperationException("Poly1305 with a cipher requires an IV; use Init(ICipherParameters).");

            SetKey(key, nonce: null);

            Reset();
        }
    }
}
