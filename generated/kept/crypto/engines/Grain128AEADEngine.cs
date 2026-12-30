using System;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class Grain128AeadEngine
: IAeadCipher
    {

        /// <summary>Process a single byte of input.</summary>
        /// <param name="input">The byte to process.</param>
        /// <returns>The output byte.</returns>
        // TODO[api] Remove ASAP
        [Obsolete("Incompatible with the AEAD API; throws NotImplementedException")]
        public byte ReturnByte(byte input) => throw new NotImplementedException();
    }
}
