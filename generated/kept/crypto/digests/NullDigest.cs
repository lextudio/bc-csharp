using System;
using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class NullDigest
    {

        /// <inheritdoc/>
        public int ByteLength {
        	get {
	            // TODO Is this okay?
	            return 0;
	        }
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            bOut.Write(input);
        }
    }
}
