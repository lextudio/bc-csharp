using System;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Prehash
    {

        /// <inheritdoc/>
        public int GetByteLength() => throw new NotSupportedException();

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input) => buf.Write(input);

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            try
            {
                if (GetDigestSize() != buf.Count)
                    throw new InvalidOperationException("Incorrect prehash size");

                return buf.CopyTo(output);
            }
            finally
            {
                Reset();
            }
        }
    }
}
