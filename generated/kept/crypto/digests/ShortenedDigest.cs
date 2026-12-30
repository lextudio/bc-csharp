using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class ShortenedDigest
: IDigest
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input) => baseDigest.BlockUpdate(input);

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            // Checked up front so that nothing can throw between filling the temporary and wiping it.
            Check.OutputLength(output, length, "output buffer too short");

            int baseDigestSize = baseDigest.GetDigestSize();
            Span<byte> tmp = baseDigestSize <= 128
                ? stackalloc byte[baseDigestSize]
                : new byte[baseDigestSize];

            baseDigest.DoFinal(tmp);

            tmp[..length].CopyTo(output);

            // The caller asked for a shortened digest, so don't leave the discarded part of it behind.
            Arrays.ZeroMemory(tmp);

            return length;
        }
    }
}
