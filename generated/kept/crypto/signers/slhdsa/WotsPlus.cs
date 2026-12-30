using System;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa
{
    partial class WotsPlus
    {

        /// <summary>
        /// The chain lengths for message M: M in base w = 2^lgW (len1 digits), followed by its checksum in base w
        /// (the remaining len2 digits). FIPS 205 Algorithms 7 and 8 (lines 1 to 7), which must agree on these.
        /// </summary>
        internal static void ChainLengths(ReadOnlySpan<byte> M, int lgW, int len1, Span<uint> lengths)
        {
            int len2 = lengths.Length - len1;
            uint mask = (1U << lgW) - 1U;

            // The 'bits' loop reads bytes as needed, so lgW need not divide 8 (FIPS 205 Algorithm 4, base_2b).
            uint total = 0U, csum = 0U;
            int bits = 0, pos = 0;
            for (int i = 0; i < len1; ++i)
            {
                while (bits < lgW)
                {
                    total = (total << 8) | M[pos++];
                    bits += 8;
                }

                bits -= lgW;
                uint digit = (total >> bits) & mask;
                lengths[i] = digit;
                csum += mask - digit;
            }

            /*
             * FIPS 205 left-aligns csum in ceil(len2 * lgW / 8) bytes (a shift by (8 - ((len2 * lgW) mod 8)) mod 8)
             * and takes the first len2 base-w digits of those bytes. csum < w^len2, so they are just the len2
             * base-w digits of csum, most significant first.
             */
            for (int i = 0; i < len2; ++i)
            {
                lengths[len1 + i] = (csum >> (lgW * (len2 - 1 - i))) & mask;
            }
        }
    }
}
