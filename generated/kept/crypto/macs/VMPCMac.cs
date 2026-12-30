using System;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Macs
{
    partial class VmpcMac
    {

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            // Execute the Post-Processing Phase
            for (int r = 1; r < 25; r++)
            {
                s = P[(s + P[n & 0xFF]) & 0xFF];

                x4 = P[(x4 + x3 + r) & 0xFF];
                x3 = P[(x3 + x2 + r) & 0xFF];
                x2 = P[(x2 + x1 + r) & 0xFF];
                x1 = P[(x1 + s + r) & 0xFF];
                T[g & 0x1F] = (byte)(T[g & 0x1F] ^ x1);
                T[(g + 1) & 0x1F] = (byte)(T[(g + 1) & 0x1F] ^ x2);
                T[(g + 2) & 0x1F] = (byte)(T[(g + 2) & 0x1F] ^ x3);
                T[(g + 3) & 0x1F] = (byte)(T[(g + 3) & 0x1F] ^ x4);
                g = (byte)((g + 4) & 0x1F);

                byte temp = P[n & 0xFF];
                P[n & 0xFF] = P[s & 0xFF];
                P[s & 0xFF] = temp;
                n = (byte)((n + 1) & 0xFF);
            }

            // Input T to the IV-phase of the VMPC KSA
            for (int m = 0; m < 768; m++)
            {
                s = P[(s + P[m & 0xFF] + T[m & 0x1F]) & 0xFF];
                byte temp = P[m & 0xFF];
                P[m & 0xFF] = P[s & 0xFF];
                P[s & 0xFF] = temp;
            }

            // Store 20 new outputs of the VMPC Stream Cipher input table M
            byte[] M = new byte[20];
            for (int i = 0; i < 20; i++)
            {
                s = P[(s + P[i & 0xFF]) & 0xFF];
                M[i] = P[(P[(P[s & 0xFF]) & 0xFF] + 1) & 0xFF];

                byte temp = P[i & 0xFF];
                P[i & 0xFF] = P[s & 0xFF];
                P[s & 0xFF] = temp;
            }

            M.CopyTo(output);
            Reset();

            return M.Length;
        }

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            for (int i = 0; i < input.Length; i++)
            {
                byte pn = P[n];
                s = P[(s + pn) & 0xFF];
                byte ps = P[s];
                byte c = (byte)(input[i] ^ P[(P[ps] + 1) & 0xFF]);

                x4 = P[(x4 + x3) & 0xFF];
                x3 = P[(x3 + x2) & 0xFF];
                x2 = P[(x2 + x1) & 0xFF];
                x1 = P[(x1 + s + c) & 0xFF];
                T[g & 0x1F] = (byte)(T[g & 0x1F] ^ x1);
                T[(g + 1) & 0x1F] = (byte)(T[(g + 1) & 0x1F] ^ x2);
                T[(g + 2) & 0x1F] = (byte)(T[(g + 2) & 0x1F] ^ x3);
                T[(g + 3) & 0x1F] = (byte)(T[(g + 3) & 0x1F] ^ x4);
                g = (byte)((g + 4) & 0x1F);

                P[n] = ps;
                P[s] = pn;
                n = (byte)(n + 1);
            }
        }
    }
}
