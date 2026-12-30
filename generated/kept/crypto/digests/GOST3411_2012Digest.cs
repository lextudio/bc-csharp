using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Gost3411_2012Digest
: IDigest
    {

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            int lenM = 64 - bOff;

            // At this point it is certain that lenM is smaller than 64
            for (int i = 0; i != 64 - lenM; i++)
            {
                m[i] = 0;
            }

            m[63 - lenM] = 1;

            if (bOff != 64)
            {
                Array.Copy(block, bOff, m, 64 - lenM, lenM);
            }

            g_N(h, N, m);
            addMod512(N, lenM * 8);
            addMod512(Sigma, m);
            g_N(h, Zero, N);
            g_N(h, Zero, Sigma);

            reverse(h, tmp);

            tmp.CopyTo(output);

            Reset();
            return 64;
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            while (bOff != 64 && input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }
            while (input.Length >= 64)
            {
                input[..64].CopyTo(tmp.AsSpan());
                reverse(tmp, block);
                g_N(h, N, block);
                addMod512(N, 512);
                addMod512(Sigma, block);

                input = input[64..];
            }
            while (input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }
        }

        private void g_N(byte[] h, byte[] N, byte[] m)
        {
            Array.Copy(h, 0, tmp, 0, 64);

            Xor512(h, N);
            F(h);

            E(h, m);
            Xor512(h, tmp);
            Xor512(h, m);
        }

        private void addMod512(byte[] A, int num)
        {
            int c;
            c = (A[63] & 0xFF) + (num & 0xFF);
            A[63] = (byte)c;

            c = (A[62] & 0xFF) + ((num >> 8) & 0xFF) + (c >> 8);
            A[62] = (byte)c;

            for (int i = 61; (i >= 0) && (c > 0); --i)
            {
                c = (A[i] & 0xFF) + (c >> 8);
                A[i] = (byte)c;
            }
        }

        private void addMod512(byte[] A, byte[] B)
        {
            for (int c = 0, i = 63; i >= 0; --i)
            {
                c = (A[i] & 0xFF) + (B[i] & 0xFF) + (c >> 8);
                A[i] = (byte)c;
            }
        }

        private void reverse(byte[] src, byte[] dst)
        {
            int len = src.Length;
            for (int i = 0; i < len; i++)
            {
                dst[len - 1 - i] = src[i];
            }
        }


    }
}
