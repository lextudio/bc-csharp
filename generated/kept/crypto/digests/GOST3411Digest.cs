using System;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Gost3411Digest
: IDigest
    {

        private static byte[][] MakeC()
        {
            byte[][] c = new byte[4][];
            for (int i = 0; i < 4; ++i)
            {
                c[i] = new byte[32];
            }
            return c;
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            while ((xBufOff != 0) && (input.Length > 0))
            {
                Update(input[0]);
                input = input[1..];
            }

            while (input.Length >= xBuf.Length)
            {
                input[..xBuf.Length].CopyTo(xBuf.AsSpan());

                sumByteArray(xBuf); // calc sum M
                processBlock(xBuf, 0);
                input = input[xBuf.Length..];
                byteCount += (uint)xBuf.Length;
            }

            // load in the remainder.
            while (input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }
        }

        private void fw(byte[] input)
        {
            cpyBytesToShort(input, wS);
            w_S[15] = (short)(wS[0] ^ wS[1] ^ wS[2] ^ wS[3] ^ wS[12] ^ wS[15]);
            Array.Copy(wS, 1, w_S, 0, 15);
            cpyShortToBytes(w_S, input);
        }

        private void processBlock(byte[] input, int inOff)
        {
            Array.Copy(input, inOff, M, 0, 32);

            //key step 1

            // H = h3 || h2 || h1 || h0
            // S = s3 || s2 || s1 || s0
            H.CopyTo(U, 0);
            M.CopyTo(V, 0);
            for (int j=0; j<32; j++)
            {
                W[j] = (byte)(U[j]^V[j]);
            }
            // Encrypt gost28147-ECB
            E(P(W), S, 0, H, 0); // s0 = EK0 [h0]

            //keys step 2,3,4
            for (int i=1; i<4; i++)
            {
                byte[] tmpA = A(U);
                for (int j=0; j<32; j++)
                {
                    U[j] = (byte)(tmpA[j] ^ C[i][j]);
                }
                V = A(A(V));
                for (int j=0; j<32; j++)
                {
                    W[j] = (byte)(U[j]^V[j]);
                }
                // Encrypt gost28147-ECB
                E(P(W), S, i * 8, H, i * 8); // si = EKi [hi]
            }

            // x(M, H) = y61(H^y(M^y12(S)))
            for(int n = 0; n < 12; n++)
            {
                fw(S);
            }
            for(int n = 0; n < 32; n++)
            {
                S[n] = (byte)(S[n] ^ M[n]);
            }

            fw(S);

            for(int n = 0; n < 32; n++)
            {
                S[n] = (byte)(H[n] ^ S[n]);
            }
            for(int n = 0; n < 61; n++)
            {
                fw(S);
            }
            Array.Copy(S, 0, H, 0, H.Length);
        }

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            Finish();

            H.CopyTo(output);

            Reset();

            return DIGEST_LENGTH;
        }

        //  256 bitsblock modul -> (Sum + a mod (2^256))
        private void sumByteArray(
            byte[] input)
        {
            int carry = 0;

            for (int i = 0; i != Sum.Length; i++)
            {
                int sum = (Sum[i] & 0xff) + (input[i] & 0xff) + carry;

                Sum[i] = (byte)sum;

                carry = sum >> 8;
            }
        }

        private static void cpyBytesToShort(byte[] S, short[] wS)
        {
            for(int i = 0; i < S.Length / 2; i++)
            {
                wS[i] = (short)(((S[i*2+1]<<8)&0xFF00)|(S[i*2]&0xFF));
            }
        }

        private static void cpyShortToBytes(short[] wS, byte[] S)
        {
            for(int i=0; i<S.Length/2; i++)
            {
                S[i*2 + 1] = (byte)(wS[i] >> 8);
                S[i*2] = (byte)wS[i];
            }
        }
    }

}
