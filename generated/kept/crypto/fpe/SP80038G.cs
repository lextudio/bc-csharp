using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Fpe
{
    partial class SP80038G
    {
        /// <summary>The name of the property that disables all FPE algorithms.</summary>
        [Obsolete("Use 'Properties.FpeDisable' instead")]
        public static readonly string FpeDisableProperty = Properties.FpeDisable;
        /// <summary>The name of the property that disables the FF1 algorithm.</summary>
        [Obsolete("Use 'Properties.FpeDisableFf1' instead")]
        public static readonly string FpeDisableFf1Property = Properties.FpeDisableFf1;

        internal static ushort[] DecryptFF1w(IBlockCipher cipher, int radix, byte[] tweak, ushort[] buf, int off, int len)
        {
            CheckArgs(cipher, true, radix, buf, off, len);

            // Algorithm 8
            int n = len;
            int u = n / 2, v = n - u;

            ushort[] A = new ushort[u];
            ushort[] B = new ushort[v];

            Array.Copy(buf, off, A, 0, u);
            Array.Copy(buf, off + u, B, 0, v);

            return DecFF1(cipher, radix, tweak, n, u, v, A, B);
        }

        private static ushort[] DecFF1(IBlockCipher cipher, int radix, byte[] T, int n, int u, int v, ushort[] A, ushort[] B)
        {
            int t = T.Length;
            int b = CalculateB_FF1(radix, v);
            int d = (b + 7) & ~3;

            byte[] P = CalculateP_FF1(radix, (byte)u, n, t);

            BigInteger bigRadix = BigInteger.ValueOf(radix);
            BigInteger[] modUV = CalculateModUV(bigRadix, u, v);

            int m = u;

            for (int i = 9; i >= 0; --i)
            {
                // i. - iv.
                BigInteger y = CalculateY_FF1(cipher, bigRadix, T, b, d, i, P, A);

                // v.
                m = n - m;
                BigInteger modulus = modUV[i & 1];

                // vi.
                BigInteger c = Num(bigRadix, B).Subtract(y).Mod(modulus);

                // vii. - ix.
                ushort[] C = B;
                B = A;
                A = C;
                Str(bigRadix, c, m, C, 0);
            }

            return Arrays.Concatenate(A, B);
        }

        internal static ushort[] DecryptFF3_1w(IBlockCipher cipher, int radix, byte[] tweak56, ushort[] buf, int off, int len)
        {
            CheckArgs(cipher, false, radix, buf, off, len);

            if (tweak56.Length != 7)
                throw new ArgumentException("tweak should be 56 bits");

            byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);

            return ImplDecryptFF3w(cipher, radix, tweak64, buf, off, len);
        }

        internal static ushort[] EncryptFF1w(IBlockCipher cipher, int radix, byte[] tweak, ushort[] buf, int off, int len)
        {
            CheckArgs(cipher, true, radix, buf, off, len);

            // Algorithm 7
            int n = len;
            int u = n / 2, v = n - u;

            ushort[] A = new ushort[u];
            ushort[] B = new ushort[v];

            Array.Copy(buf, off, A, 0, u);
            Array.Copy(buf, off + u, B, 0, v);

            return EncFF1(cipher, radix, tweak, n, u, v, A, B);
        }

        private static ushort[] EncFF1(IBlockCipher cipher, int radix, byte[] T, int n, int u, int v, ushort[] A, ushort[] B)
        {
            int t = T.Length;

            int b = CalculateB_FF1(radix, v);
            int d = (b + 7) & ~3;

            byte[] P = CalculateP_FF1(radix, (byte)u, n, t);

            BigInteger bigRadix = BigInteger.ValueOf(radix);
            BigInteger[] modUV = CalculateModUV(bigRadix, u, v);

            int m = v;

            for (int i = 0; i < 10; ++i)
            {
                // i. - iv.
                BigInteger y = CalculateY_FF1(cipher, bigRadix, T, b, d, i, P, B);

                // v.
                m = n - m;
                BigInteger modulus = modUV[i & 1];

                // vi.
                BigInteger c = Num(bigRadix, A).Add(y).Mod(modulus);

                // vii. - ix.
                ushort[] C = A;
                A = B;
                B = C;
                Str(bigRadix, c, m, C, 0);
            }

            return Arrays.Concatenate(A, B);
        }

        internal static ushort[] EncryptFF3w(IBlockCipher cipher, int radix, byte[] tweak64, ushort[] buf, int off, int len)
        {
            CheckArgs(cipher, false, radix, buf, off, len);

            if (tweak64.Length != 8)
                throw new ArgumentException();

            return ImplEncryptFF3w(cipher, radix, tweak64, buf, off, len);
        }

        internal static ushort[] EncryptFF3_1w(IBlockCipher cipher, int radix, byte[] tweak56, ushort[] buf, int off, int len)
        {
            CheckArgs(cipher, false, radix, buf, off, len);

            if (tweak56.Length != 7)
                throw new ArgumentException("tweak should be 56 bits");

            byte[] tweak64 = CalculateTweak64_FF3_1(tweak56);

            return EncryptFF3w(cipher, radix, tweak64, buf, off, len);
        }

        private static BigInteger CalculateY_FF1(IBlockCipher cipher, BigInteger bigRadix, byte[] T, int b, int d,
            int round, byte[] P, ushort[] AB)
        {
            int t = T.Length;

            // i.
            int zeroes = -(t + b + 1) & 15;
            byte[] Q = new byte[t + zeroes + 1 + b];
            Array.Copy(T, 0, Q, 0, t);
            Q[t + zeroes] = (byte)round;

            BigInteger numAB = Num(bigRadix, AB);
            BigIntegers.AsUnsignedByteArray(numAB, Q, Q.Length - b, b);

            // ii.
            byte[] R = Prf(cipher, Arrays.Concatenate(P, Q));

            // iii.
            byte[] sBlocks = R;
            if (d > BLOCK_SIZE)
            {
                int sBlocksLen = (d + BLOCK_SIZE - 1) / BLOCK_SIZE;
                sBlocks = new byte[sBlocksLen * BLOCK_SIZE];

                uint j0 = Pack.BE_To_UInt32(R, BLOCK_SIZE - 4);
                Array.Copy(R, 0, sBlocks, 0, BLOCK_SIZE);

                for (uint j = 1; j < sBlocksLen; ++j)
                {
                    int sOff = (int)(j * BLOCK_SIZE);

                    Array.Copy(R, 0, sBlocks, sOff, BLOCK_SIZE - 4);
                    Pack.UInt32_To_BE(j0 ^ j, sBlocks, sOff + BLOCK_SIZE - 4);

                    cipher.ProcessBlock(sBlocks, sOff, sBlocks, sOff);
                }
            }

            // iv.
            return new BigInteger(1, sBlocks, 0, d);
        }

        private static BigInteger CalculateY_FF3(IBlockCipher cipher, BigInteger bigRadix, byte[] T, int wOff,
            uint round, ushort[] AB)
        {
            // ii.
            byte[] P = new byte[BLOCK_SIZE];
            Pack.UInt32_To_BE(Pack.BE_To_UInt32(T, wOff) ^ round, P, 0);

            BigInteger numAB = Num(bigRadix, AB);
            BigIntegers.AsUnsignedByteArray(numAB, P, 4, BLOCK_SIZE - 4);

            // iii.
            Array.Reverse(P);
            cipher.ProcessBlock(P, 0, P, 0);
            byte[] S = P;

            // iv.
            return new BigInteger(1, S, bigEndian: false);
        }

        private static void CheckArgs(IBlockCipher cipher, bool isFF1, int radix, ushort[] buf, int off, int len)
        {
            CheckCipher(cipher);
            if (radix < 2 || radix > (1 << 16))
                throw new ArgumentException();

            CheckData(isFF1, radix, buf, off, len);
        }

        private static void CheckData(bool isFF1, int radix, ushort[] buf, int off, int len)
        {
            CheckLength(isFF1, radix, len);
            for (int i = 0; i < len; ++i)
            {
                int b = buf[off + i] & 0xFFFF;
                if (b >= radix)
                    throw new ArgumentException("input data outside of radix");
            }
        }

        private static ushort[] ImplDecryptFF3w(IBlockCipher cipher, int radix, byte[] tweak64, ushort[] buf, int off, int len)
        {
            // Algorithm 10
            byte[] T = tweak64;
            int n = len;
            int v = n / 2, u = n - v;

            ushort[] A = new ushort[u];
            ushort[] B = new ushort[v];

            Array.Copy(buf, off, A, 0, u);
            Array.Copy(buf, off + u, B, 0, v);

            return DecFF3_1(cipher, radix, T, n, v, u, A, B);
        }

        private static ushort[] DecFF3_1(IBlockCipher cipher, int radix, byte[] T, int n, int v, int u, ushort[] A, ushort[] B)
        {
            BigInteger bigRadix = BigInteger.ValueOf(radix);
            BigInteger[] modVU = CalculateModUV(bigRadix, v, u);

            int m = u;

            // Note we keep A, B in reverse order throughout
            Array.Reverse(A);
            Array.Reverse(B);

            for (int i = 7; i >= 0; --i)
            {
                // i.
                m = n - m;
                BigInteger modulus = modVU[1 - (i & 1)];
                int wOff = 4 - ((i & 1) * 4);

                // ii. - iv.
                BigInteger y = CalculateY_FF3(cipher, bigRadix, T, wOff, (uint)i, A);

                // v.
                BigInteger c = Num(bigRadix, B).Subtract(y).Mod(modulus);

                // vi. - viii.
                ushort[] C = B;
                B = A;
                A = C;
                Str(bigRadix, c, m, C, 0);
            }

            Array.Reverse(A);
            Array.Reverse(B);

            return Arrays.Concatenate(A, B);
        }

        private static ushort[] ImplEncryptFF3w(IBlockCipher cipher, int radix, byte[] tweak64, ushort[] buf, int off, int len)
        {
            // Algorithm 9
            byte[] T = tweak64;
            int n = len;
            int v = n / 2, u = n - v;

            ushort[] A = new ushort[u];
            ushort[] B = new ushort[v];

            Array.Copy(buf, off, A, 0, u);
            Array.Copy(buf, off + u, B, 0, v);

            return EncFF3_1(cipher, radix, T, n, v, u, A, B);
        }

        private static ushort[] EncFF3_1(IBlockCipher cipher, int radix, byte[] t, int n, int v, int u, ushort[] a, ushort[] b)
        {
            BigInteger bigRadix = BigInteger.ValueOf(radix);
            BigInteger[] modVU = CalculateModUV(bigRadix, v, u);

            int m = v;

            // Note we keep A, B in reverse order throughout
            Array.Reverse(a);
            Array.Reverse(b);

            for (uint i = 0; i < 8; ++i)
            {
                // i.
                m = n - m;
                BigInteger modulus = modVU[1 - (i & 1)];
                int wOff = 4 - (int)((i & 1) * 4);

                // ii. - iv.
                BigInteger y = CalculateY_FF3(cipher, bigRadix, t, wOff, i, b);

                // v.
                BigInteger c = Num(bigRadix, a).Add(y).Mod(modulus);

                // vi. - viii.
                ushort[] C = a;
                a = b;
                b = C;
                Str(bigRadix, c, m, C, 0);
            }

            Array.Reverse(a);
            Array.Reverse(b);

            return Arrays.Concatenate(a, b);
        }

        private static BigInteger Num(BigInteger R, ushort[] x)
        {
            BigInteger result = BigInteger.Zero;
            for (int i = 0; i < x.Length; ++i)
            {
                result = result.Multiply(R).Add(BigInteger.ValueOf(x[i] & 0xFFFF));
            }
            return result;
        }

        private static void Str(BigInteger R, BigInteger x, int m, ushort[] output, int off)
        {
            if (x.SignValue < 0)
                throw new ArgumentException();

            for (int i = 1; i <= m; ++i)
            {
                BigInteger[] qr = x.DivideAndRemainder(R);
                output[off + m - i] = (ushort)qr[1].IntValue;
                x = qr[0];
            }
            if (x.SignValue != 0)
                throw new ArgumentException();
        }

        private static byte[] ToByte(ushort[] buf)
        {
            byte[] s = new byte[buf.Length];

            for (int i = 0; i != s.Length; i++)
            {
                s[i] = (byte)buf[i];
            }

            return s;
        }
    }
}
