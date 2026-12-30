using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Math.Raw
{
    partial class Nat256
    {

        public static uint AddTo(ReadOnlySpan<uint> x, Span<uint> z, uint cIn)
        {
            ulong c = cIn;
            c += (ulong)x[0] + z[0];
            z[0] = (uint)c;
            c >>= 32;
            c += (ulong)x[1] + z[1];
            z[1] = (uint)c;
            c >>= 32;
            c += (ulong)x[2] + z[2];
            z[2] = (uint)c;
            c >>= 32;
            c += (ulong)x[3] + z[3];
            z[3] = (uint)c;
            c >>= 32;
            c += (ulong)x[4] + z[4];
            z[4] = (uint)c;
            c >>= 32;
            c += (ulong)x[5] + z[5];
            z[5] = (uint)c;
            c >>= 32;
            c += (ulong)x[6] + z[6];
            z[6] = (uint)c;
            c >>= 32;
            c += (ulong)x[7] + z[7];
            z[7] = (uint)c;
            c >>= 32;
            return (uint)c;
        }

        public static void Copy64(ReadOnlySpan<ulong> x, Span<ulong> z)
        {
            z[0] = x[0];
            z[1] = x[1];
            z[2] = x[2];
            z[3] = x[3];
        }

        public static bool Gte(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y)
        {
            for (int i = 7; i >= 0; --i)
            {
                uint x_i = x[i], y_i = y[i];
                if (x_i < y_i)
                    return false;
                if (x_i > y_i)
                    return true;
            }
            return true;
        }

        public static bool IsZero(ReadOnlySpan<uint> x)
        {
            for (int i = 0; i < 8; ++i)
            {
                if (x[i] != 0)
                    return false;
            }
            return true;
        }

        public static bool IsZero64(ReadOnlySpan<ulong> x)
        {
            for (int i = 0; i < 4; ++i)
            {
                if (x[i] != 0UL)
                    return false;
            }
            return true;
        }

        public static void Mul(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> zz)
        {
            ulong y_0 = y[0];
            ulong y_1 = y[1];
            ulong y_2 = y[2];
            ulong y_3 = y[3];
            ulong y_4 = y[4];
            ulong y_5 = y[5];
            ulong y_6 = y[6];
            ulong y_7 = y[7];

            {
                ulong c = 0, x_0 = x[0];
                c += x_0 * y_0;
                zz[0] = (uint)c;
                c >>= 32;
                c += x_0 * y_1;
                zz[1] = (uint)c;
                c >>= 32;
                c += x_0 * y_2;
                zz[2] = (uint)c;
                c >>= 32;
                c += x_0 * y_3;
                zz[3] = (uint)c;
                c >>= 32;
                c += x_0 * y_4;
                zz[4] = (uint)c;
                c >>= 32;
                c += x_0 * y_5;
                zz[5] = (uint)c;
                c >>= 32;
                c += x_0 * y_6;
                zz[6] = (uint)c;
                c >>= 32;
                c += x_0 * y_7;
                zz[7] = (uint)c;
                c >>= 32;
                zz[8] = (uint)c;
            }

            for (int i = 1; i < 8; ++i)
            {
                ulong c = 0, x_i = x[i];
                c += x_i * y_0 + zz[i + 0];
                zz[i + 0] = (uint)c;
                c >>= 32;
                c += x_i * y_1 + zz[i + 1];
                zz[i + 1] = (uint)c;
                c >>= 32;
                c += x_i * y_2 + zz[i + 2];
                zz[i + 2] = (uint)c;
                c >>= 32;
                c += x_i * y_3 + zz[i + 3];
                zz[i + 3] = (uint)c;
                c >>= 32;
                c += x_i * y_4 + zz[i + 4];
                zz[i + 4] = (uint)c;
                c >>= 32;
                c += x_i * y_5 + zz[i + 5];
                zz[i + 5] = (uint)c;
                c >>= 32;
                c += x_i * y_6 + zz[i + 6];
                zz[i + 6] = (uint)c;
                c >>= 32;
                c += x_i * y_7 + zz[i + 7];
                zz[i + 7] = (uint)c;
                c >>= 32;
                zz[i + 8] = (uint)c;
            }
        }

        public static void Mul128(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y128, Span<uint> zz)
        {
            ulong x_0 = x[0];
            ulong x_1 = x[1];
            ulong x_2 = x[2];
            ulong x_3 = x[3];
            ulong x_4 = x[4];
            ulong x_5 = x[5];
            ulong x_6 = x[6];
            ulong x_7 = x[7];

            {
                ulong c = 0, y_0 = y128[0];
                c += y_0 * x_0;
                zz[0] = (uint)c;
                c >>= 32;
                c += y_0 * x_1;
                zz[1] = (uint)c;
                c >>= 32;
                c += y_0 * x_2;
                zz[2] = (uint)c;
                c >>= 32;
                c += y_0 * x_3;
                zz[3] = (uint)c;
                c >>= 32;
                c += y_0 * x_4;
                zz[4] = (uint)c;
                c >>= 32;
                c += y_0 * x_5;
                zz[5] = (uint)c;
                c >>= 32;
                c += y_0 * x_6;
                zz[6] = (uint)c;
                c >>= 32;
                c += y_0 * x_7;
                zz[7] = (uint)c;
                c >>= 32;
                zz[8] = (uint)c;
            }

            for (int i = 1; i < 4; ++i)
            {
                ulong c = 0, y_i = y128[i];
                c += y_i * x_0 + zz[i + 0];
                zz[i + 0] = (uint)c;
                c >>= 32;
                c += y_i * x_1 + zz[i + 1];
                zz[i + 1] = (uint)c;
                c >>= 32;
                c += y_i * x_2 + zz[i + 2];
                zz[i + 2] = (uint)c;
                c >>= 32;
                c += y_i * x_3 + zz[i + 3];
                zz[i + 3] = (uint)c;
                c >>= 32;
                c += y_i * x_4 + zz[i + 4];
                zz[i + 4] = (uint)c;
                c >>= 32;
                c += y_i * x_5 + zz[i + 5];
                zz[i + 5] = (uint)c;
                c >>= 32;
                c += y_i * x_6 + zz[i + 6];
                zz[i + 6] = (uint)c;
                c >>= 32;
                c += y_i * x_7 + zz[i + 7];
                zz[i + 7] = (uint)c;
                c >>= 32;
                zz[i + 8] = (uint)c;
            }
        }

        public static uint MulAddTo(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> zz)
        {
            ulong y_0 = y[0];
            ulong y_1 = y[1];
            ulong y_2 = y[2];
            ulong y_3 = y[3];
            ulong y_4 = y[4];
            ulong y_5 = y[5];
            ulong y_6 = y[6];
            ulong y_7 = y[7];

            ulong zc = 0;
            for (int i = 0; i < 8; ++i)
            {
                ulong c = 0, x_i = x[i];
                c += x_i * y_0 + zz[i + 0];
                zz[i + 0] = (uint)c;
                c >>= 32;
                c += x_i * y_1 + zz[i + 1];
                zz[i + 1] = (uint)c;
                c >>= 32;
                c += x_i * y_2 + zz[i + 2];
                zz[i + 2] = (uint)c;
                c >>= 32;
                c += x_i * y_3 + zz[i + 3];
                zz[i + 3] = (uint)c;
                c >>= 32;
                c += x_i * y_4 + zz[i + 4];
                zz[i + 4] = (uint)c;
                c >>= 32;
                c += x_i * y_5 + zz[i + 5];
                zz[i + 5] = (uint)c;
                c >>= 32;
                c += x_i * y_6 + zz[i + 6];
                zz[i + 6] = (uint)c;
                c >>= 32;
                c += x_i * y_7 + zz[i + 7];
                zz[i + 7] = (uint)c;
                c >>= 32;

                zc += c + zz[i + 8];
                zz[i + 8] = (uint)zc;
                zc >>= 32;
            }
            return (uint)zc;
        }

        public static void Square(ReadOnlySpan<uint> x, Span<uint> zz)
        {
            ulong x_0 = x[0];
            ulong zz_1;

            uint c = 0, w;
            {
                int i = 7, j = 16;
                do
                {
                    ulong xVal = x[i--];
                    ulong p = xVal * xVal;
                    zz[--j] = (c << 31) | (uint)(p >> 33);
                    zz[--j] = (uint)(p >> 1);
                    c = (uint)p;
                }
                while (i > 0);

                {
                    ulong p = x_0 * x_0;
                    zz_1 = (ulong)(c << 31) | (p >> 33);
                    zz[0] = (uint)p;
                    c = (uint)(p >> 32) & 1;
                }
            }

            ulong x_1 = x[1];
            ulong zz_2 = zz[2];

            {
                zz_1 += x_1 * x_0;
                w = (uint)zz_1;
                zz[1] = (w << 1) | c;
                c = w >> 31;
                zz_2 += zz_1 >> 32;
            }

            ulong x_2 = x[2];
            ulong zz_3 = zz[3];
            ulong zz_4 = zz[4];
            {
                zz_2 += x_2 * x_0;
                w = (uint)zz_2;
                zz[2] = (w << 1) | c;
                c = w >> 31;
                zz_3 += (zz_2 >> 32) + x_2 * x_1;
                zz_4 += zz_3 >> 32;
                zz_3 &= M;
            }

            ulong x_3 = x[3];
            ulong zz_5 = zz[5] + (zz_4 >> 32); zz_4 &= M;
            ulong zz_6 = zz[6] + (zz_5 >> 32); zz_5 &= M;
            {
                zz_3 += x_3 * x_0;
                w = (uint)zz_3;
                zz[3] = (w << 1) | c;
                c = w >> 31;
                zz_4 += (zz_3 >> 32) + x_3 * x_1;
                zz_5 += (zz_4 >> 32) + x_3 * x_2;
                zz_4 &= M;
                zz_6 += zz_5 >> 32;
                zz_5 &= M;
            }

            ulong x_4 = x[4];
            ulong zz_7 = zz[7] + (zz_6 >> 32); zz_6 &= M;
            ulong zz_8 = zz[8] + (zz_7 >> 32); zz_7 &= M;
            {
                zz_4 += x_4 * x_0;
                w = (uint)zz_4;
                zz[4] = (w << 1) | c;
                c = w >> 31;
                zz_5 += (zz_4 >> 32) + x_4 * x_1;
                zz_6 += (zz_5 >> 32) + x_4 * x_2;
                zz_5 &= M;
                zz_7 += (zz_6 >> 32) + x_4 * x_3;
                zz_6 &= M;
                zz_8 += zz_7 >> 32;
                zz_7 &= M;
            }

            ulong x_5 = x[5];
            ulong zz_9 = zz[9] + (zz_8 >> 32); zz_8 &= M;
            ulong zz_10 = zz[10] + (zz_9 >> 32); zz_9 &= M;
            {
                zz_5 += x_5 * x_0;
                w = (uint)zz_5;
                zz[5] = (w << 1) | c;
                c = w >> 31;
                zz_6 += (zz_5 >> 32) + x_5 * x_1;
                zz_7 += (zz_6 >> 32) + x_5 * x_2;
                zz_6 &= M;
                zz_8 += (zz_7 >> 32) + x_5 * x_3;
                zz_7 &= M;
                zz_9 += (zz_8 >> 32) + x_5 * x_4;
                zz_8 &= M;
                zz_10 += zz_9 >> 32;
                zz_9 &= M;
            }

            ulong x_6 = x[6];
            ulong zz_11 = zz[11] + (zz_10 >> 32); zz_10 &= M;
            ulong zz_12 = zz[12] + (zz_11 >> 32); zz_11 &= M;
            {
                zz_6 += x_6 * x_0;
                w = (uint)zz_6;
                zz[6] = (w << 1) | c;
                c = w >> 31;
                zz_7 += (zz_6 >> 32) + x_6 * x_1;
                zz_8 += (zz_7 >> 32) + x_6 * x_2;
                zz_7 &= M;
                zz_9 += (zz_8 >> 32) + x_6 * x_3;
                zz_8 &= M;
                zz_10 += (zz_9 >> 32) + x_6 * x_4;
                zz_9 &= M;
                zz_11 += (zz_10 >> 32) + x_6 * x_5;
                zz_10 &= M;
                zz_12 += zz_11 >> 32;
                zz_11 &= M;
            }

            ulong x_7 = x[7];
            ulong zz_13 = zz[13] + (zz_12 >> 32); zz_12 &= M;
            ulong zz_14 = zz[14] + (zz_13 >> 32); zz_13 &= M;
            {
                zz_7 += x_7 * x_0;
                w = (uint)zz_7;
                zz[7] = (w << 1) | c;
                c = w >> 31;
                zz_8 += (zz_7 >> 32) + x_7 * x_1;
                zz_9 += (zz_8 >> 32) + x_7 * x_2;
                zz_10 += (zz_9 >> 32) + x_7 * x_3;
                zz_11 += (zz_10 >> 32) + x_7 * x_4;
                zz_12 += (zz_11 >> 32) + x_7 * x_5;
                zz_13 += (zz_12 >> 32) + x_7 * x_6;
                zz_14 += zz_13 >> 32;
            }

            w = (uint)zz_8;
            zz[8] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_9;
            zz[9] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_10;
            zz[10] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_11;
            zz[11] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_12;
            zz[12] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_13;
            zz[13] = (w << 1) | c;
            c = w >> 31;
            w = (uint)zz_14;
            zz[14] = (w << 1) | c;
            c = w >> 31;
            w = zz[15] + (uint)(zz_14 >> 32);
            zz[15] = (w << 1) | c;
        }

        public static int SubFrom(ReadOnlySpan<uint> x, Span<uint> z, int cIn)
        {
            long c = cIn;
            c += (long)z[0] - x[0];
            z[0] = (uint)c;
            c >>= 32;
            c += (long)z[1] - x[1];
            z[1] = (uint)c;
            c >>= 32;
            c += (long)z[2] - x[2];
            z[2] = (uint)c;
            c >>= 32;
            c += (long)z[3] - x[3];
            z[3] = (uint)c;
            c >>= 32;
            c += (long)z[4] - x[4];
            z[4] = (uint)c;
            c >>= 32;
            c += (long)z[5] - x[5];
            z[5] = (uint)c;
            c >>= 32;
            c += (long)z[6] - x[6];
            z[6] = (uint)c;
            c >>= 32;
            c += (long)z[7] - x[7];
            z[7] = (uint)c;
            c >>= 32;
            return (int)c;
        }

        public static void Xor(uint[] x, uint y, uint[] z)
        {
            Xor(x.AsSpan(), y, z.AsSpan());
        }

        public static void Xor(uint[] x, int xOff, uint y, uint[] z, int zOff)
        {
            Xor(x.AsSpan(xOff), y, z.AsSpan(zOff));
        }

        public static void Xor(ReadOnlySpan<uint> x, uint y, Span<uint> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y_ = Vector256.Create(y).AsByte();

                var Z0 = Avx2.Xor(X0, Y_);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y_ = Vector128.Create(y).AsByte();

                var Z0 = Sse2.Xor(X0, Y_);
                var Z1 = Sse2.Xor(X1, Y_);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            for (int i = 0; i < 8; ++i)
            {
                z[i] = x[i] ^ y;
            }
        }

        public static void Xor(uint[] x, uint[] y, uint[] z)
        {
            Xor(x.AsSpan(), y.AsSpan(), z.AsSpan());
        }

        public static void Xor(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff)
        {
            Xor(x.AsSpan(xOff), y.AsSpan(yOff), z.AsSpan(zOff));
        }

        public static void Xor(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Y = MemoryMarshal.AsBytes(y[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Y[0x00..0x20]);

                var Z0 = Avx2.Xor(X0, Y0);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Y = MemoryMarshal.AsBytes(y[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Y[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Y[0x10..0x20]);

                var Z0 = Sse2.Xor(X0, Y0);
                var Z1 = Sse2.Xor(X1, Y1);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            for (int i = 0; i < 8; ++i)
            {
                z[i] = x[i] ^ y[i];
            }
        }

        public static void Xor64(ulong[] x, ulong y, ulong[] z)
        {
            Xor64(x.AsSpan(), y, z.AsSpan());
        }

        public static void Xor64(ulong[] x, int xOff, ulong y, ulong[] z, int zOff)
        {
            Xor64(x.AsSpan(xOff), y, z.AsSpan(zOff));
        }

        public static void Xor64(ReadOnlySpan<ulong> x, ulong y, Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y_ = Vector256.Create(y).AsByte();

                var Z0 = Avx2.Xor(X0, Y_);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y_ = Vector128.Create(y).AsByte();

                var Z0 = Sse2.Xor(X0, Y_);
                var Z1 = Sse2.Xor(X1, Y_);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            z[0] = x[0] ^ y;
            z[1] = x[1] ^ y;
            z[2] = x[2] ^ y;
            z[3] = x[3] ^ y;
        }

        public static void Xor64(ulong[] x, ulong[] y, ulong[] z)
        {
            Xor64(x.AsSpan(), y.AsSpan(), z.AsSpan());
        }

        public static void Xor64(ulong[] x, int xOff, ulong[] y, int yOff, ulong[] z, int zOff)
        {
            Xor64(x.AsSpan(xOff), y.AsSpan(yOff), z.AsSpan(zOff));
        }

        public static void Xor64(ReadOnlySpan<ulong> x, ReadOnlySpan<ulong> y, Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Y = MemoryMarshal.AsBytes(y[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Y[0x00..0x20]);

                var Z0 = Avx2.Xor(X0, Y0);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Y = MemoryMarshal.AsBytes(y[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Y[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Y[0x10..0x20]);

                var Z0 = Sse2.Xor(X0, Y0);
                var Z1 = Sse2.Xor(X1, Y1);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            z[0] = x[0] ^ y[0];
            z[1] = x[1] ^ y[1];
            z[2] = x[2] ^ y[2];
            z[3] = x[3] ^ y[3];
        }

        public static void XorBothTo(uint[] x, uint[] y, uint[] z)
        {
            XorBothTo(x.AsSpan(), y.AsSpan(), z.AsSpan());
        }

        public static void XorBothTo(uint[] x, int xOff, uint[] y, int yOff, uint[] z, int zOff)
        {
            XorBothTo(x.AsSpan(xOff), y.AsSpan(yOff), z.AsSpan(zOff));
        }

        public static void XorBothTo(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Y = MemoryMarshal.AsBytes(y[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Y[0x00..0x20]);

                var Z0 = MemoryMarshal.Read<Vector256<byte>>(Z[0x00..0x20]);

                Z0 = Avx2.Xor(Z0, Avx2.Xor(X0, Y0));

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Y = MemoryMarshal.AsBytes(y[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Y[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Y[0x10..0x20]);

                var Z0 = MemoryMarshal.Read<Vector128<byte>>(Z[0x00..0x10]);
                var Z1 = MemoryMarshal.Read<Vector128<byte>>(Z[0x10..0x20]);

                Z0 = Sse2.Xor(Z0, Sse2.Xor(X0, Y0));
                Z1 = Sse2.Xor(Z1, Sse2.Xor(X1, Y1));

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            for (int i = 0; i < 8; i += 4)
            {
                z[i + 0] ^= x[i + 0] ^ y[i + 0];
                z[i + 1] ^= x[i + 1] ^ y[i + 1];
                z[i + 2] ^= x[i + 2] ^ y[i + 2];
                z[i + 3] ^= x[i + 3] ^ y[i + 3];
            }
        }

        public static void XorBothTo64(ulong[] x, ulong[] y, ulong[] z)
        {
            XorBothTo64(x.AsSpan(), y.AsSpan(), z.AsSpan());
        }

        public static void XorBothTo64(ulong[] x, int xOff, ulong[] y, int yOff, ulong[] z, int zOff)
        {
            XorBothTo64(x.AsSpan(xOff), y.AsSpan(yOff), z.AsSpan(zOff));
        }

        public static void XorBothTo64(ReadOnlySpan<ulong> x, ReadOnlySpan<ulong> y, Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Y = MemoryMarshal.AsBytes(y[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Y[0x00..0x20]);

                var Z0 = MemoryMarshal.Read<Vector256<byte>>(Z[0x00..0x20]);

                Z0 = Avx2.Xor(Z0, Avx2.Xor(X0, Y0));

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Y = MemoryMarshal.AsBytes(y[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Y[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Y[0x10..0x20]);

                var Z0 = MemoryMarshal.Read<Vector128<byte>>(Z[0x00..0x10]);
                var Z1 = MemoryMarshal.Read<Vector128<byte>>(Z[0x10..0x20]);

                Z0 = Sse2.Xor(Z0, Sse2.Xor(X0, Y0));
                Z1 = Sse2.Xor(Z1, Sse2.Xor(X1, Y1));

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            z[0] ^= x[0] ^ y[0];
            z[1] ^= x[1] ^ y[1];
            z[2] ^= x[2] ^ y[2];
            z[3] ^= x[3] ^ y[3];
        }

        public static void XorTo(uint[] x, uint[] z)
        {
            XorTo(x.AsSpan(), z.AsSpan());
        }

        public static void XorTo(uint[] x, int xOff, uint[] z, int zOff)
        {
            XorTo(x.AsSpan(xOff), z.AsSpan(zOff));
        }

        public static void XorTo(ReadOnlySpan<uint> x, Span<uint> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Z[0x00..0x20]);

                var Z0 = Avx2.Xor(X0, Y0);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..8]);
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Z[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Z[0x10..0x20]);

                var Z0 = Sse2.Xor(X0, Y0);
                var Z1 = Sse2.Xor(X1, Y1);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            for (int i = 0; i < 8; ++i)
            {
                z[i] ^= x[i];
            }
        }

        public static void XorTo64(ulong[] x, ulong[] z)
        {
            XorTo64(x.AsSpan(), z.AsSpan());
        }

        public static void XorTo64(ulong[] x, int xOff, ulong[] z, int zOff)
        {
            XorTo64(x.AsSpan(xOff), z.AsSpan(zOff));
        }

        public static void XorTo64(ReadOnlySpan<ulong> x, Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector256<byte>>(X[0x00..0x20]);

                var Y0 = MemoryMarshal.Read<Vector256<byte>>(Z[0x00..0x20]);

                var Z0 = Avx2.Xor(X0, Y0);

                MemoryMarshal.Write(Z[0x00..0x20], in Z0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var X = MemoryMarshal.AsBytes(x[..4]);
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var X0 = MemoryMarshal.Read<Vector128<byte>>(X[0x00..0x10]);
                var X1 = MemoryMarshal.Read<Vector128<byte>>(X[0x10..0x20]);

                var Y0 = MemoryMarshal.Read<Vector128<byte>>(Z[0x00..0x10]);
                var Y1 = MemoryMarshal.Read<Vector128<byte>>(Z[0x10..0x20]);

                var Z0 = Sse2.Xor(X0, Y0);
                var Z1 = Sse2.Xor(X1, Y1);

                MemoryMarshal.Write(Z[0x00..0x10], in Z0);
                MemoryMarshal.Write(Z[0x10..0x20], in Z1);
                return;
            }

            z[0] ^= x[0];
            z[1] ^= x[1];
            z[2] ^= x[2];
            z[3] ^= x[3];
        }

        public static void XorToEachOther(uint[] u, uint[] v)
        {
            XorToEachOther(u.AsSpan(), v.AsSpan());
        }

        public static void XorToEachOther(uint[] u, int uOff, uint[] v, int vOff)
        {
            XorToEachOther(u.AsSpan(uOff), v.AsSpan(vOff));
        }

        public static void XorToEachOther(Span<uint> u, Span<uint> v)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var U = MemoryMarshal.AsBytes(u[..8]);
                var V = MemoryMarshal.AsBytes(v[..8]);

                var U0 = MemoryMarshal.Read<Vector256<byte>>(U[0x00..0x20]);

                var V0 = MemoryMarshal.Read<Vector256<byte>>(V[0x00..0x20]);

                var T0 = Avx2.Xor(U0, V0);

                MemoryMarshal.Write(U[0x00..0x20], in T0);
                MemoryMarshal.Write(V[0x00..0x20], in T0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var U = MemoryMarshal.AsBytes(u[..8]);
                var V = MemoryMarshal.AsBytes(v[..8]);

                var U0 = MemoryMarshal.Read<Vector128<byte>>(U[0x00..0x10]);
                var U1 = MemoryMarshal.Read<Vector128<byte>>(U[0x10..0x20]);

                var V0 = MemoryMarshal.Read<Vector128<byte>>(V[0x00..0x10]);
                var V1 = MemoryMarshal.Read<Vector128<byte>>(V[0x10..0x20]);

                var T0 = Sse2.Xor(U0, V0);
                var T1 = Sse2.Xor(U1, V1);

                MemoryMarshal.Write(U[0x00..0x10], in T0);
                MemoryMarshal.Write(V[0x00..0x10], in T0);
                MemoryMarshal.Write(U[0x10..0x20], in T1);
                MemoryMarshal.Write(V[0x10..0x20], in T1);
                return;
            }

            for (int i = 0; i < 8; ++i)
            {
                uint t = u[i] ^ v[i];
                u[i] = t;
                v[i] = t;
            }
        }

        public static void XorToEachOther64(ulong[] u, ulong[] v)
        {
            XorToEachOther64(u.AsSpan(), v.AsSpan());
        }

        public static void XorToEachOther64(ulong[] u, int uOff, ulong[] v, int vOff)
        {
            XorToEachOther64(u.AsSpan(uOff), v.AsSpan(vOff));
        }

        public static void XorToEachOther64(Span<ulong> u, Span<ulong> v)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var U = MemoryMarshal.AsBytes(u[..4]);
                var V = MemoryMarshal.AsBytes(v[..4]);

                var U0 = MemoryMarshal.Read<Vector256<byte>>(U[0x00..0x20]);

                var V0 = MemoryMarshal.Read<Vector256<byte>>(V[0x00..0x20]);

                var T0 = Avx2.Xor(U0, V0);

                MemoryMarshal.Write(U[0x00..0x20], in T0);
                MemoryMarshal.Write(V[0x00..0x20], in T0);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var U = MemoryMarshal.AsBytes(u[..4]);
                var V = MemoryMarshal.AsBytes(v[..4]);

                var U0 = MemoryMarshal.Read<Vector128<byte>>(U[0x00..0x10]);
                var U1 = MemoryMarshal.Read<Vector128<byte>>(U[0x10..0x20]);

                var V0 = MemoryMarshal.Read<Vector128<byte>>(V[0x00..0x10]);
                var V1 = MemoryMarshal.Read<Vector128<byte>>(V[0x10..0x20]);

                var T0 = Sse2.Xor(U0, V0);
                var T1 = Sse2.Xor(U1, V1);

                MemoryMarshal.Write(U[0x00..0x10], in T0);
                MemoryMarshal.Write(V[0x00..0x10], in T0);
                MemoryMarshal.Write(U[0x10..0x20], in T1);
                MemoryMarshal.Write(V[0x10..0x20], in T1);
                return;
            }

            for (int i = 0; i < 4; ++i)
            {
                ulong t = u[i] ^ v[i];
                u[i] = t;
                v[i] = t;
            }
        }

        public static void Zero(uint[] z, int zOff)
        {
            Zero(z.AsSpan(zOff));
        }

        public static void Zero(Span<uint> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var Z_ = Vector256<byte>.Zero;

                MemoryMarshal.Write(Z[0x00..0x20], in Z_);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var Z = MemoryMarshal.AsBytes(z[..8]);

                var Z_ = Vector128<byte>.Zero;

                MemoryMarshal.Write(Z[0x00..0x10], in Z_);
                MemoryMarshal.Write(Z[0x10..0x20], in Z_);
                return;
            }

            z[..8].Fill(0U);
        }

        public static void Zero64(ulong[] z)
        {
            Zero64(z.AsSpan());
        }

        public static void Zero64(ulong[] z, int zOff)
        {
            Zero64(z.AsSpan(zOff));
        }

        public static void Zero64(Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Avx2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var Z_ = Vector256<byte>.Zero;

                MemoryMarshal.Write(Z[0x00..0x20], in Z_);
                return;
            }

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                var Z = MemoryMarshal.AsBytes(z[..4]);

                var Z_ = Vector128<byte>.Zero;

                MemoryMarshal.Write(Z[0x00..0x10], in Z_);
                MemoryMarshal.Write(Z[0x10..0x20], in Z_);
                return;
            }

            z[..4].Fill(0UL);
        }
    }
}
