using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Math.EC.Rfc7748
{
    partial class X448Field
    {

        /// <summary>Calculate z = x + y.</summary>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="z">The result.</param>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Add(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z)
        {
            int i = 0;
            // NOTE: The span-based Vector<T> constructors and CopyTo are unavailable to .NET Standard targets.
            if (Vector.IsHardwareAccelerated)
            {
                int limit = Size - Vector<uint>.Count;
                while (i <= limit)
                {
                    var vx = new Vector<uint>(x[i..]);
                    var vy = new Vector<uint>(y[i..]);
                    (vx + vy).CopyTo(z[i..]);
                    i += Vector<uint>.Count;
                }
            }
            {
                while (i < Size)
                {
                    z[i] = x[i] + y[i];
                    ++i;
                }
            }
        }

        /// <summary>
        /// Conditionally copy a value: copy x to z if the condition is -1 (all bits set), leave z unchanged if 0.
        /// </summary>
        /// <param name="cond">-1 (all bits set) to copy, or 0 to leave z unchanged. No other value is valid.</param>
        /// <param name="x">The source.</param>
        /// <param name="z">The destination.</param>
        public static void CMov(int cond, ReadOnlySpan<uint> x, Span<uint> z)
        {
            Debug.Assert(0 == cond || -1 == cond);

            uint MASK = (uint)cond;

            for (int i = 0; i < Size; ++i)
            {
                uint z_i = z[i], diff = z_i ^ x[i];
                z_i ^= (diff & MASK);
                z[i] = z_i;
            }
        }

        /// <summary>Copy a value.</summary>
        /// <param name="x">The source.</param>
        /// <param name="z">The destination.</param>
        public static void Copy(ReadOnlySpan<uint> x, Span<uint> z)
        {
            x[..Size].CopyTo(z);
        }

        /// <summary>Decode a field element from its encoding.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [Obsolete("Use 'Decode448' instead")]
        public static void Decode(ReadOnlySpan<byte> x, Span<uint> z) => Decode448(x, z);

        /// <summary>Decode a field element from its encoding.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        [Obsolete("Use 'Decode448' instead")]
        public static void Decode(ReadOnlySpan<uint> x, Span<uint> z) => Decode448(x, z);

        private static void Decode224(uint[] x, int xOff, uint[] z, int zOff)
        {
            uint x0 = x[xOff + 0], x1 = x[xOff + 1], x2 = x[xOff + 2], x3 = x[xOff + 3];
            uint x4 = x[xOff + 4], x5 = x[xOff + 5], x6 = x[xOff + 6];

            z[zOff + 0] = x0 & M28;
            z[zOff + 1] = (x0 >> 28 | x1 <<  4) & M28;
            z[zOff + 2] = (x1 >> 24 | x2 <<  8) & M28;
            z[zOff + 3] = (x2 >> 20 | x3 << 12) & M28;
            z[zOff + 4] = (x3 >> 16 | x4 << 16) & M28;
            z[zOff + 5] = (x4 >> 12 | x5 << 20) & M28;
            z[zOff + 6] = (x5 >>  8 | x6 << 24) & M28;
            z[zOff + 7] = x6 >> 4;
        }

        private static void Decode224(ReadOnlySpan<uint> x, Span<uint> z)
        {
            uint x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3];
            uint x4 = x[4], x5 = x[5], x6 = x[6];

            z[0] = x0 & M28;
            z[1] = (x0 >> 28 | x1 <<  4) & M28;
            z[2] = (x1 >> 24 | x2 <<  8) & M28;
            z[3] = (x2 >> 20 | x3 << 12) & M28;
            z[4] = (x3 >> 16 | x4 << 16) & M28;
            z[5] = (x4 >> 12 | x5 << 20) & M28;
            z[6] = (x5 >>  8 | x6 << 24) & M28;
            z[7] = x6 >> 4;
        }

        private static uint Decode24(ReadOnlySpan<byte> bs)
        {
            uint n = bs[0];
            n |= (uint)bs[1] << 8;
            n |= (uint)bs[2] << 16;
            return n;
        }

        internal static uint Decode32(ReadOnlySpan<byte> bs) => BinaryPrimitives.ReadUInt32LittleEndian(bs);

        /// <summary>Decode a field element from its encoding.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        public static void Decode448(ReadOnlySpan<byte> x, Span<uint> z)
        {
            Decode56(x, z);
            Decode56(x[7..], z[2..]);
            Decode56(x[14..], z[4..]);
            Decode56(x[21..], z[6..]);
            Decode56(x[28..], z[8..]);
            Decode56(x[35..], z[10..]);
            Decode56(x[42..], z[12..]);
            Decode56(x[49..], z[14..]);
        }

        /// <summary>Decode a field element from its encoding.</summary>
        /// <param name="x">The encoding.</param>
        /// <param name="z">The field element.</param>
        public static void Decode448(ReadOnlySpan<uint> x, Span<uint> z)
        {
            Decode224(x, z);
            Decode224(x[7..], z[8..]);
        }

        private static void Decode56(ReadOnlySpan<byte> bs, Span<uint> z)
        {
            uint lo = Decode32(bs);
            uint hi = Decode24(bs[4..]);
            z[0] = lo & M28;
            z[1] = (lo >> 28) | (hi << 4);
        }

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        public static void Encode(ReadOnlySpan<uint> x, Span<uint> z)
        {
            Encode224(x, z);
            Encode224(x[8..], z[7..]);
        }

        /// <summary>Encode a field element.</summary>
        /// <param name="x">The field element.</param>
        /// <param name="z">The buffer to receive the encoding.</param>
        public static void Encode(ReadOnlySpan<uint> x, Span<byte> z)
        {
            Encode56(x, z);
            Encode56(x[2..], z[7..]);
            Encode56(x[4..], z[14..]);
            Encode56(x[6..], z[21..]);
            Encode56(x[8..], z[28..]);
            Encode56(x[10..], z[35..]);
            Encode56(x[12..], z[42..]);
            Encode56(x[14..], z[49..]);
        }

        private static void Encode224(uint[] x, int xOff, uint[] z, int zOff)
        {
            uint x0 = x[xOff + 0], x1 = x[xOff + 1], x2 = x[xOff + 2], x3 = x[xOff + 3];
            uint x4 = x[xOff + 4], x5 = x[xOff + 5], x6 = x[xOff + 6], x7 = x[xOff + 7];

            z[zOff + 0] =  x0        | (x1 << 28);
            z[zOff + 1] = (x1 >>  4) | (x2 << 24);
            z[zOff + 2] = (x2 >>  8) | (x3 << 20);
            z[zOff + 3] = (x3 >> 12) | (x4 << 16);
            z[zOff + 4] = (x4 >> 16) | (x5 << 12);
            z[zOff + 5] = (x5 >> 20) | (x6 <<  8);
            z[zOff + 6] = (x6 >> 24) | (x7 <<  4);
        }

        private static void Encode224(ReadOnlySpan<uint> x, Span<uint> z)
        {
            uint x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3];
            uint x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7];

            z[0] =  x0        | (x1 << 28);
            z[1] = (x1 >>  4) | (x2 << 24);
            z[2] = (x2 >>  8) | (x3 << 20);
            z[3] = (x3 >> 12) | (x4 << 16);
            z[4] = (x4 >> 16) | (x5 << 12);
            z[5] = (x5 >> 20) | (x6 <<  8);
            z[6] = (x6 >> 24) | (x7 <<  4);
        }

        private static void Encode24(uint n, byte[] bs, int off)
        {
            bs[  off] = (byte)(n      );
            bs[++off] = (byte)(n >>  8);
            bs[++off] = (byte)(n >> 16);
        }

        private static void Encode24(uint n, Span<byte> bs)
        {
            bs[0] = (byte)(n      );
            bs[1] = (byte)(n >>  8);
            bs[2] = (byte)(n >> 16);
        }

        private static void Encode32(uint n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bs.AsSpan(off), n);
        }

        private static void Encode32(uint n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bs, n);
        }

        private static void Encode56(uint[] x, int xOff, byte[] bs, int off)
        {
            uint lo = x[xOff], hi = x[xOff + 1];
            Encode32(lo | (hi << 28), bs, off);
            Encode24(hi >> 4, bs, off + 4);
        }

        private static void Encode56(ReadOnlySpan<uint> x, Span<byte> bs)
        {
            uint lo = x[0], hi = x[1];
            Encode32(lo | (hi << 28), bs);
            Encode24(hi >> 4, bs[4..]);
        }

        /// <summary>Reduce a value to its canonical form, in place.</summary>
        /// <param name="z">The value, which is updated.</param>
        public static void Normalize(Span<uint> z)
        {
            //int x = (z[15] >> (28 - 1)) & 1;
            Reduce(z, 1);
            Reduce(z, -1);
            Debug.Assert(z[15] >> 28 == 0U);
        }

        private static void PowPm3d4(uint[] x, uint[] z)
        {
            // z = x^((p-3)/4) = x^(2^446 - 2^222 - 1)
            // (223 1s) (1 0s) (222 1s)
            // Addition chain: 1 2 3 6 9 18 19 37 74 111 [222] [223]
            uint[] x2 = Create();   Sqr(x, x2);             Mul(x, x2, x2);
            uint[] x3 = Create();   Sqr(x2, x3);            Mul(x, x3, x3);
            uint[] x6 = Create();   Sqr(x3, 3, x6);         Mul(x3, x6, x6);
            uint[] x9 = Create();   Sqr(x6, 3, x9);         Mul(x3, x9, x9);
            uint[] x18 = Create();  Sqr(x9, 9, x18);        Mul(x9, x18, x18);
            uint[] x19 = Create();  Sqr(x18, x19);          Mul(x, x19, x19);
            uint[] x37 = Create();  Sqr(x19, 18, x37);      Mul(x18, x37, x37);
            uint[] x74 = Create();  Sqr(x37, 37, x74);      Mul(x37, x74, x74);
            uint[] x111 = Create(); Sqr(x74, 37, x111);     Mul(x37, x111, x111);
            uint[] x222 = Create(); Sqr(x111, 111, x222);   Mul(x111, x222, x222);
            uint[] x223 = Create(); Sqr(x222, x223);        Mul(x, x223, x223);

            uint[] t = Create();
            Sqr(x223, 223, t);
            Mul(t, x222, z);
        }

        private static void Reduce(uint[] z, int x)
        {
            uint u = z[15], z15 = u & M28;
            int t = (int)(u >> 28) + x;

            long cc = t;
            for (int i = 0; i < 8; ++i)
            {
                cc += z[i]; z[i] = (uint)cc & M28; cc >>= 28;
            }
            cc += t;
            for (int i = 8; i < 15; ++i)
            {
                cc += z[i]; z[i] = (uint)cc & M28; cc >>= 28;
            }
            z[15] = z15 + (uint)cc;
        }

        private static void Reduce(Span<uint> z, int x)
        {
            uint u = z[15], z15 = u & M28;
            int t = (int)(u >> 28) + x;

            long cc = t;
            for (int i = 0; i < 8; ++i)
            {
                cc += z[i]; z[i] = (uint)cc & M28; cc >>= 28;
            }
            cc += t;
            for (int i = 8; i < 15; ++i)
            {
                cc += z[i]; z[i] = (uint)cc & M28; cc >>= 28;
            }
            z[15] = z15 + (uint)cc;
        }
    }
}
