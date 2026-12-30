using System;
using System.Diagnostics;
using System.Runtime.Intrinsics.X86;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

using ArmAes = System.Runtime.Intrinsics.Arm.Aes;

namespace Org.BouncyCastle.Math.Raw
{
    partial class Interleave
    {

        internal static uint Expand8to16(byte x)
        {
            uint t = x;

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Bmi2.IsEnabled)
            {
                return Bmi2.ParallelBitDeposit(t, 0x5555U);
            }
            t = (t | (t << 4)) & 0x0F0FU;
            t = (t | (t << 2)) & 0x3333U;
            t = (t | (t << 1)) & 0x5555U;
            return t;
        }

        internal static uint Expand16to32(ushort x)
        {
            uint t = x;

            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Bmi2.IsEnabled)
            {
                return Bmi2.ParallelBitDeposit(t, 0x55555555U);
            }
            t = (t | (t << 8)) & 0x00FF00FFU;
            t = (t | (t << 4)) & 0x0F0F0F0FU;
            t = (t | (t << 2)) & 0x33333333U;
            t = (t | (t << 1)) & 0x55555555U;
            return t;
        }

        internal static void Expand64To128(ulong x, Span<ulong> z)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Bmi2.X64.IsEnabled)
            {
                z[0] = Bmi2.X64.ParallelBitDeposit(x      , 0x5555555555555555UL);
                z[1] = Bmi2.X64.ParallelBitDeposit(x >> 32, 0x5555555555555555UL);
                return;
            }
            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled)
            {
                var X = Vector64.CreateScalar(x);
                var Z = ArmAes.PolynomialMultiplyWideningLower(X, X);
                z[0] = Z.GetElement(0);
                z[1] = Z.GetElement(1);
                return;
            }

            // "shuffle" low half to even bits and high half to odd bits
            x = Bits.BitPermuteStep(x, 0x00000000FFFF0000UL, 16);
            x = Bits.BitPermuteStep(x, 0x0000FF000000FF00UL, 8);
            x = Bits.BitPermuteStep(x, 0x00F000F000F000F0UL, 4);
            x = Bits.BitPermuteStep(x, 0x0C0C0C0C0C0C0C0CUL, 2);
            x = Bits.BitPermuteStep(x, 0x2222222222222222UL, 1);

            z[0] = (x     ) & M64;
            z[1] = (x >> 1) & M64;
        }

        internal static void Expand64To128(ReadOnlySpan<ulong> xs, Span<ulong> zs)
        {
            int xsPos = xs.Length, zsPos = xs.Length << 1;
            Debug.Assert(!zs[xsPos..zsPos].Overlaps(xs));

            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled &&
                Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPacked)
            {
                Expand64To128Arm(xs, zs);
                return;
            }

            while (--xsPos >= 0)
            {
                zsPos -= 2;
                Expand64To128(xs[xsPos], zs[zsPos..]);
            }
        }

        private static void Expand64To128Arm(ReadOnlySpan<ulong> xs, Span<ulong> zs)
        {
            // Downwards, reading each input pair before writing its output, so zs may start at xs (in place).
            int xsPos = xs.Length;
            if ((xsPos & 1) != 0)
            {
                --xsPos;
                var X = Vector64.CreateScalar(xs[xsPos]);
                MemoryMarshal.Cast<ulong, Vector128<ulong>>(zs.Slice(xsPos << 1, 2))[0] =
                    ArmAes.PolynomialMultiplyWideningLower(X, X);
            }
            while (xsPos > 0)
            {
                xsPos -= 2;
                var X = MemoryMarshal.Cast<ulong, Vector128<ulong>>(xs.Slice(xsPos, 2))[0];
                var Z0 = ArmAes.PolynomialMultiplyWideningLower(X.GetLower(), X.GetLower());
                var Z1 = ArmAes.PolynomialMultiplyWideningUpper(X, X);
                var Z = MemoryMarshal.Cast<ulong, Vector128<ulong>>(zs.Slice(xsPos << 1, 4));
                Z[0] = Z0;
                Z[1] = Z1;
            }
        }

        internal static ulong Unshuffle(ulong x, out ulong even)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Bmi2.X64.IsEnabled)
            {
                even = Bmi2.X64.ParallelBitExtract(x, 0x5555555555555555UL);
                return Bmi2.X64.ParallelBitExtract(x, 0xAAAAAAAAAAAAAAAAUL);
            }

            ulong u0 = Unshuffle(x);
            even = u0 & 0x00000000FFFFFFFFUL;
            return u0 >> 32;
        }

        internal static ulong Unshuffle(ulong x0, ulong x1, out ulong even)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Bmi2.X64.IsEnabled)
            {
                even = Bmi2.X64.ParallelBitExtract(x0, 0x5555555555555555UL)
                    |  Bmi2.X64.ParallelBitExtract(x1, 0x5555555555555555UL) << 32;
                return Bmi2.X64.ParallelBitExtract(x0, 0xAAAAAAAAAAAAAAAAUL)
                    |  Bmi2.X64.ParallelBitExtract(x1, 0xAAAAAAAAAAAAAAAAUL) << 32;
            }

            ulong u0 = Unshuffle(x0);
            ulong u1 = Unshuffle(x1);
            even = (u1 << 32) | (u0 & 0x00000000FFFFFFFFUL);
            return (u0 >> 32) | (u1 & 0xFFFFFFFF00000000UL);
        }

        internal static ulong Transpose(ulong x)
        {
            x = Bits.BitPermuteStep(x, 0x00000000F0F0F0F0UL, 28);
            x = Bits.BitPermuteStep(x, 0x0000CCCC0000CCCCUL, 14);
            x = Bits.BitPermuteStep(x, 0x00AA00AA00AA00AAUL, 7);
            return x;
        }
    }
}
