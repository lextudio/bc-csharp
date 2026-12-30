using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.Intrinsics.X86;

using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Utilities
{
    partial class Longs
    {
        /// <summary>The <c>NumBits</c> constant, with the value <c>64</c>.</summary>
        public const int NumBits = 64;
        /// <summary>The <c>NumBytes</c> constant, with the value <c>8</c>.</summary>
        public const int NumBytes = 8;

        /// <summary>Get the number of bits required to represent a value, not including the sign bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The bit length of the value.</returns>
        [CLSCompliant(false)]
        public static int BitLength(ulong u) => BitLength((long)u);

        /// <summary>Compare two values numerically (for <c>CompareUnsigned</c>, as unsigned numbers).</summary>
        /// <param name="x">The first value.</param>
        /// <param name="y">The second value.</param>
        /// <returns>
        /// A negative number if <paramref name="x"/> is smaller, zero if they are equal, a positive number if <paramref
        /// name="x"/> is larger.
        /// </returns>
        [CLSCompliant(false)]
        public static int Compare(ulong x, ulong y) => x.CompareTo(y);

        /// <summary>
        /// Get a value with a single set bit, at the position of the highest-order set bit of the argument.
        /// </summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with only its highest one-bit set, or zero if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static ulong HighestOneBit(ulong i)
        {
            i |= i >>  1;
            i |= i >>  2;
            i |= i >>  4;
            i |= i >>  8;
            i |= i >> 16;
            i |= i >> 32;
            return i - (i >> 1);
        }

        /// <summary>
        /// Get a value with a single set bit, at the position of the lowest-order set bit of the argument.
        /// </summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with only its lowest one-bit set, or zero if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static ulong LowestOneBit(ulong i) => (ulong)LowestOneBit((long)i);

        /// <summary>Count the zero bits above the highest-order set bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of leading zero bits, or the total bit count if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static int NumberOfLeadingZeros(ulong u) => NumberOfLeadingZeros((long)u);

        /// <summary>Count the zero bits below the lowest-order set bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of trailing zero bits, or the total bit count if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static int NumberOfTrailingZeros(ulong u) => NumberOfTrailingZeros((long)u);

        /// <summary>Count the bits that are set.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The number of one-bits.</returns>
        public static int PopCount(long i) => PopCount((ulong)i);

        /// <summary>Count the bits that are set.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of one-bits.</returns>
        [CLSCompliant(false)]
        public static int PopCount(ulong u)
        {
            return BitOperations.PopCount(u);
        }

        /// <summary>Reverse the order of the bits of a value.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with its bits in reverse order.</returns>
        [CLSCompliant(false)]
        public static ulong Reverse(ulong i)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.ArmBase.Arm64.IsEnabled)
                return System.Runtime.Intrinsics.Arm.ArmBase.Arm64.ReverseElementBits(i);

            i = Bits.BitPermuteStepSimple(i, 0x5555555555555555UL, 1);
            i = Bits.BitPermuteStepSimple(i, 0x3333333333333333UL, 2);
            i = Bits.BitPermuteStepSimple(i, 0x0F0F0F0F0F0F0F0FUL, 4);
            return ReverseBytes(i);
        }

        /// <summary>Reverse the order of the bytes of a value.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with its bytes in reverse order.</returns>
        [CLSCompliant(false)]
        public static ulong ReverseBytes(ulong i)
        {
            return BinaryPrimitives.ReverseEndianness(i);
        }

        /// <summary>Rotate the bits of a value to the left.</summary>
        /// <param name="i">The value.</param>
        /// <param name="distance">The number of bit positions to rotate by.</param>
        /// <returns>The rotated value.</returns>
        [CLSCompliant(false)]
        public static ulong RotateLeft(ulong i, int distance)
        {
            return BitOperations.RotateLeft(i, distance);
        }

        /// <summary>Rotate the bits of a value to the right.</summary>
        /// <param name="i">The value.</param>
        /// <param name="distance">The number of bit positions to rotate by.</param>
        /// <returns>The rotated value.</returns>
        [CLSCompliant(false)]
        public static ulong RotateRight(ulong i, int distance)
        {
            return BitOperations.RotateRight(i, distance);
        }
    }
}
