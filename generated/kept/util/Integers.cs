using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.Intrinsics.X86;

using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Utilities
{
    partial class Integers
    {
        /// <summary>The <c>NumBits</c> constant, with the value <c>32</c>.</summary>
        public const int NumBits = 32;
        /// <summary>The <c>NumBytes</c> constant, with the value <c>4</c>.</summary>
        public const int NumBytes = 4;

        /// <summary>Get the number of bits required to represent a value, not including the sign bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The bit length of the value.</returns>
        [CLSCompliant(false)]
        public static int BitLength(uint u) => BitLength((int)u);

        /// <summary>Compare two values numerically (for <c>CompareUnsigned</c>, as unsigned numbers).</summary>
        /// <param name="x">The first value.</param>
        /// <param name="y">The second value.</param>
        /// <returns>
        /// A negative number if <paramref name="x"/> is smaller, zero if they are equal, a positive number if <paramref
        /// name="x"/> is larger.
        /// </returns>
        [CLSCompliant(false)]
        public static int Compare(uint x, uint y) => x.CompareTo(y);

        /// <summary>
        /// Get a value with a single set bit, at the position of the highest-order set bit of the argument.
        /// </summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with only its highest one-bit set, or zero if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static uint HighestOneBit(uint i)
        {
            i |= i >>  1;
            i |= i >>  2;
            i |= i >>  4;
            i |= i >>  8;
            i |= i >> 16;
            return i - (i >> 1);
        }

        /// <summary>
        /// Get a value with a single set bit, at the position of the lowest-order set bit of the argument.
        /// </summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with only its lowest one-bit set, or zero if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static uint LowestOneBit(uint i) => (uint)LowestOneBit((int)i);

        /// <summary>Count the zero bits above the highest-order set bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of leading zero bits, or the total bit count if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static int NumberOfLeadingZeros(uint u) => NumberOfLeadingZeros((int)u);

        /// <summary>Count the zero bits below the lowest-order set bit.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of trailing zero bits, or the total bit count if the argument is zero.</returns>
        [CLSCompliant(false)]
        public static int NumberOfTrailingZeros(uint u) => NumberOfTrailingZeros((int)u);

        /// <summary>Count the bits that are set.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The number of one-bits.</returns>
        public static int PopCount(int i) => PopCount((uint)i);

        /// <summary>Count the bits that are set.</summary>
        /// <param name="u">The value.</param>
        /// <returns>The number of one-bits.</returns>
        [CLSCompliant(false)]
        public static int PopCount(uint u)
        {
            return BitOperations.PopCount(u);
        }

        /// <summary>Reverse the order of the bits of a value.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with its bits in reverse order.</returns>
        [CLSCompliant(false)]
        public static uint Reverse(uint i)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.ArmBase.IsEnabled)
                return System.Runtime.Intrinsics.Arm.ArmBase.ReverseElementBits(i);

            i = Bits.BitPermuteStepSimple(i, 0x55555555U, 1);
            i = Bits.BitPermuteStepSimple(i, 0x33333333U, 2);
            i = Bits.BitPermuteStepSimple(i, 0x0F0F0F0FU, 4);
            return ReverseBytes(i);
        }

        /// <summary>Reverse the order of the bytes of a value.</summary>
        /// <param name="i">The value.</param>
        /// <returns>The value with its bytes in reverse order.</returns>
        [CLSCompliant(false)]
        public static uint ReverseBytes(uint i)
        {
            return BinaryPrimitives.ReverseEndianness(i);
        }

        /// <summary>Rotate the bits of a value to the left.</summary>
        /// <param name="i">The value.</param>
        /// <param name="distance">The number of bit positions to rotate by.</param>
        /// <returns>The rotated value.</returns>
        [CLSCompliant(false)]
        public static uint RotateLeft(uint i, int distance)
        {
            return BitOperations.RotateLeft(i, distance);
        }

        /// <summary>Rotate the bits of a value to the right.</summary>
        /// <param name="i">The value.</param>
        /// <param name="distance">The number of bit positions to rotate by.</param>
        /// <returns>The rotated value.</returns>
        [CLSCompliant(false)]
        public static uint RotateRight(uint i, int distance)
        {
            return BitOperations.RotateRight(i, distance);
        }
    }
}
