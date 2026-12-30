using System;
using System.Numerics;
using System.Runtime.InteropServices;

using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Utilities
{
    partial class Bytes
    {
        /// <summary>The <c>NumBits</c> constant, with the value <c>8</c>.</summary>
        public const int NumBits = 8;
        /// <summary>The <c>NumBytes</c> constant, with the value <c>1</c>.</summary>
        public const int NumBytes = 1;

        /// <summary>
        /// Conditionally copy bytes: if <paramref name="cond"/> is non-zero, copy <paramref name="len"/> bytes of
        /// <paramref name="x"/> to <paramref name="z"/>, otherwise leave <paramref name="z"/> unchanged. Runs in
        /// constant time with respect to <paramref name="cond"/>.
        /// </summary>
        /// <param name="len">The number of bytes to process.</param>
        /// <param name="cond">Zero to leave the destination unchanged, non-zero to copy.</param>
        /// <param name="x">The source.</param>
        /// <param name="z">The destination.</param>
        public static void CMov(int len, int cond, ReadOnlySpan<byte> x, Span<byte> z)
        {
            uint m0 = Nat.CZero((uint)cond), m1 = ~m0;
            for (int i = 0; i < len; ++i)
            {
                uint x_i = x[i], z_i = z[i];
                z[i] = (byte)((z_i & m0) | (x_i & m1));
            }
        }

        /// <summary>Calculate the bytewise exclusive-or of two byte sequences into a third.</summary>
        /// <param name="len">The number of bytes to process.</param>
        /// <param name="x">The first input.</param>
        /// <param name="y">The second input.</param>
        /// <param name="z">The output.</param>
        public static void Xor(int len, ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, Span<byte> z)
        {
            int i = 0;
            // NOTE: The span-based Vector<T> constructors and CopyTo are unavailable to .NET Standard targets.
            if (Vector.IsHardwareAccelerated)
            {
                int limit = len - Vector<byte>.Count;
                while (i <= limit)
                {
                    var vx = new Vector<byte>(x[i..]);
                    var vy = new Vector<byte>(y[i..]);
                    (vx ^ vy).CopyTo(z[i..]);
                    i += Vector<byte>.Count;
                }
            }
            {
                int limit = len - 8;
                while (i <= limit)
                {
                    ulong x64 = MemoryMarshal.Read<ulong>(x[i..]);
                    ulong y64 = MemoryMarshal.Read<ulong>(y[i..]);
                    ulong z64 = x64 ^ y64;
                    MemoryMarshal.Write(z[i..], in z64);
                    i += 8;
                }
            }
            {
                while (i < len)
                {
                    z[i] = (byte)(x[i] ^ y[i]);
                    ++i;
                }
            }
        }

        /// <summary>
        /// Exclusive-or one byte sequence into another: <c>z[i] ^= x[i]</c> for each of the first <paramref
        /// name="len"/> bytes.
        /// </summary>
        /// <param name="len">The number of bytes to process.</param>
        /// <param name="x">The input.</param>
        /// <param name="z">The sequence to modify.</param>
        public static void XorTo(int len, ReadOnlySpan<byte> x, Span<byte> z)
        {
            int i = 0;
            if (Vector.IsHardwareAccelerated)
            {
                int limit = len - Vector<byte>.Count;
                while (i <= limit)
                {
                    var vx = new Vector<byte>(x[i..]);
                    var vz = new Vector<byte>(z[i..]);
                    (vx ^ vz).CopyTo(z[i..]);
                    i += Vector<byte>.Count;
                }
            }
            {
                int limit = len - 8;
                while (i <= limit)
                {
                    ulong x64 = MemoryMarshal.Read<ulong>(x[i..]);
                    ulong z64 = MemoryMarshal.Read<ulong>(z[i..]);
                    z64 ^= x64;
                    MemoryMarshal.Write(z[i..], in z64);
                    i += 8;
                }
            }
            {
                while (i < len)
                {
                    z[i] ^= x[i];
                    ++i;
                }
            }
        }
    }
}
