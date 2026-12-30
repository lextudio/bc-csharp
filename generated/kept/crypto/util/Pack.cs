using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace Org.BouncyCastle.Crypto.Utilities
{
    partial class Pack
    {

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_BE(uint n, byte[] bs)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_BE(uint n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bs.AsSpan(off), n);
        }

        internal static byte[] UInt32_To_BE(uint n)
        {
            byte[] bs = new byte[4];
            UInt32_To_BE(n, bs);
            return bs;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint BE_To_UInt32(byte[] bs)
        {
            return BinaryPrimitives.ReadUInt32BigEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint BE_To_UInt32(byte[] bs, int off)
        {
            return BinaryPrimitives.ReadUInt32BigEndian(bs.AsSpan(off));
        }

        internal static void BE_To_UInt32(byte[] bs, int off, uint[] ns)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                ns[i] = BE_To_UInt32(bs, off);
                off += 4;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt64_To_BE(ulong n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt64BigEndian(bs.AsSpan(off), n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong BE_To_UInt64(byte[] bs, int off)
        {
            return BinaryPrimitives.ReadUInt64BigEndian(bs.AsSpan(off));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt16_To_LE(ushort n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bs.AsSpan(off), n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ushort LE_To_UInt16(byte[] bs, int off)
        {
            return BinaryPrimitives.ReadUInt16LittleEndian(bs.AsSpan(off));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_LE(uint n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bs.AsSpan(off), n);
        }

        internal static void UInt32_To_LE(uint[] ns, byte[] bs, int off)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                UInt32_To_LE(ns[i], bs, off);
                off += 4;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint LE_To_UInt32(byte[] bs, int off)
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(bs.AsSpan(off));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt64_To_LE(ulong n, byte[] bs, int off)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bs.AsSpan(off), n);
        }

        internal static void UInt64_To_LE(ulong[] ns, byte[] bs, int off)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                UInt64_To_LE(ns[i], bs, off);
                off += 8;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong LE_To_UInt64(byte[] bs, int off)
        {
            return BinaryPrimitives.ReadUInt64LittleEndian(bs.AsSpan(off));
        }

        internal static void LE_To_UInt64(byte[] bs, int off, ulong[] ns)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                ns[i] = LE_To_UInt64(bs, off);
                off += 8;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ushort BE_To_UInt16(ReadOnlySpan<byte> bs)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint BE_To_UInt32(ReadOnlySpan<byte> bs)
        {
            return BinaryPrimitives.ReadUInt32BigEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void BE_To_UInt32(ReadOnlySpan<byte> bs, Span<uint> ns)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                ns[i] = BE_To_UInt32(bs);
                bs = bs[4..];
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong BE_To_UInt64(ReadOnlySpan<byte> bs)
        {
            return BinaryPrimitives.ReadUInt64BigEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static uint LE_To_UInt32(ReadOnlySpan<byte> bs)
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static ulong LE_To_UInt64(ReadOnlySpan<byte> bs)
        {
            return BinaryPrimitives.ReadUInt64LittleEndian(bs);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt16_To_BE(ushort n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt16BigEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_BE(uint n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_LE(uint n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt32_To_LE(ReadOnlySpan<uint> ns, Span<byte> bs)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                UInt32_To_LE(ns[i], bs);
                bs = bs[4..];
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt64_To_BE(ulong n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt64BigEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt64_To_LE(ulong n, Span<byte> bs)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bs, n);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void UInt64_To_LE(ReadOnlySpan<ulong> ns, Span<byte> bs)
        {
            for (int i = 0; i < ns.Length; ++i)
            {
                UInt64_To_LE(ns[i], bs);
                bs = bs[8..];
            }
        }
    }
}
