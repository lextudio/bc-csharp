using System;
using System.IO;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class StreamUtilities
    {
        [Flags]
        internal enum StreamFlags
        {
            None = 0,
            LongLength = 1,
            Partial = 2,
            Eof = 4
        }

        internal static uint ReadBodyLen(Stream s, out StreamFlags flags)
        {
            flags = StreamFlags.None;

            int b0 = s.ReadByte();
            if (b0 < 0)
            {
                flags = StreamFlags.Eof;
                return 0U;
            }

            if (b0 < 192)
                return (uint)b0;

            if (b0 < 224)
            {
                int b1 = RequireByte(s);
                return (uint)(((b0 - 192) << 8) + b1 + 192);
            }

            if (b0 == 255)
            {
                flags |= StreamFlags.LongLength;
                return RequireUInt32BE(s);
            }

            flags |= StreamFlags.Partial;
            return 1U << (b0 & 0x1F);
        }

        internal static byte RequireByte(Stream s)
        {
            int b = s.ReadByte();
            if (b < 0)
                throw new EndOfStreamException();
            return (byte)b;
        }

        internal static void RequireBytes(Stream s, byte[] buffer) =>
            RequireBytes(s, buffer, 0, buffer.Length);

        internal static void RequireBytes(Stream s, byte[] buffer, int offset, int count)
        {
            if (Streams.ReadFully(s, buffer, offset, count) < count)
                throw new EndOfStreamException();
        }

        internal static void RequireBytes(Stream s, Span<byte> buffer)
        {
            if (Streams.ReadFully(s, buffer) != buffer.Length)
                throw new EndOfStreamException();
        }

        internal static uint RequireUInt32BE(Stream s)
        {
            Span<byte> buf = stackalloc byte[4];
            RequireBytes(s, buf);
            return Pack.BE_To_UInt32(buf);
        }
    }
}
