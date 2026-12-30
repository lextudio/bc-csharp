using System;
using System.Text;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Utilities
{
    partial class SshBuffer
    {

        public string ReadStringAscii()
        {
            return Encoding.ASCII.GetString(ReadBlockSpan());
        }

        public string ReadStringUtf8()
        {
            return Strings.FromUtf8ByteArray(ReadBlockSpan());
        }

        public ReadOnlySpan<byte> ReadBlockSpan()
        {
            int len = ReadU32();
            if (len == 0)
                return ReadOnlySpan<byte>.Empty;
            if (pos > buffer.Length - len)
                throw new InvalidOperationException("not enough data for block");

            int start = pos; pos += len;
            return buffer.AsSpan(start, len);
        }

        public BigInteger ReadMpint()
        {
            int len = ReadU32();
            if (pos > buffer.Length - len)
                throw new InvalidOperationException("not enough data for big num");

            if (len == 0)
                return BigInteger.Zero;
            if (len == 1 && buffer[pos] == 0)
                throw new InvalidOperationException("Zero MUST be stored with length 0");
            if (len > 1 && buffer[pos] == (byte)-(buffer[pos + 1] >> 7))
                throw new InvalidOperationException("Unnecessary leading bytes MUST NOT be included");

            int start = pos; pos += len;
            return new BigInteger(buffer, start, len);
        }

        public BigInteger ReadMpintPositive()
        {
            BigInteger n = ReadMpint();
            if (n.SignValue < 0)
                throw new InvalidOperationException("Expected a positive mpint");

            return n;
        }
    }
}
