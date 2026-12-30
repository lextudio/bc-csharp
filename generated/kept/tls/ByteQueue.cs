using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class ByteQueue
    {
        /// <returns>The smallest number which can be written as 2^x which is bigger than i.</returns>
        private static int GetAllocationSize(int i)
        {
            return Integers.HighestOneBit((256 | i) << 1);
        }

        /// <summary>Add some data to our buffer.</summary>
        /// <param name="buffer">The buffer.</param>
        public void AddData(ReadOnlySpan<byte> buffer)
        {
            if (readOnlyBuf)
                throw new InvalidOperationException("Cannot add data to read-only buffer");

            int len = buffer.Length;
            if (available == 0)
            {
                if (len > databuf.Length)
                {
                    int desiredSize = GetAllocationSize(len);
                    databuf = new byte[desiredSize];
                }
                skipped = 0;
            }
            else if ((skipped + available + len) > databuf.Length)
            {
                int desiredSize = GetAllocationSize(available + len);
                if (desiredSize > databuf.Length)
                {
                    byte[] tmp = new byte[desiredSize];
                    Array.Copy(databuf, skipped, tmp, 0, available);
                    databuf = tmp;
                }
                else
                {
                    Array.Copy(databuf, skipped, databuf, 0, available);
                }
                skipped = 0;
            }

            buffer.CopyTo(databuf.AsSpan(skipped + available));
            available += len;
        }

        /// <summary>Read data from the buffer.</summary>
        /// <param name="buffer">The buffer.</param>
        /// <param name="skip">How many bytes from our data to skip.</param>
        public void Read(Span<byte> buffer, int skip)
        {
            if ((available - skip) < buffer.Length)
                throw new InvalidOperationException("Not enough data to read");

            databuf.AsSpan(skipped + skip, buffer.Length).CopyTo(buffer);
        }

        /// <summary>Remove data from the buffer.</summary>
        /// <param name="buffer">The buffer.</param>
        /// <param name="skip">How many bytes from our data to skip.</param>
        public void RemoveData(Span<byte> buffer, int skip)
        {
            Read(buffer, skip);
            RemoveData(skip + buffer.Length);
        }
    }
}
