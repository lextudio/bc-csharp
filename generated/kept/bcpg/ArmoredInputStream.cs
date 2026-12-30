using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class ArmoredInputStream
    {
        private readonly static byte[] DecodingTable = CreateDecodingTable();

        private static byte[] CreateDecodingTable()
        {
            var decodingTable = new byte[128];
            Arrays.Fill(decodingTable, 0xff);
            for (int i = 'A'; i <= 'Z'; i++)
            {
                decodingTable[i] = (byte)(i - 'A');
            }
            for (int i = 'a'; i <= 'z'; i++)
            {
                decodingTable[i] = (byte)(i - 'a' + 26);
            }
            for (int i = '0'; i <= '9'; i++)
            {
                decodingTable[i] = (byte)(i - '0' + 52);
            }
            decodingTable['+'] = 62;
            decodingTable['/'] = 63;
            return decodingTable;
        }

        private void RejectUnknownHeadersInCsfMessages()
        {
            var headerLines = headerList.GetEnumerator();
            if (!headerLines.MoveNext())
                throw new InvalidOperationException();

            string header = headerLines.Current;

            // Only reject unknown headers in cleartext signed messages
            if (!header.StartsWith("-----BEGIN PGP SIGNED MESSAGE-----"))
                return;

            while (headerLines.MoveNext())
            {
                string headerLine = headerLines.Current;
                if (RejectHeaderLine(allowedHeaders, headerLine))
                    throw new ArmoredInputException(
                        $"Illegal ASCII armor header line in clearsigned message encountered: {headerLine}");
            }
        }

        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            /*
             * TODO Currently can't return partial data when exception thrown (breaking test case), so we don't inherit
             * the base class implementation. Probably the reason is that throws don't mark this instance as 'failed'.
             */
            int pos = 0;
            while (pos < buffer.Length)
            {
                int b = ReadByte();
                if (b < 0)
                    break;

                buffer[pos++] = (byte)b;
            }
            return pos;
        }

        /// <summary>Start building an armored input stream.</summary>
        /// <returns>A new builder.</returns>
        public static Builder Build() => new Builder();
    }
}
