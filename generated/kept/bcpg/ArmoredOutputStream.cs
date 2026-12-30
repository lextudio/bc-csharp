using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class ArmoredOutputStream
    {
        /// <summary>The name of the armor header for the character set.</summary>
        public static readonly string HeaderCharset = "Charset";
        /// <summary>The name of the armor header for comments.</summary>
        public static readonly string HeaderComment = "Comment";
        /// <summary>The name of the armor header for the hash algorithms of a cleartext signature.</summary>
        public static readonly string HeaderHash = "Hash";
        /// <summary>The name of the armor header for the message ID.</summary>
        public static readonly string HeaderMessageID = "MessageID";
        /// <summary>The name of the armor header for the version.</summary>
        public static readonly string HeaderVersion = "Version";

        private static readonly string NewLine = Environment.NewLine;
        private static readonly string HeaderStart = "-----BEGIN PGP ";
        private static readonly string HeaderTail = "-----";
        private static readonly string FooterStart = "-----END PGP ";
        private static readonly string FooterTail = "-----";

        private static readonly byte[] EncodingTable =
        {
            (byte)'A', (byte)'B', (byte)'C', (byte)'D', (byte)'E', (byte)'F', (byte)'G',
            (byte)'H', (byte)'I', (byte)'J', (byte)'K', (byte)'L', (byte)'M', (byte)'N',
            (byte)'O', (byte)'P', (byte)'Q', (byte)'R', (byte)'S', (byte)'T', (byte)'U',
            (byte)'V', (byte)'W', (byte)'X', (byte)'Y', (byte)'Z',
            (byte)'a', (byte)'b', (byte)'c', (byte)'d', (byte)'e', (byte)'f', (byte)'g',
            (byte)'h', (byte)'i', (byte)'j', (byte)'k', (byte)'l', (byte)'m', (byte)'n',
            (byte)'o', (byte)'p', (byte)'q', (byte)'r', (byte)'s', (byte)'t', (byte)'u',
            (byte)'v',
            (byte)'w', (byte)'x', (byte)'y', (byte)'z',
            (byte)'0', (byte)'1', (byte)'2', (byte)'3', (byte)'4', (byte)'5', (byte)'6',
            (byte)'7', (byte)'8', (byte)'9',
            (byte)'+', (byte)'/'
        };

        private static readonly string Version = CreateVersion();
        private static string CreateVersion()
        {
            var assembly = Assembly.GetExecutingAssembly();

            var titleAttr = assembly.GetCustomAttribute<AssemblyTitleAttribute>();
            var versionAttr = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();

            if (titleAttr == null || versionAttr == null)
                return "BouncyCastle (unknown version)";

            return titleAttr.Title + " v" + versionAttr.InformationalVersion;
        }

        /// <summary>Encode the input data producing a base 64 encoded byte array.</summary>
        private static void Encode(Stream outStream, byte[] data, int len)
        {
            Debug.Assert(len > 0);
            Debug.Assert(len < 4);

            Span<byte> bs = stackalloc byte[4];

            int d1 = data[0];
            bs[0] = EncodingTable[(d1 >> 2) & 0x3f];

            switch (len)
            {
            case 1:
            {
                bs[1] = EncodingTable[(d1 << 4) & 0x3f];
                bs[2] = (byte)'=';
                bs[3] = (byte)'=';
                break;
            }
            case 2:
            {
                int d2 = data[1];
                bs[1] = EncodingTable[((d1 << 4) | (d2 >> 4)) & 0x3f];
                bs[2] = EncodingTable[(d2 << 2) & 0x3f];
                bs[3] = (byte)'=';
                break;
            }
            case 3:
            {
                int d2 = data[1];
                int d3 = data[2];
                bs[1] = EncodingTable[((d1 << 4) | (d2 >> 4)) & 0x3f];
                bs[2] = EncodingTable[((d2 << 2) | (d3 >> 6)) & 0x3f];
                bs[3] = EncodingTable[d3 & 0x3f];
                break;
            }
            }

            outStream.Write(bs);
        }

        /// <summary>Encode the input data producing a base 64 encoded byte array.</summary>
        private static void Encode3(Stream outStream, byte[] data)
        {
            int d1 = data[0];
            int d2 = data[1];
            int d3 = data[2];

            Span<byte> bs = stackalloc byte[4];

            bs[0] = EncodingTable[(d1 >> 2) & 0x3f];
            bs[1] = EncodingTable[((d1 << 4) | (d2 >> 4)) & 0x3f];
            bs[2] = EncodingTable[((d2 << 2) | (d3 >> 6)) & 0x3f];
            bs[3] = EncodingTable[d3 & 0x3f];

            outStream.Write(bs);
        }

        /// <summary>Start building an armored output stream.</summary>
        /// <returns>A new builder.</returns>
        public static Builder Build() => new Builder();
    }
}
