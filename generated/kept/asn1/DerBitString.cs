using System;
using System.Diagnostics;
using System.IO;
using System.Text;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerBitString
    {

        internal static readonly byte[] EmptyOctetsContents = new byte[]{ 0x00 };

        private static readonly char[] table =
        {
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'
        };

        /// <summary>
        /// Create a DER bit string from its data bytes, with no unused bits, or return null if the data is null.
        /// </summary>
        /// <param name="contents">
        /// The bit string data, without a leading unused-bits byte (0 unused bits is implied), or null.
        /// </param>
        /// <returns>The new bit string, or null.</returns>
        public static DerBitString FromContentsOptional(byte[] contents)
        {
            if (contents == null)
                return null;

            return new DerBitString(contents);
        }

        /// <summary>Return an <see cref="DerBitString"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="DerBitString"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerBitString GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerBitString existing)
                return existing;

            return null;
        }

        /// <summary>Create a new <see cref="DerBitString"/>.</summary>
        /// <param name="data">The data.</param>
        public DerBitString(ReadOnlySpan<byte> data)
            : this(data, 0)
        {
        }

        /// <summary>Create a new <see cref="DerBitString"/>.</summary>
        /// <param name="obj">The object.</param>
        public DerBitString(IAsn1Convertible obj)
            : this(obj.ToAsn1Object())
        {
        }

        internal ReadOnlyMemory<byte> GetOctetsMemory()
        {
            CheckOctetAligned();
            return contents.AsMemory(1);
        }

        internal ReadOnlySpan<byte> GetOctetsSpan()
        {
            CheckOctetAligned();
            return contents.AsSpan(1);
        }

        /**
         * @return the value of the bit string as an int (truncating if necessary)
         */
        public virtual int IntValue
        {
            get
            {
                int value = 0, end = System.Math.Min(5, contents.Length - 1);
                for (int i = 1; i < end; ++i)
                {
                    value |= (int)contents[i] << (8 * (i - 1));
                }
                if (1 <= end && end < 5)
                {
                    int padBits = contents[0];
                    byte der = (byte)(contents[end] & (0xFF << padBits));
                    value |= (int)der << (8 * (end - 1));
                }
                return value;
            }
        }

        internal MemoryStream GetOctetMemoryStream()
        {
            CheckOctetAligned();
            return GetMemoryStream();
        }

        private MemoryStream GetMemoryStream() => new MemoryStream(contents, 1, contents.Length - 1, false);

        /// <summary>Gets the parser.</summary>
        public Asn1BitStringParser Parser => this;

        /// <inheritdoc/>
        public override string GetString()
        {
            byte[] str;
            try
            {
                str = GetEncoded(Der);
            }
            catch (IOException e)
            {
                throw new Asn1ParsingException("Internal error encoding BitString", e);
            }

            StringBuilder buffer = new StringBuilder(1 + str.Length * 2);
            buffer.Append('#');

            for (int i = 0; i != str.Length; i++)
            {
                uint u8 = str[i];
                buffer.Append(table[u8 >> 4]);
                buffer.Append(table[u8 & 0xF]);
            }

            return buffer.ToString();
        }

        private void CheckOctetAligned()
        {
            if (contents[0] != 0x00)
                throw new IOException("expected octet-aligned bitstring, but found padBits: " + contents[0]);
        }

        internal static DerBitString CreatePrimitive(byte[] contents)
        {
            int length = contents.Length;
            if (length < 1)
                throw new ArgumentException("truncated BIT STRING detected", nameof(contents));

            int padBits = contents[0];
            if (padBits > 0)
            {
                if (padBits > 7 || length < 2)
                    throw new ArgumentException("invalid pad bits detected", nameof(contents));

                byte finalOctet = contents[length - 1];
                if (finalOctet != (byte)(finalOctet & (0xFF << padBits)))
                    return new DLBitString(contents, false);
            }

            return new DerBitString(contents, false);
        }
    }
}
