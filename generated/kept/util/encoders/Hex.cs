using System;
using System.Diagnostics;
using System.IO;

namespace Org.BouncyCastle.Utilities.Encoders
{
    partial class Hex
    {

        /// <summary>Encode data as a hexadecimal string.</summary>
        /// <param name="data">The data to encode.</param>
        /// <param name="upperCase">true to use upper case letters, false (the default) for lower case.</param>
        /// <returns>The hexadecimal string.</returns>
        public static string ToHexString(byte[] data, bool upperCase) => ToHexString(data, 0, data.Length, upperCase);

        /// <summary>Encode data as a hexadecimal string.</summary>
        /// <param name="data">The data to encode.</param>
        /// <param name="off">The offset into <paramref name="data"/> at which the data starts.</param>
        /// <param name="length">The number of bytes to encode.</param>
        /// <param name="upperCase">true to use upper case letters, false (the default) for lower case.</param>
        /// <returns>The hexadecimal string.</returns>
        public static string ToHexString(byte[] data, int off, int length, bool upperCase)
        {
            return ToHexString(data.AsMemory(off, length), upperCase);
        }

        /// <summary>Encode data as a hexadecimal string.</summary>
        /// <param name="data">The data to encode.</param>
        /// <param name="upperCase">true to use upper case letters, false (the default) for lower case.</param>
        /// <returns>The hexadecimal string.</returns>
        public static string ToHexString(ReadOnlyMemory<byte> data, bool upperCase = false)
        {
            if (data.Length == 0)
                return string.Empty;
            if (data.Length > int.MaxValue / 2)
                throw new ArgumentOutOfRangeException(nameof(data));

            if (upperCase)
            {
                return string.Create(data.Length * 2, data, (chars, data) =>
                {
                    int length = HexEncoder.EncodeUpper(data.Span, chars);
                    Debug.Assert(chars.Length == length);
                });
            }
            else
            {
                return string.Create(data.Length * 2, data, (chars, data) =>
                {
                    int length = HexEncoder.EncodeLower(data.Span, chars);
                    Debug.Assert(chars.Length == length);
                });
            }
        }
    }
}
