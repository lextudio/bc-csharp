using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.Sig
{
    partial class RegularExpression
    {

        /// <summary>Return the regex.</summary>
        // last byte is null terminator
        public string GetRegex() => Strings.FromUtf8ByteArray(Data, 0, Data.Length - 1);

        private static byte[] ToNullTerminatedUtf8ByteArray(string str)
        {
            byte[] utf8 = Strings.ToUtf8ByteArray(str, preAlloc: 0, postAlloc: 1);
            utf8[utf8.Length - 1] = 0x00;
            return utf8;
        }
    }
}
