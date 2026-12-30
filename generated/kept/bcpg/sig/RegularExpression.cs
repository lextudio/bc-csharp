using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.Sig
{
    partial class RegularExpression
    {

        /// <summary>Return the regex.</summary>
        // last byte is null terminator
        public string GetRegex() => Strings.FromUtf8ByteArray(Data, 0, Data.Length - 1);
    }
}
