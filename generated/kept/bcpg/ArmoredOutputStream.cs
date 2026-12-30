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

        /// <summary>Start building an armored output stream.</summary>
        /// <returns>A new builder.</returns>
        public static Builder Build() => new Builder();
    }
}
