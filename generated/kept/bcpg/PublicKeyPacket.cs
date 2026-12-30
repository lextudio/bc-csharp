using System;
using System.IO;

using Org.BouncyCastle.Utilities.Date;

namespace Org.BouncyCastle.Bcpg
{
    partial class PublicKeyPacket
    {
        /// <summary>The maximum length of a public key packet body that is accepted.</summary>
        public static readonly int MaxLength = 2 * 1024 * 1024; // 2MiB; e.g. McEliece keys can get ~1MiB in size
    }
}
