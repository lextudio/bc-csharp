using System;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpPadding
    {
        /// <summary>The <c>MaxPaddingLength</c> constant, with the value <c>255</c>.</summary>
        public const int MaxPaddingLength = 255;
        /// <summary>The <c>MinPaddingLength</c> constant, with the value <c>16</c>.</summary>
        public const int MinPaddingLength = 16;

        internal void Encode(BcpgOutputStream bcpgOutput) => p.Encode(bcpgOutput);

        internal PaddingPacket Packet => p;
    }
}
