using System;

namespace Org.BouncyCastle.Bcpg
{
    partial class PublicSubkeyPacket
    {

        /// <inheritdoc/>
        // TODO[api] Remove this redundant override
        public override void Encode(BcpgOutputStream bcpgOut) => base.Encode(bcpgOut);
    }
}
