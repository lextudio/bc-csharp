using System;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class AeadParameters
    {

        internal ReadOnlySpan<byte> Nonce => nonce;
    }
}
