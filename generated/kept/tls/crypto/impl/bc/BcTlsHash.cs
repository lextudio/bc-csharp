using System;

using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsHash
    {

        public void Update(ReadOnlySpan<byte> input)
        {
            m_digest.BlockUpdate(input);
        }
    }
}
