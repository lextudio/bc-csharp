using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcSsl3Hmac
    {

        public void SetKey(ReadOnlySpan<byte> key)
        {
            this.m_secret = key.ToArray();

            Reset();
        }

        public void Update(ReadOnlySpan<byte> input)
        {
            m_digest.BlockUpdate(input);
        }
    }
}
