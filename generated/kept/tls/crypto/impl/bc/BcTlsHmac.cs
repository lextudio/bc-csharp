using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsHmac
    {

        public void SetKey(ReadOnlySpan<byte> key) => m_hmac.Init(new KeyParameter(key));

        public void Update(ReadOnlySpan<byte> input) => m_hmac.BlockUpdate(input);
    }
}
