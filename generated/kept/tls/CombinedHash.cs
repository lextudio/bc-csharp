using System;

using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls
{
    partial class CombinedHash
    {

        /// <inheritdoc/>
        public void Update(ReadOnlySpan<byte> input)
        {
            m_md5.Update(input);
            m_sha1.Update(input);
        }
    }
}
