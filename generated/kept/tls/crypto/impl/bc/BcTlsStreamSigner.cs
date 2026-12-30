using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.IO;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcTlsStreamSigner
    {

        public Stream Stream => m_output;
    }
}
