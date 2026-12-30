using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class Rfc5649WrapEngine
    {
        // The AIV as defined in the RFC
        private static readonly byte[] DefaultIV = { 0xa6, 0x59, 0x59, 0xa6 };
    }
}
