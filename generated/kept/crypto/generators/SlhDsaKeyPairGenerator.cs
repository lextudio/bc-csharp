using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers.SlhDsa;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class SlhDsaKeyPairGenerator
    {

        private byte[] SecRand(int n) => SecureRandom.GetNextBytes(random, n);
    }
}
