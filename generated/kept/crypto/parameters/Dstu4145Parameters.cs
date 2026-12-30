using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class Dstu4145Parameters
    {

        private static byte[] CopyDke(byte[] dke) => Arrays.Clone(dke);
    }
}
